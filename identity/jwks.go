package identity

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// JWKSFetcher fetches and caches JWKS from an OIDC provider.
// Used by the SDK for token validation.
type JWKSFetcher struct {
	mu        sync.RWMutex
	jwksURL   string
	pinned    bool
	client    *http.Client
	keys      *jose.JSONWebKeySet
	fetchedAt time.Time
	ttl       time.Duration
	refreshMu sync.RWMutex

	// forcedAt is the time of the last paced refresh, guarded by refreshMu.
	// Forced refreshes bypass the TTL (so rotated-in keys validate
	// promptly) but are paced to minForceInterval to prevent a stampede
	// from tokens carrying bogus kids. Callers inside the interval wait for
	// the next refresh instead of receiving a known-stale key set.
	forcedAt         time.Time
	minForceInterval time.Duration
}

// NewJWKSFetcher creates a JWKS fetcher for the given JWKS URL.
func NewJWKSFetcher(jwksURL string) *JWKSFetcher {
	return NewJWKSFetcherWithClient(jwksURL, nil, false)
}

// NewPinnedJWKSFetcher creates a cache for a JWKS URL that cannot redirect.
func NewPinnedJWKSFetcher(jwksURL string) *JWKSFetcher {
	return NewJWKSFetcherWithClient(jwksURL, nil, true)
}

// NewJWKSFetcherWithClient creates a cache using client without inheriting
// application cookies. A pinned fetcher rejects every redirect.
func NewJWKSFetcherWithClient(jwksURL string, client *http.Client, pinned bool) *JWKSFetcher {
	const maxFetchTime = 10 * time.Second
	fetchClient := &http.Client{Timeout: maxFetchTime}
	if client != nil {
		fetchClient.Transport = client.Transport
		fetchClient.CheckRedirect = client.CheckRedirect
		if client.Timeout > 0 && client.Timeout < maxFetchTime {
			fetchClient.Timeout = client.Timeout
		}
	}
	if pinned {
		fetchClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return &JWKSFetcher{
		jwksURL: jwksURL, pinned: pinned, client: fetchClient,
		ttl: 5 * time.Minute, minForceInterval: time.Second,
	}
}

// GetKeys returns the current JWKS, fetching from the remote URL if needed.
func (f *JWKSFetcher) GetKeys(ctx context.Context) (*jose.JSONWebKeySet, error) {
	// Legacy callers wait for any in-flight refresh before reading the cache.
	f.refreshMu.RLock()
	keys, fresh := f.cache()
	f.refreshMu.RUnlock()
	if fresh {
		return keys, nil
	}

	f.refreshMu.Lock()
	defer f.refreshMu.Unlock()

	if keys, fresh := f.cache(); fresh {
		return keys, nil
	}
	return f.fetchLocked(ctx)
}

func (f *JWKSFetcher) cache() (*jose.JSONWebKeySet, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.keys, f.keys != nil && time.Since(f.fetchedAt) < f.ttl
}

// forceRefresh fetches the JWKS regardless of TTL. It is used on unknown-kid
// cache misses so a freshly introduced signing key does not fail validation
// for up to the normal cache TTL.
//
// Fetches are paced to minForceInterval. A caller inside that interval waits
// until a refresh is allowed; if another caller refreshes the same snapshot
// first, all waiters reuse that result. This bounds fetch throughput without
// incorrectly treating a stale cache as proof that a new kid is invalid.
func (f *JWKSFetcher) forceRefresh(
	ctx context.Context,
	kid string,
	seen *jose.JSONWebKeySet,
) (*jose.JSONWebKeySet, error) {
	for {
		f.refreshMu.Lock()

		// Another caller may have refreshed while this caller was waiting for
		// the lock. Reuse that result, whether it contains the requested kid or
		// confirms the miss against a newer snapshot.
		keys, _ := f.cache()
		if keys != seen || (keys != nil && len(keys.Key(kid)) > 0) {
			f.refreshMu.Unlock()
			return keys, nil
		}

		wait := f.minForceInterval - time.Since(f.forcedAt)
		if f.forcedAt.IsZero() || wait <= 0 {
			f.forcedAt = time.Now()
			keys, err := f.fetchLocked(ctx)
			f.refreshMu.Unlock()
			return keys, err
		}
		f.refreshMu.Unlock()

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// fetchLocked performs the HTTP fetch and updates the cache. Caller must
// hold f.refreshMu. The cache remains readable during the fetch.
func (f *JWKSFetcher) fetchLocked(ctx context.Context) (*jose.JSONWebKeySet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.jwksURL, nil)
	if err != nil {
		return nil, fmt.Errorf("creating JWKS request: %w", err)
	}

	resp, err := f.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching JWKS from %s: %w", f.jwksURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		if f.pinned {
			return nil, fmt.Errorf("pinned JWKS endpoint returned status %d", resp.StatusCode)
		}
		return nil, fmt.Errorf("JWKS endpoint %s returned status %d", f.jwksURL, resp.StatusCode)
	}

	const maxJWKSBytes = 64 << 10
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read JWKS response: %w", err)
	}
	if len(body) > maxJWKSBytes {
		return nil, errors.New("JWKS response exceeds size limit")
	}
	keySet, err := decodeJWKS(body)
	if err != nil {
		return nil, fmt.Errorf("decoding JWKS response from %s: %w", f.jwksURL, err)
	}

	f.mu.Lock()
	f.keys = keySet
	f.fetchedAt = time.Now()
	f.mu.Unlock()

	return keySet, nil
}

// FindKey looks up a key by ID from the cached JWKS.
// If the kid is not found in the cached set, it forces a refresh and retries
// once. This handles key rotation and provider restarts where the signing key
// changes while the SDK has stale JWKS cached.
func (f *JWKSFetcher) FindKey(ctx context.Context, kid string) ([]jose.JSONWebKey, error) {
	keys, err := f.GetKeys(ctx)
	if err != nil {
		return nil, err
	}

	found := keys.Key(kid)
	if len(found) > 0 {
		return found, nil
	}

	// Cache miss — the kid is unknown. Force a real refresh (bypassing the
	// TTL) in case the provider rotated keys or was restarted with a new
	// signing key. forceRefresh paces and coalesces callers to prevent a
	// bogus-kid stampede without returning a known-stale snapshot.
	keys, err = f.forceRefresh(ctx, kid, keys)
	if err != nil {
		return nil, err
	}
	return keys.Key(kid), nil
}

// ErrJWKSRefreshUnavailable indicates that a nonwaiting JWKS lookup could not
// refresh because a refresh is already running or rate-limited.
var ErrJWKSRefreshUnavailable = errors.New("JWKS refresh unavailable")

// FindKeyFailFast looks up a fresh cached key or attempts one remote refresh.
// It does not wait for another fetch or the refresh rate limiter. A stale
// cache is never used. Use a context deadline to bound the remote attempt.
func (f *JWKSFetcher) FindKeyFailFast(ctx context.Context, kid string) ([]jose.JSONWebKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	seen, fresh := f.cache()
	if fresh {
		found := seen.Key(kid)
		if len(found) != 0 {
			return found, nil
		}
	}

	if !f.refreshMu.TryLock() {
		return nil, ErrJWKSRefreshUnavailable
	}
	defer f.refreshMu.Unlock()
	if keys, fresh := f.cache(); fresh && keys != seen {
		return keys.Key(kid), nil
	}
	if time.Since(f.forcedAt) < f.minForceInterval {
		return nil, ErrJWKSRefreshUnavailable
	}
	f.forcedAt = time.Now()
	keys, err := f.fetchLocked(ctx)
	if err != nil {
		return nil, err
	}
	return keys.Key(kid), nil
}

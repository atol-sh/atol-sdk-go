package identity

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestFindKeyFailFastRefreshBudget(t *testing.T) {
	t.Parallel()
	js := &jwksServer{}
	js.set("known", &newTestKey(t).PublicKey)
	server := httptest.NewServer(http.HandlerFunc(js.handler))
	t.Cleanup(server.Close)
	fetcher := NewPinnedJWKSFetcher(server.URL)
	fetcher.minForceInterval = time.Hour

	keys, err := fetcher.FindKeyFailFast(t.Context(), "unknown")
	if err != nil || len(keys) != 0 || js.fetches.Load() != 1 {
		t.Fatalf("cold miss got %d keys, %d requests and %v, want no keys after one request", len(keys), js.fetches.Load(), err)
	}
	keys, err = fetcher.FindKeyFailFast(t.Context(), "known")
	if err != nil || len(keys) != 1 {
		t.Errorf("fresh cache got %d keys and %v, want one key", len(keys), err)
	}
	fetcher.mu.Lock()
	fetcher.fetchedAt = time.Now().Add(-fetcher.ttl)
	fetcher.mu.Unlock()
	keys, err = fetcher.FindKeyFailFast(t.Context(), "known")
	if len(keys) != 0 || !errors.Is(err, ErrJWKSRefreshUnavailable) || js.fetches.Load() != 1 {
		t.Errorf("expired cache got %d keys, %d requests and %v, want immediate rejection", len(keys), js.fetches.Load(), err)
	}
}

func TestFindKeyFailFastDoesNotWaitForFetch(t *testing.T) {
	t.Parallel()
	js := &jwksServer{}
	js.set("known", &newTestKey(t).PublicKey)
	rotated := &jwksServer{}
	rotated.set("rotated", &newTestKey(t).PublicKey)
	started := make(chan struct{})
	release := make(chan struct{})
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch requests.Add(1) {
		case 1:
			js.handler(w, r)
			return
		case 2:
			close(started)
		}
		select {
		case <-release:
			rotated.handler(w, r)
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(server.Close)
	fetcher := NewPinnedJWKSFetcher(server.URL)
	if _, err := fetcher.GetKeys(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := fetcher.FindKeyFailFast(ctx, "unknown")
		done <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("unknown key refresh never started")
	}

	keys, err := fetcher.FindKeyFailFast(t.Context(), "key")
	if len(keys) != 0 || !errors.Is(err, ErrJWKSRefreshUnavailable) {
		t.Errorf("unknown key during refresh got %d keys and %v, want immediate rejection", len(keys), err)
	}
	keys, err = fetcher.FindKeyFailFast(t.Context(), "known")
	if len(keys) != 1 || err != nil || ctx.Err() != nil {
		t.Errorf("fresh key during refresh got %d keys and %v, want immediate cache hit", len(keys), err)
	}
	legacy := make(chan bool, 1)
	go func() {
		keys, err := fetcher.GetKeys(ctx)
		legacy <- err == nil && len(keys.Key("known")) == 0 && len(keys.Key("rotated")) == 1
	}()
	select {
	case <-legacy:
		t.Fatal("legacy lookup returned before the refresh completed")
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Errorf("refresh returned %v", err)
	}
	if !<-legacy {
		t.Error("legacy lookup did not get the rotated key set")
	}
}

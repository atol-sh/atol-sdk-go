package sdk

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const machineProofMaxAge = 60 * time.Second

func machineResourceConfig(c Config, explicitIssuer bool, guard ReplayGuard) (string, error) {
	if c.MachineJWKSUrl == "" && c.MachineAudience == "" && c.MachineResourceOrigin == "" {
		return "", nil
	}
	origin := machineURL(c.MachineResourceOrigin)
	if !explicitIssuer || c.StoreID == "" || guard == nil || origin == nil ||
		(origin.Path != "" && origin.Path != "/") ||
		!validMachineTrust(c.Issuer, c.JWKSUrl, c.MachineJWKSUrl, c.MachineAudience) {
		return "", fmt.Errorf("machine access requires a pinned issuer, tenant, machine JWKS, audience, resource origin, and replay guard")
	}
	origin.Path = "/"
	return strings.TrimSuffix(canonicalMachineProofURI(origin.String()), "/"), nil
}

// NewSingleVerifierReplayGuard creates an in-memory machine proof replay guard
// for a single trusted verifier. Multiple verifiers require an atomic shared
// backend instead. Pass the guard to WithDPoPReplayGuard.
func NewSingleVerifierReplayGuard() ReplayGuard {
	return newMemoryReplayGuard()
}

// VerifyMachineProof verifies a machine resource request against the configured
// public origin and atomically records proof usage. The caller must supply the
// verified token's JWK thumbprint and the raw token, enforce the DPoP scheme,
// and apply an explicit route policy before granting access.
func (a *Atol) VerifyMachineProof(r *http.Request, jkt, token string) error {
	if a.machineOrigin == "" || !validBase64URL(jkt, sha256.Size) || token == "" ||
		r.URL == nil || !strings.HasPrefix(r.URL.Path, "/") {
		return ErrMachineTokenRejected
	}
	headers := r.Header.Values("DPoP")
	if len(headers) != 1 || len(headers[0]) == 0 || len(headers[0]) > 8<<10 {
		return ErrDPoPMalformed
	}
	uri := a.machineOrigin + r.URL.EscapedPath()
	_, err := a.dpopValidator.validateProof(r.Context(), headers[0], r.Method, uri, jkt, token, a.machineOrigin)
	a.dpopValidator.metrics.recordOutcome(err)
	return err
}

func machineProofReplayKey(origin, jkt, jti string) string {
	digest := sha256.Sum256([]byte(origin + "\x00" + jkt + "\x00" + jti))
	return "machine_dpop:" + base64.RawURLEncoding.EncodeToString(digest[:])
}

func canonicalMachineProofURI(s string) string {
	u := machineURL(s)
	if u == nil || !strings.HasPrefix(u.Path, "/") {
		return ""
	}
	u.Host = strings.ToLower(u.Host)
	return normalizeDPoPURI(u.String())
}

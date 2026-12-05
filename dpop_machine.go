package sdk

import (
	"crypto/sha256"
	"crypto/sha512"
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
	origin := machineResourceOrigin(c.MachineResourceOrigin)
	if !explicitIssuer || c.StoreID == "" || guard == nil || origin == "" ||
		!validMachineTrust(c.Issuer, c.JWKSUrl, c.MachineJWKSUrl, c.MachineAudience) {
		return "", fmt.Errorf("machine access requires a pinned issuer, tenant, machine JWKS, audience, resource origin, and replay guard")
	}
	return origin, nil
}

func machineResourceOrigin(raw string) string {
	origin := machineURL(raw)
	if origin == nil || (origin.Path != "" && origin.Path != "/") {
		return ""
	}
	origin.Path = "/"
	return strings.TrimSuffix(canonicalMachineProofURI(origin.String()), "/")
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
	return a.dpopValidator.verifyMachineRequest(r, a.machineOrigin, jkt, token)
}

func (v *DPoPValidator) verifyMachineRequest(r *http.Request, origin, jkt, token string) error {
	if origin == "" || !validBase64URL(jkt, sha256.Size) || token == "" ||
		r == nil || r.URL == nil || !strings.HasPrefix(r.URL.Path, "/") || v == nil || v.guard == nil {
		return ErrMachineTokenRejected
	}
	headers := r.Header.Values("DPoP")
	if len(headers) != 1 || len(headers[0]) == 0 || len(headers[0]) > maxDPoPProofBytes {
		return ErrDPoPMalformed
	}
	uri := origin + r.URL.EscapedPath()
	_, err := v.validateProof(r.Context(), headers[0], r.Method, uri, jkt, token, origin)
	v.metrics.recordOutcome(err)
	return err
}

func machineProofReplayKey(origin, jkt, jti string) string {
	digest := sha512.Sum384([]byte("atol.machine-resource-dpop-replay.v2\x00" + origin + "\x00" + jkt + "\x00" + jti))
	return "machine_dpop:v2:" + base64.RawURLEncoding.EncodeToString(digest[:])
}

func canonicalMachineProofURI(s string) string {
	u := machineURL(s)
	if u == nil || !strings.HasPrefix(u.Path, "/") {
		return ""
	}
	u.Host = strings.ToLower(u.Host)
	return normalizeDPoPURI(u.String())
}

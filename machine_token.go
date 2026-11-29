package sdk

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"

	gojosejwt "github.com/go-jose/go-jose/v4/jwt"

	atolidentity "atol.sh/sdk-go/identity"
)

const (
	machineKeyIDPrefix = "atol_mkid_"
	machineJWKSPath    = "/.well-known/machine-jwks.json"
	machineTokenMaxAge = 300 * time.Second
)

// ErrMachineTokenRejected indicates a disabled or invalid machine token.
var ErrMachineTokenRejected = errors.New("machine token rejected")

// WithMachineTokens enables JWT verification with the issuer's dedicated
// /.well-known/machine-jwks.json and exact machine audience. Set an issuer
// and use WithExpectedOrgID to pin the canonical tenant. Invalid
// configuration denies machine JWTs.
func WithMachineTokens(jwksURL, audience string) ValidatorOption {
	return func(v *TokenValidator) {
		if validMachineTrust(v.issuer, v.jwksURL, jwksURL, audience) {
			v.machineJWKS = atolidentity.NewPinnedJWKSFetcher(jwksURL)
			v.machineAudience = audience
		} else {
			v.machineJWKS = nil
			v.machineAudience = ""
		}
	}
}

func validMachineTrust(issuer, ordinaryJWKS, machineJWKS, audience string) bool {
	issuerURL := machineURL(issuer)
	keysURL := machineURL(machineJWKS)
	if issuerURL == nil || issuerURL.Path != "" || keysURL == nil || audience == "" ||
		keysURL.Path != machineJWKSPath || keysURL.RawPath != "" ||
		!strings.EqualFold(keysURL.Host, issuerURL.Host) || keysURL.Scheme != issuerURL.Scheme {
		return false
	}
	return !strings.EqualFold(normalizeDPoPURI(ordinaryJWKS), normalizeDPoPURI(machineJWKS))
}

func machineURL(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Opaque != "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return nil
	}
	if u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != "http" || ip == nil || !ip.IsLoopback() {
			return nil
		}
	}
	return u
}

func (v *TokenValidator) validateMachineToken(ctx context.Context, tok *gojosejwt.JSONWebToken, kid, typ string) (*atolidentity.AtolClaims, error) {
	if v.machineJWKS == nil || v.expectedOrgID == "" || kid == "" || typ != "at+jwt" {
		return nil, ErrMachineTokenRejected
	}
	keys, err := v.machineJWKS.FindKey(ctx, kid)
	if err != nil || len(keys) != 1 {
		return nil, ErrMachineTokenRejected
	}
	signingKey := keys[0]
	rsaKey, ok := signingKey.Key.(*rsa.PublicKey)
	if !ok || rsaKey.N.BitLen() < 2048 ||
		(signingKey.Algorithm != "" && signingKey.Algorithm != "RS256") ||
		(signingKey.Use != "" && signingKey.Use != "sig") {
		return nil, ErrMachineTokenRejected
	}

	var common gojosejwt.Claims
	var claims atolidentity.AtolClaims
	var fields machineClaimFields
	if err := tok.Claims(rsaKey, &common, &claims, &fields); err != nil {
		return nil, ErrMachineTokenRejected
	}
	if !v.validMachineClaims(common, claims, fields) {
		return nil, ErrMachineTokenRejected
	}
	claims.Machine = true
	claims.TokenID = common.ID
	return &claims, nil
}

func (v *TokenValidator) validMachineClaims(common gojosejwt.Claims, claims atolidentity.AtolClaims, fields machineClaimFields) bool {
	// The first machine token profile has ten fields. Requiring all of
	// them excludes user and session claims even when null or false.
	if len(fields) != 10 || common.Issuer != v.issuer || claims.OrgID != v.expectedOrgID ||
		len(common.Audience) != 1 || common.Audience[0] != v.machineAudience ||
		common.Subject != "machine:"+claims.ClientID || !isMachineKeyID(claims.ClientID) ||
		claims.AuthMethod != "machine" || common.ID == "" || len(common.ID) > 256 ||
		common.IssuedAt == nil || common.Expiry == nil || claims.Cnf == nil ||
		!validBase64URL(claims.Cnf.JKT, sha256.Size) {
		return false
	}
	for _, name := range []string{"iss", "aud", "sub", "client_id", "atol:org_id", "atol:auth_method", "cnf", "iat", "exp", "jti"} {
		if _, ok := fields[name]; !ok {
			return false
		}
	}
	var binding machineClaimFields
	if err := json.Unmarshal(fields["cnf"], &binding); err != nil || len(binding) != 1 || binding["jkt"] == nil {
		return false
	}
	var iatSeconds, expSeconds int64
	if json.Unmarshal(fields["iat"], &iatSeconds) != nil || json.Unmarshal(fields["exp"], &expSeconds) != nil {
		return false
	}
	now := time.Now().Unix()
	return iatSeconds > 0 && expSeconds > now &&
		iatSeconds <= now+int64(tokenValidationLeeway/time.Second) &&
		expSeconds > iatSeconds && expSeconds <= iatSeconds+int64(machineTokenMaxAge/time.Second)
}

type machineClaimFields map[string]json.RawMessage

func (f *machineClaimFields) UnmarshalJSON(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	if start, err := d.Token(); err != nil || start != json.Delim('{') {
		return ErrMachineTokenRejected
	}
	fields := make(machineClaimFields)
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		if err != nil || !ok || fields[name] != nil {
			return ErrMachineTokenRejected
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return ErrMachineTokenRejected
		}
		fields[name] = value
	}
	*f = fields
	return nil
}

func isMachineKeyID(s string) bool {
	suffix, ok := strings.CutPrefix(s, machineKeyIDPrefix)
	return ok && validBase64URL(suffix, 16)
}

func validBase64URL(s string, size int) bool {
	if len(s) != base64.RawURLEncoding.EncodedLen(size) {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(raw) == size
}

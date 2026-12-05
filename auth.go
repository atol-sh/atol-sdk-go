package sdk

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	gojosejwt "github.com/go-jose/go-jose/v4/jwt"

	atolidentity "atol.sh/sdk-go/identity"
)

// tokenValidationLeeway is the clock-skew tolerance applied to JWT exp/nbf
// checks. 30s absorbs NTP jitter between client and server and the small
// gap between the SDK's proactive silent-renew (fires 60s before exp) and
// the moment the token hits the resource server.
const tokenValidationLeeway = 30 * time.Second

// ErrTokenTypeMismatch is returned by ValidateToken when WithRequiredTokenType
// is configured and the access token's header `typ` does not match. It closes
// the ID-token-as-access-token vector: an access token stamped `at+jwt` cannot
// be substituted by an ID token (typ "JWT" or absent).
var ErrTokenTypeMismatch = errors.New("token typ header does not match required value")

// ErrTestTokenRejected is returned when a test-user token reaches a validator
// that has not explicitly enabled test-token acceptance.
var ErrTestTokenRejected = errors.New("test-user token rejected")

// TokenValidator validates Atol-issued JWTs and extracts claims.
type TokenValidator struct {
	jwks              *atolidentity.JWKSFetcher
	jwksURL           string
	machineJWKS       *atolidentity.JWKSFetcher
	machineJWKSURL    string
	jwksHTTPClient    *http.Client
	machineAudience   string
	machineKeyTimeout *time.Duration
	issuer            string
	audience          string // optional: when set, JWT aud must contain this value
	expectedOrgID     string // optional tenant pin for test-user tokens
	requiredType      string // optional: when set, JWT header typ must equal this value
	allowTestTokens   bool
	requireMLDSA87    bool
}

// ValidatorOption configures a TokenValidator.
type ValidatorOption func(*TokenValidator)

// WithRequiredTokenType requires the access token's JWT header `typ` to equal
// typ (e.g. "at+jwt", RFC 9068). Default (option unset) skips the check for
// backward compatibility. Enabling it is the load-bearing control that keeps
// an ID token from being replayed as an access token.
func WithRequiredTokenType(typ string) ValidatorOption {
	return func(v *TokenValidator) {
		v.requiredType = typ
	}
}

// WithJWKSHTTPClient applies a transport policy to both ordinary and dedicated
// machine signing-key fetches. Provide an unauthenticated client.
func WithJWKSHTTPClient(client *http.Client) ValidatorOption {
	return func(v *TokenValidator) {
		v.jwksHTTPClient = client
	}
}

// WithRequiredMLDSA87 limits Atol token verification to the CNSA 2.0 signature algorithm.
func WithRequiredMLDSA87() ValidatorOption {
	return func(v *TokenValidator) {
		v.requireMLDSA87 = true
	}
}

func (v *TokenValidator) parseJWT(rawToken string) (*gojosejwt.JSONWebToken, error) {
	const maxJWTBytes = 24 << 10
	if len(rawToken) > maxJWTBytes {
		return nil, errors.New("JWT exceeds size limit")
	}
	algorithms := []jose.SignatureAlgorithm{atolidentity.MLDSA87}
	if !v.requireMLDSA87 {
		algorithms = append(algorithms, jose.RS256)
	}
	return gojosejwt.ParseSigned(rawToken, algorithms)
}

func validJWTSigningKey(algorithm string, signingKey jose.JSONWebKey) bool {
	if signingKey.Use != "" && signingKey.Use != "sig" {
		return false
	}
	switch algorithm {
	case atolidentity.MLDSA87:
		_, ok := signingKey.Key.(jose.OpaqueVerifier)
		return ok && signingKey.Algorithm == algorithm && signingKey.KeyID != ""
	case string(jose.RS256):
		rsaKey, ok := signingKey.Key.(*rsa.PublicKey)
		return ok && rsaKey.N.BitLen() >= 2048 && (signingKey.Algorithm == "" || signingKey.Algorithm == algorithm)
	default:
		return false
	}
}

// WithAllowTestTokens enables tokens issued by the test-user grant. It requires
// an expected issuer, audience, and canonical tenant from WithExpectedOrgID.
func WithAllowTestTokens() ValidatorOption {
	return func(v *TokenValidator) {
		v.allowTestTokens = true
	}
}

// WithExpectedOrgID binds accepted test-user and machine tokens to one canonical tenant.
// Atol.New supplies Config.StoreID; direct validators must provide this option.
func WithExpectedOrgID(orgID string) ValidatorOption {
	return func(v *TokenValidator) {
		v.expectedOrgID = orgID
	}
}

// NewTokenValidator creates a validator that checks JWTs against JWKS.
// audience is optional — pass "" to skip audience validation. Additional
// behavior (e.g. required header typ) is configured via ValidatorOption.
func NewTokenValidator(jwksURL, issuer, audience string, opts ...ValidatorOption) *TokenValidator {
	v := &TokenValidator{
		jwksURL:  jwksURL,
		issuer:   issuer,
		audience: audience,
	}
	for _, o := range opts {
		o(v)
	}
	v.jwks = atolidentity.NewJWKSFetcherWithClient(jwksURL, v.jwksHTTPClient, false)
	if v.machineJWKSURL != "" {
		v.machineJWKS = atolidentity.NewJWKSFetcherWithClient(v.machineJWKSURL, v.jwksHTTPClient, true)
	}
	return v
}

// ValidateToken verifies a JWT. For a user token it returns user, identity,
// claims and session ID. For a machine token it returns machine claims only,
// with the JWT ID in AtolClaims.TokenID and an empty session ID. Machine JWT
// validation alone does not authenticate or authorize a resource request.
func (v *TokenValidator) ValidateToken(ctx context.Context, rawToken string) (*Principal, *Identity, *atolidentity.AtolClaims, string, error) {
	tok, err := v.parseJWT(rawToken)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("parse token: %w", err)
	}

	// Get the key ID from the token header.
	if len(tok.Headers) != 1 {
		return nil, nil, nil, "", fmt.Errorf("token must have exactly one signature")
	}
	hdr := tok.Headers[0]
	kid := hdr.KeyID
	typ, _ := hdr.ExtraHeaders[jose.HeaderType].(string)

	// An unsigned marker selects a single verification keyset. Any reserved
	// machine marker commits the token to the machine path, including failures.
	var markers struct {
		Subject    string `json:"sub"`
		ClientID   string `json:"client_id"`
		AuthMethod string `json:"atol:auth_method"`
	}
	if err := tok.UnsafeClaimsWithoutVerification(&markers); err != nil {
		return nil, nil, nil, "", fmt.Errorf("parse token markers: %w", err)
	}
	if markers.AuthMethod == "machine" || strings.HasPrefix(markers.Subject, "machine:") ||
		strings.HasPrefix(markers.ClientID, machineKeyIDPrefix) {
		machine, err := v.validateMachineToken(ctx, tok, kid, typ)
		return nil, nil, machine, "", err
	}

	// Enforce the access-token header typ when configured (RFC 9068 at+jwt).
	if v.requiredType != "" {
		if typ != v.requiredType {
			return nil, nil, nil, "", fmt.Errorf("%w: got %q, want %q", ErrTokenTypeMismatch, typ, v.requiredType)
		}
	}

	// Look up the signing key.
	keys, err := v.jwks.FindKey(ctx, kid)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("find signing key: %w", err)
	}
	if len(keys) != 1 || !validJWTSigningKey(hdr.Algorithm, keys[0]) {
		return nil, nil, nil, "", errors.New("no unique signing key for token algorithm")
	}

	// Verify signature and extract claims.
	var standard gojosejwt.Claims
	var custom atolidentity.AtolClaims
	var oidc struct {
		AuthTime *float64 `json:"auth_time"`
	}
	if err := tok.Claims(keys[0].Key, &standard, &custom, &oidc); err != nil {
		return nil, nil, nil, "", fmt.Errorf("verify claims: %w", err)
	}

	// Validate standard claims with a 30s clock-skew tolerance for ordinary
	// tokens. Test-user tokens get a strict expiry check below because their
	// revoked sessions leave the CRL at token expiry.
	expected := gojosejwt.Expected{
		Issuer: v.issuer,
		Time:   time.Now(),
	}
	if v.audience != "" {
		expected.AnyAudience = gojosejwt.Audience{v.audience}
	}
	if err := standard.ValidateWithLeeway(expected, tokenValidationLeeway); err != nil {
		return nil, nil, nil, "", fmt.Errorf("validate claims: %w", err)
	}
	if (custom.TestUser || custom.AuthMethod == "test") &&
		(!v.allowTestTokens || v.issuer == "" || v.audience == "" ||
			v.expectedOrgID == "" || custom.OrgID != v.expectedOrgID) {
		return nil, nil, nil, "", ErrTestTokenRejected
	}
	if (custom.TestUser || custom.AuthMethod == "test") &&
		(standard.Expiry == nil || !standard.Expiry.Time().After(time.Now())) {
		return nil, nil, nil, "", ErrTestTokenRejected
	}

	// Use the OIDC timestamp when provided. Older direct-mint tokens carry
	// the equivalent Atol claim in custom.AuthTime.
	if oidc.AuthTime != nil {
		seconds := *oidc.AuthTime
		if seconds < -1<<63 || seconds >= 1<<63 {
			return nil, nil, nil, "", fmt.Errorf("validate claims: auth_time is out of range")
		}
		// NumericDate permits fractional seconds. Truncate to keep whole-second claims.
		custom.AuthTime = int64(seconds)
	}

	// Populate principal with all available claims.
	var authTime time.Time
	if custom.AuthTime > 0 {
		authTime = time.Unix(custom.AuthTime, 0)
	}

	principal := &Principal{
		UserID:        standard.Subject,
		IdentityID:    custom.IdentityID,
		OrgID:         custom.OrgID,
		Email:         "", // Email is set from ID token claims if available.
		EmailVerified: custom.EmailVerified,
		AuthMethod:    custom.AuthMethod,
		Roles:         custom.Roles,
		Plan:          custom.Plan,
		MFAVerified:   custom.MFAVerified,
		TrustDomain:   custom.TrustDomain,
		AuthTime:      authTime,
	}

	// Build scheme-specific identity from claims.
	identity := &Identity{
		ID:         custom.IdentityID,
		Scheme:     custom.IdentityScheme,
		AuthMethod: custom.AuthMethod,
	}

	return principal, identity, &custom, standard.ID, nil
}

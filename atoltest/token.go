// Package atoltest provides testing utilities for applications built on
// the Atol SDK. It eliminates the need for external mock-auth servers,
// hand-rolled context helpers, and inline Zanzibar model YAML in tests.
package atoltest

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	gojosejwt "github.com/go-jose/go-jose/v4/jwt"

	"atol.sh/sdk-go/internal/mldsajose"
)

// TokenFactory generates signed JWTs and serves their JWKS endpoint.
// Tokens produced by MintToken pass through the SDK's real TokenValidator.
// Safe for concurrent use.
type TokenFactory struct {
	tokenSigningKey
	machine *tokenSigningKey
	server  *httptest.Server
	issuer  string // the server URL, used as iss claim
}

type tokenSigningKey struct {
	key    jose.SigningKey
	public any
	kid    string
}

// NewTokenFactory generates an RS256 key pair and starts a JWKS server.
// Cleanup is automatic via t.Cleanup.
func NewTokenFactory(t testing.TB) *TokenFactory {
	t.Helper()
	return newTokenFactory(t, newTokenSigningKey(t), nil)
}

// NewMachineTokenFactory serves separate ordinary and machine signing keys
// under the same test issuer.
func NewMachineTokenFactory(t testing.TB) *TokenFactory {
	t.Helper()
	machine := newTokenSigningKey(t)
	return newTokenFactory(t, newTokenSigningKey(t), &machine)
}

// NewCNSATokenFactory serves distinct ML-DSA-87 keys for ordinary and machine
// access tokens. Both token types use the at+jwt profile.
func NewCNSATokenFactory(t testing.TB) *TokenFactory {
	t.Helper()
	machine := newMLDSA87TokenSigningKey(t)
	return newTokenFactory(t, newMLDSA87TokenSigningKey(t), &machine)
}

func newTokenFactory(t testing.TB, ordinary tokenSigningKey, machine *tokenSigningKey) *TokenFactory {
	t.Helper()
	f := &TokenFactory{tokenSigningKey: ordinary, machine: machine}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/jwks.json", f.tokenSigningKey.serveJWKS)
	if machine != nil {
		mux.HandleFunc("GET "+machineJWKSPath, machine.serveJWKS)
	}
	f.server = httptest.NewServer(mux)
	f.issuer = f.server.URL

	t.Cleanup(f.Close)
	return f
}

func newTokenSigningKey(t testing.TB) tokenSigningKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("atoltest: generate RSA key: %v", err)
	}

	// Derive a deterministic kid from the public key.
	pubDER, err := json.Marshal(key.PublicKey)
	if err != nil {
		t.Fatalf("atoltest: marshal public key: %v", err)
	}
	hash := sha256.Sum256(pubDER)
	kid := "test-" + hex.EncodeToString(hash[:8])

	return tokenSigningKey{
		key: jose.SigningKey{Algorithm: jose.RS256, Key: key},
		public: jose.JSONWebKey{
			Key: &key.PublicKey, KeyID: kid, Algorithm: string(jose.RS256), Use: "sig",
		},
		kid: kid,
	}
}

func newMLDSA87TokenSigningKey(t testing.TB) tokenSigningKey {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("atoltest: generate ML-DSA-87 token key: %v", err)
	}
	digest := sha512.Sum384(key.PublicKey().Bytes())
	kid := "test-" + hex.EncodeToString(digest[:])
	return tokenSigningKey{
		key: jose.SigningKey{Algorithm: mldsajose.Algorithm, Key: mldsa87FixtureSigner{key}},
		public: struct {
			mldsajose.PublicJWK
			KeyID string `json:"kid"`
			Use   string `json:"use"`
		}{PublicJWK: mldsajose.EncodePublicJWK(key.PublicKey()), KeyID: kid, Use: "sig"},
		kid: kid,
	}
}

// Close shuts down the internal JWKS server.
func (f *TokenFactory) Close() {
	if f.server != nil {
		f.server.Close()
	}
}

// JWKSUrl returns the JWKS endpoint URL for SDK configuration.
func (f *TokenFactory) JWKSUrl() string {
	return f.server.URL + "/.well-known/jwks.json"
}

const machineJWKSPath = "/.well-known/machine-jwks.json"

// MachineJWKSUrl returns the machine JWKS URL, or an empty string for an
// ordinary-only factory.
func (f *TokenFactory) MachineJWKSUrl() string {
	if f.machine == nil {
		return ""
	}
	return f.server.URL + machineJWKSPath
}

// Issuer returns the token issuer URL (the test server's address).
func (f *TokenFactory) Issuer() string {
	return f.issuer
}

// MintToken creates a signed JWT string. The token validates against this
// factory's JWKS endpoint using the SDK's real TokenValidator.
func (f *TokenFactory) MintToken(opts ...TokenOption) string {
	cfg := tokenConfig{
		subject:    "test-user",
		email:      "test@example.com",
		authMethod: "password",
		expiry:     1 * time.Hour,
	}
	return f.tokenSigningKey.mint(f.issuer, cfg, opts)
}

// MintMachineToken issues a machine access token with a four-minute lifetime
// and the supplied DPoP thumbprint. Use NewMachineTokenFactory before minting.
func (f *TokenFactory) MintMachineToken(clientID, orgID, audience, jkt string, opts ...TokenOption) string {
	if f.machine == nil {
		panic("atoltest: machine mint requires NewMachineTokenFactory")
	}
	cfg := tokenConfig{
		subject:    "machine:" + clientID,
		clientID:   clientID,
		orgID:      orgID,
		audience:   audience,
		jkt:        jkt,
		typ:        "at+jwt",
		authMethod: "machine",
		expiry:     4 * time.Minute,
	}
	return f.machine.mint(f.issuer, cfg, opts)
}

func (k tokenSigningKey) mint(issuer string, cfg tokenConfig, opts []TokenOption) string {
	if k.key.Algorithm == mldsajose.Algorithm {
		cfg.typ = "at+jwt"
	}
	for _, o := range opts {
		o(&cfg)
	}
	signerOpts := (&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), k.kid)
	if cfg.typ != "" {
		signerOpts = signerOpts.WithType(jose.ContentType(cfg.typ))
	}
	signer, err := jose.NewSigner(k.key, signerOpts)
	if err != nil {
		panic("atoltest: create signer: " + err.Error())
	}

	now := time.Now()
	jti := cfg.jti
	if jti == "" {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			panic("atoltest: generate jti: " + err.Error())
		}
		jti = hex.EncodeToString(b)
	}

	standard := gojosejwt.Claims{
		Issuer:   issuer,
		Subject:  cfg.subject,
		IssuedAt: gojosejwt.NewNumericDate(now),
		Expiry:   gojosejwt.NewNumericDate(now.Add(cfg.expiry)),
		ID:       jti,
	}
	if cfg.audience != "" {
		standard.Audience = gojosejwt.Audience{cfg.audience}
	}

	custom := atolClaims{
		ClientID:       cfg.clientID,
		OrgID:          cfg.orgID,
		Plan:           cfg.plan,
		Roles:          cfg.roles,
		AuthMethod:     cfg.authMethod,
		TestUser:       cfg.testUser,
		MFAVerified:    cfg.mfaVerified,
		TrustDomain:    cfg.trustDomain,
		IdentityID:     cfg.identityID,
		IdentityScheme: cfg.identityScheme,
		Email:          cfg.email,
		EmailVerified:  cfg.emailVerified,
	}
	if cfg.authTime != nil {
		custom.AuthTime = cfg.authTime.Unix()
	}
	if cfg.jkt != "" {
		custom.Cnf = &cnfClaim{JKT: cfg.jkt}
	}

	tok, err := gojosejwt.Signed(signer).Claims(standard).Claims(custom).Serialize()
	if err != nil {
		panic("atoltest: sign token: " + err.Error())
	}
	return tok
}

func (k tokenSigningKey) serveJWKS(w http.ResponseWriter, _ *http.Request) {
	keys := struct {
		Keys []any `json:"keys"`
	}{
		Keys: []any{k.public},
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(keys)
}

// TokenOption configures a test token.
type TokenOption func(*tokenConfig)

type tokenConfig struct {
	clientID       string
	subject        string
	email          string
	orgID          string
	roles          []string
	plan           string
	authMethod     string
	testUser       bool
	mfaVerified    bool
	emailVerified  bool
	identityID     string
	identityScheme string
	trustDomain    string
	audience       string
	expiry         time.Duration
	jti            string
	authTime       *time.Time
	jkt            string // cnf.jkt thumbprint for DPoP-bound (sender-constrained) tokens
	typ            string // JWT header typ (e.g. "at+jwt")
}

// atolClaims mirrors identity.AtolClaims for JWT generation.
// We duplicate the struct to avoid an import cycle.
type atolClaims struct {
	ClientID       string    `json:"client_id,omitempty"`
	OrgID          string    `json:"atol:org_id,omitempty"`
	Plan           string    `json:"atol:plan,omitempty"`
	Roles          []string  `json:"atol:roles,omitempty"`
	AuthMethod     string    `json:"atol:auth_method,omitempty"`
	TestUser       bool      `json:"atol:test_user,omitempty"`
	MFAVerified    bool      `json:"atol:mfa_verified,omitempty"`
	TrustDomain    string    `json:"atol:trust_domain,omitempty"`
	AuthTime       int64     `json:"atol:auth_time,omitempty"`
	IdentityID     string    `json:"atol:identity_id,omitempty"`
	IdentityScheme string    `json:"atol:identity_scheme,omitempty"`
	Email          string    `json:"email,omitempty"`
	EmailVerified  bool      `json:"email_verified,omitempty"`
	Cnf            *cnfClaim `json:"cnf,omitempty"`
}

// cnfClaim mirrors identity.ConfirmationClaim (RFC 7800) for JWT generation.
// Duplicated to avoid an import cycle, matching atolClaims.
type cnfClaim struct {
	JKT string `json:"jkt,omitempty"`
}

// WithSubject sets the JWT subject (maps to Principal.UserID).
func WithSubject(sub string) TokenOption {
	return func(c *tokenConfig) { c.subject = sub }
}

// WithEmail sets the email claim.
func WithEmail(email string) TokenOption {
	return func(c *tokenConfig) { c.email = email }
}

// WithOrgID sets the atol:org_id custom claim.
func WithOrgID(orgID string) TokenOption {
	return func(c *tokenConfig) { c.orgID = orgID }
}

// WithRoles sets the atol:roles custom claim.
func WithRoles(roles ...string) TokenOption {
	return func(c *tokenConfig) { c.roles = roles }
}

// WithPlan sets the atol:plan custom claim.
func WithPlan(plan string) TokenOption {
	return func(c *tokenConfig) { c.plan = plan }
}

// WithAuthMethod sets the atol:auth_method custom claim.
func WithAuthMethod(method string) TokenOption {
	return func(c *tokenConfig) { c.authMethod = method }
}

// WithTestUser marks the token as issued for an isolated test user.
func WithTestUser() TokenOption {
	return func(c *tokenConfig) { c.testUser = true }
}

// WithMFA sets atol:mfa_verified to true.
func WithMFA() TokenOption {
	return func(c *tokenConfig) { c.mfaVerified = true }
}

// WithEmailVerified sets the email_verified claim.
func WithEmailVerified(verified bool) TokenOption {
	return func(c *tokenConfig) { c.emailVerified = verified }
}

// WithIdentity sets the atol:identity_id and atol:identity_scheme claims.
func WithIdentity(id, scheme string) TokenOption {
	return func(c *tokenConfig) {
		c.identityID = id
		c.identityScheme = scheme
	}
}

// WithTrustDomain sets the atol:trust_domain claim.
func WithTrustDomain(domain string) TokenOption {
	return func(c *tokenConfig) { c.trustDomain = domain }
}

// WithAudience sets the JWT audience claim.
func WithAudience(aud string) TokenOption {
	return func(c *tokenConfig) { c.audience = aud }
}

// WithExpiry sets the token TTL. Default is 1 hour.
func WithExpiry(d time.Duration) TokenOption {
	return func(c *tokenConfig) { c.expiry = d }
}

// WithJTI sets the JWT ID (for session revocation testing).
func WithJTI(jti string) TokenOption {
	return func(c *tokenConfig) { c.jti = jti }
}

// WithAuthTime sets the atol:auth_time claim.
func WithAuthTime(t time.Time) TokenOption {
	return func(c *tokenConfig) { c.authTime = &t }
}

// WithConfirmation stamps the RFC 7800 `cnf.jkt` claim, marking the token as
// DPoP-bound (sender-constrained) to the key whose RFC 7638 SHA-256 thumbprint
// is jkt. Pair it with a DPoPProver (jkt = prover.JKT()) so the minted token
// and the proofs the prover signs share a binding the DPoPValidator accepts.
func WithConfirmation(jkt string) TokenOption {
	return func(c *tokenConfig) { c.jkt = jkt }
}

// WithDPoPBinding is an alias for WithConfirmation, named for the DPoP use
// case.
func WithDPoPBinding(jkt string) TokenOption {
	return WithConfirmation(jkt)
}

// WithTokenType stamps the JWT header `typ` (e.g. "at+jwt", RFC 9068). Use it
// so DPoP-bound test tokens carry the access-token type a validator configured
// with WithRequiredTokenType enforces.
func WithTokenType(typ string) TokenOption {
	return func(c *tokenConfig) { c.typ = typ }
}

// WithType is an alias for WithTokenType.
func WithType(typ string) TokenOption {
	return WithTokenType(typ)
}

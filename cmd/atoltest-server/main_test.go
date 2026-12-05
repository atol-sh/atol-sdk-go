package main

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	atol "atol.sh/sdk-go"
	"atol.sh/sdk-go/internal/mldsajose"
)

func TestCNSAFixtureTokens(t *testing.T) {
	const audience = "fixture-audience"
	server := startFixture(t, defaultSigningAlgorithm)
	var discovery struct {
		Issuer     string   `json:"issuer"`
		JWKS       string   `json:"jwks_uri"`
		Algorithms []string `json:"id_token_signing_alg_values_supported"`
	}
	fixtureRequest(t, server, http.MethodGet, "/.well-known/openid-configuration", "", &discovery)
	if want := []string{"ML-DSA-87"}; discovery.Issuer != server.URL ||
		discovery.JWKS != server.URL+"/.well-known/jwks.json" || !slices.Equal(discovery.Algorithms, want) {
		t.Fatalf("discovery = %+v, want fixture URLs and %v", discovery, want)
	}
	var jwks struct {
		Keys []struct {
			mldsajose.PublicJWK
			KeyID string `json:"kid"`
			Use   string `json:"use"`
		} `json:"keys"`
	}
	fixtureRequest(t, server, http.MethodGet, "/.well-known/jwks.json", "", &jwks)
	if len(jwks.Keys) != 1 {
		t.Fatalf("got %d signing keys, want 1", len(jwks.Keys))
	}
	key := jwks.Keys[0]
	public, err := key.Key()
	if err != nil {
		t.Fatalf("parse fixture AKP key: %v", err)
	}
	digest := sha512.Sum384(public.Bytes())
	if want := "atoltest-" + hex.EncodeToString(digest[:]); key.KeyID != want || key.Use != "sig" {
		t.Fatalf("key metadata = %q, %q, want %q, sig", key.KeyID, key.Use, want)
	}

	var tokens fixtureTokens
	fixtureRequest(t, server, http.MethodPost, "/oauth/token",
		`{"sub":"fixture-user","org_id":"fixture-org","audience":"fixture-audience"}`, &tokens)
	if tokens.Access == "" || tokens.ID == "" || tokens.Access == tokens.ID {
		t.Fatal("expected distinct access and ID tokens")
	}
	validator := atol.NewTokenValidator(discovery.JWKS, server.URL, audience, atol.WithRequiredMLDSA87(), atol.WithRequiredTokenType("at+jwt"))
	principal, _, _, accessID, err := validator.ValidateToken(t.Context(), tokens.Access)
	if err != nil {
		t.Fatalf("verify fixture access token: %v", err)
	}
	if principal.UserID != "fixture-user" || principal.OrgID != "fixture-org" {
		t.Errorf("unexpected fixture access principal = %+v", principal)
	}
	if _, _, _, _, err := validator.ValidateToken(t.Context(), tokens.ID); !errors.Is(err, atol.ErrTokenTypeMismatch) {
		t.Errorf("verify ID token as access token got %v, want token type mismatch", err)
	}
	idValidator := atol.NewTokenValidator(discovery.JWKS, server.URL, audience, atol.WithRequiredMLDSA87(), atol.WithRequiredTokenType("JWT"))
	_, _, _, idID, err := idValidator.ValidateToken(t.Context(), tokens.ID)
	if err != nil {
		t.Fatalf("verify fixture ID token signature: %v", err)
	}
	if accessID == "" || idID == "" || accessID == idID {
		t.Fatal("expected distinct access and ID token IDs")
	}
}

func TestRS256FixtureTokens(t *testing.T) {
	server := startFixture(t, "RS256")
	var tokens fixtureTokens
	fixtureRequest(t, server, http.MethodPost, "/oauth/token", "", &tokens)
	if tokens.Access == "" || tokens.Access != tokens.ID {
		t.Fatal("expected the classical fixture's shared access and ID token")
	}
	jwks := server.URL + "/.well-known/jwks.json"
	validator := atol.NewTokenValidator(jwks, server.URL, "")
	principal, _, _, _, err := validator.ValidateToken(t.Context(), tokens.Access)
	if err != nil {
		t.Fatalf("verify explicit RS256 fixture token: %v", err)
	}
	if principal.UserID != "test-user" {
		t.Errorf("got subject %q, want test-user", principal.UserID)
	}
	strict := atol.NewTokenValidator(jwks, server.URL, "", atol.WithRequiredMLDSA87())
	if _, _, _, _, err := strict.ValidateToken(t.Context(), tokens.Access); err == nil {
		t.Error("strict validator accepted an RS256 fixture token")
	}
}

func TestFixtureRejectsUnknownAlgorithm(t *testing.T) {
	if server, err := newServer("none"); server != nil || err == nil {
		t.Fatal("unsupported signing algorithm did not fail closed")
	}
}

type fixtureTokens struct {
	Access string `json:"access_token"`
	ID     string `json:"id_token"`
}

func startFixture(t *testing.T, algorithm string) *httptest.Server {
	t.Helper()
	fixture, err := newServer(algorithm)
	if err != nil {
		t.Fatalf("initialize fixture: %v", err)
	}
	server := httptest.NewServer(fixture.handler())
	t.Cleanup(server.Close)
	return server
}

func fixtureRequest(t *testing.T, server *httptest.Server, method, path, body string, response any) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, server.URL+path, bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("create fixture request: %v", err)
	}
	res, err := server.Client().Do(req)
	if err != nil {
		t.Fatalf("send fixture request: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%s %s got HTTP %d, want 200", method, path, res.StatusCode)
	}
	if err := json.NewDecoder(res.Body).Decode(response); err != nil {
		t.Fatalf("decode fixture response: %v", err)
	}
}

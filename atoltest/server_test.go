package atoltest

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	sdk "atol.sh/sdk-go"
	"atol.sh/sdk-go/internal/mldsajose"
)

func TestMockOIDCServerStrictTokens(t *testing.T) {
	t.Parallel()
	const audience = "fixture-audience"
	server := NewMockOIDCServer(t)
	factory := server.TokenFactory()
	var discovery mockOIDCDiscovery
	readMockOIDCResponse(t, http.MethodGet, server.URL()+"/.well-known/openid-configuration", "", &discovery)
	if discovery.Issuer != server.URL() || discovery.JWKS != factory.JWKSUrl() ||
		!slices.Equal(discovery.Algorithms, []string{mldsajose.Algorithm}) {
		t.Fatal("discovery did not advertise the mock issuer's ML-DSA-87 configuration")
	}
	var tokens mockOIDCTokens
	readMockOIDCResponse(t, http.MethodPost, server.URL()+"/oauth/token",
		`{"sub":"fixture-user","audience":"fixture-audience"}`, &tokens)
	validator := sdk.NewTokenValidator(discovery.JWKS, discovery.Issuer, audience,
		sdk.WithRequiredMLDSA87(), sdk.WithRequiredTokenType("at+jwt"))
	principal, _, _, accessID, err := validator.ValidateToken(t.Context(), tokens.Access)
	if err != nil || principal == nil || principal.UserID != "fixture-user" || accessID == "" {
		t.Fatalf("strict access token verification failed: %v", err)
	}
	if _, _, _, _, err := validator.ValidateToken(t.Context(), tokens.ID); !errors.Is(err, sdk.ErrTokenTypeMismatch) {
		t.Errorf("ID token accepted as access token or wrong error: %v", err)
	}
	idValidator := sdk.NewTokenValidator(discovery.JWKS, discovery.Issuer, audience,
		sdk.WithRequiredMLDSA87(), sdk.WithRequiredTokenType("JWT"))
	principal, _, _, id, err := idValidator.ValidateToken(t.Context(), tokens.ID)
	if err != nil || principal == nil || principal.UserID != "fixture-user" || id == "" || id == accessID {
		t.Fatalf("distinct ID token verification failed: %v", err)
	}
	wrongAudience := sdk.NewTokenValidator(discovery.JWKS, discovery.Issuer, "wrong-audience", sdk.WithRequiredMLDSA87())
	for _, token := range []string{tokens.Access, tokens.ID} {
		if _, _, _, _, err := wrongAudience.ValidateToken(t.Context(), token); err == nil {
			t.Error("accepted token with the wrong audience")
		}
	}
}

func TestMockOIDCServerMachineTokensUseSeparateJWKS(t *testing.T) {
	t.Parallel()
	server := NewMockOIDCServer(t)
	factory := server.TokenFactory()
	type jwkSet struct {
		Keys []struct {
			mldsajose.PublicJWK
			KeyID string `json:"kid"`
		} `json:"keys"`
	}
	var ordinary, machine jwkSet
	readMockOIDCResponse(t, http.MethodGet, factory.JWKSUrl(), "", &ordinary)
	readMockOIDCResponse(t, http.MethodGet, factory.MachineJWKSUrl(), "", &machine)
	if len(ordinary.Keys) != 1 || len(machine.Keys) != 1 || ordinary.Keys[0].KeyID == machine.Keys[0].KeyID {
		t.Fatal("ordinary and machine JWKS must each contain one distinct key")
	}
	ordinaryKey, err := ordinary.Keys[0].Key()
	if err != nil {
		t.Fatalf("parse ordinary public key: %v", err)
	}
	machineKey, err := machine.Keys[0].Key()
	if err != nil || bytes.Equal(ordinaryKey.Bytes(), machineKey.Bytes()) {
		t.Fatalf("parse distinct machine public key: %v", err)
	}
	verifyMachineTokenBindings(t, factory, NewMLDSA87DPoPProver,
		[]sdk.ValidatorOption{sdk.WithRequiredMLDSA87()},
		[]sdk.DPoPValidatorOption{sdk.WithRequiredMLDSA87Proofs()})
}

func TestClassicalMockOIDCServer(t *testing.T) {
	t.Parallel()
	server := NewClassicalMockOIDCServer(t)
	factory := server.TokenFactory()
	var discovery mockOIDCDiscovery
	readMockOIDCResponse(t, http.MethodGet, server.URL()+"/.well-known/openid-configuration", "", &discovery)
	if !slices.Equal(discovery.Algorithms, []string{"RS256"}) || factory.MachineJWKSUrl() != "" {
		t.Fatal("classical fixture must advertise RS256 and have no machine issuer")
	}
	var tokens mockOIDCTokens
	readMockOIDCResponse(t, http.MethodPost, server.URL()+"/oauth/token", "", &tokens)
	validator := sdk.NewTokenValidator(discovery.JWKS, discovery.Issuer, "")
	if tokens.Access == "" || tokens.Access != tokens.ID {
		t.Fatal("classical fixture must return its existing shared token response")
	}
	if _, _, _, _, err := validator.ValidateToken(t.Context(), tokens.Access); err != nil {
		t.Fatalf("verify classical fixture token: %v", err)
	}
	strict := sdk.NewTokenValidator(discovery.JWKS, discovery.Issuer, "", sdk.WithRequiredMLDSA87())
	if _, _, _, _, err := strict.ValidateToken(t.Context(), tokens.Access); err == nil {
		t.Error("strict validator accepted classical fixture token")
	}
}

type mockOIDCDiscovery struct {
	Issuer     string   `json:"issuer"`
	JWKS       string   `json:"jwks_uri"`
	Algorithms []string `json:"id_token_signing_alg_values_supported"`
}

type mockOIDCTokens struct {
	Access string `json:"access_token"`
	ID     string `json:"id_token"`
}

func readMockOIDCResponse(t *testing.T, method, url, body string, output any) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("create mock issuer request: %v", err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("read mock issuer response: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("mock issuer status = %d, want %d", res.StatusCode, http.StatusOK)
	}
	if err := json.NewDecoder(res.Body).Decode(output); err != nil {
		t.Fatalf("decode mock issuer response: %v", err)
	}
}

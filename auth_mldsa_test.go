package sdk

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"atol.sh/sdk-go/identity"
)

func TestValidateMLDSA87Tokens(t *testing.T) {
	t.Parallel()
	secret, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	ordinaryJWK := map[string]string{
		"alg": identity.MLDSA87, "kty": "AKP", "kid": "ordinary-v1", "use": "sig",
		"pub": base64.RawURLEncoding.EncodeToString(secret.PublicKey().Bytes()),
	}
	machineJWK := map[string]string{
		"alg": identity.MLDSA87, "kty": "AKP", "kid": "machine-v1", "use": "sig",
		"pub": base64.RawURLEncoding.EncodeToString(secret.PublicKey().Bytes()),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{ordinaryJWK, machineJWK, machineJWK}})
	})
	mux.HandleFunc(machineJWKSPath, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{machineJWK}})
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	v := NewTokenValidator(server.URL+"/jwks", server.URL, "user-api",
		WithRequiredMLDSA87(), WithRequiredTokenType("at+jwt"),
		WithExpectedOrgID("org"), WithMachineTokens(server.URL+machineJWKSPath, "machine-api"),
	)
	now := time.Now().Unix()
	userClaims := map[string]any{
		"sub": "user:one", "iss": server.URL, "aud": "user-api",
		"iat": now, "exp": now + 60, "jti": "one",
	}
	token := signMLDSATestJWT(t, secret, "ordinary-v1", userClaims)
	user, _, claims, _, err := v.ValidateToken(t.Context(), token)
	if err != nil || user == nil || user.UserID != "user:one" || claims == nil || claims.Machine {
		t.Fatalf("verify ordinary JWT: got %v, %v, %v", user, claims, err)
	}
	carried := signMLDSATestJWT(t, secret, "machine-v1", userClaims)
	if _, _, _, _, err := v.ValidateToken(t.Context(), carried); err == nil {
		t.Fatal("accepted ambiguous ordinary key ID")
	}
	signatureAt := strings.LastIndexByte(token, '.') + 1
	tampered := token[:signatureAt] + string(token[signatureAt]^1) + token[signatureAt+1:]
	if _, _, _, _, err := v.ValidateToken(t.Context(), tampered); err == nil {
		t.Fatal("accepted tampered signature")
	}

	client := machineKeyIDPrefix + base64.RawURLEncoding.EncodeToString(make([]byte, 16))
	machineClaims := map[string]any{
		"sub": "machine:" + client, "iss": server.URL, "aud": "machine-api",
		"iat": now, "exp": now + 60, "jti": "two", "client_id": client,
		"atol:org_id": "org", "atol:auth_method": "machine",
		"cnf": map[string]string{"jkt": base64.RawURLEncoding.EncodeToString(make([]byte, 32))},
	}
	token = signMLDSATestJWT(t, secret, "machine-v1", machineClaims)
	user, _, claims, _, err = v.ValidateToken(t.Context(), token)
	if err != nil || user != nil || claims == nil || !claims.Machine || claims.ClientID != client {
		t.Fatalf("verify machine JWT via dedicated keyset: got %v, %v, %v", user, claims, err)
	}

	fakeClassical := strings.Replace(token, strings.Split(token, ".")[0],
		base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"at+jwt","kid":"ordinary-v1"}`)), 1)
	if _, err := v.parseJWT(fakeClassical); err == nil {
		t.Fatal("strict validator accepted a classical algorithm header")
	} else if _, err := jose.ParseSignedCompact(fakeClassical, []jose.SignatureAlgorithm{jose.RS256}); err != nil {
		t.Fatalf("malformed test input: %v", err)
	}
}

func signMLDSATestJWT(t *testing.T, key *mldsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header, err := json.Marshal(map[string]string{"alg": identity.MLDSA87, "typ": "at+jwt", "kid": kid})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	signature, err := key.Sign(nil, []byte(input), nil)
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

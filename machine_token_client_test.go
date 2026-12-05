package sdk

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestMachineTokenClientMint(t *testing.T) {
	t.Parallel()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewMLDSA87DPoPSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	clientID := machineKeyIDPrefix + base64.RawURLEncoding.EncodeToString(make([]byte, 16))
	secret := "atol_msk2_" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	validator := NewDPoPValidator(WithRequiredMLDSA87Proofs())
	issued := signMLDSATestJWT(t, key, "test-machine-key", map[string]any{"sub": "machine:" + clientID})
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, pass, ok := r.BasicAuth()
		if !ok || id != clientID || pass != secret {
			t.Error("request omitted the expected machine credential")
		}
		if err := r.ParseForm(); err != nil || len(r.PostForm) != 1 || r.PostForm.Get("grant_type") != "client_credentials" || r.URL.Path != "/auth/token" {
			t.Error("request did not use the expected token grant")
		}
		if _, err := validator.Validate(r, signer.Thumbprint(), ""); err != nil {
			t.Errorf("invalid token-endpoint DPoP proof: %v", err)
		}
		if calls.Add(1) == 2 {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"slow_down"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(MintedMachineToken{AccessToken: issued, TokenType: "DPoP", ExpiresIn: 300})
	}))
	t.Cleanup(server.Close)

	client, err := NewMachineTokenClient(server.URL, clientID, secret, signer, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewMachineTokenClient(server.URL, clientID,
		"atol_msk_"+base64.RawURLEncoding.EncodeToString(make([]byte, 32)), signer, server.Client(),
	); err != nil {
		t.Fatalf("configured legacy machine credential failed: %v", err)
	}
	token, err := client.Mint(t.Context())
	if err != nil || token.AccessToken != issued {
		t.Fatalf("valid mint: got error %v", err)
	}
	var oauthError *ServiceError
	if _, err := client.Mint(t.Context()); !errors.As(err, &oauthError) ||
		oauthError.Status != http.StatusTooManyRequests || oauthError.Code != "slow_down" || oauthError.RetryAfter != 2*time.Second {
		t.Fatalf("rate-limited mint: got %v, want slow_down with two-second retry delay", err)
	}
}

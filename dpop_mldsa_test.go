package sdk

import (
	"crypto/mldsa"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMLDSA87DPoPProof(t *testing.T) {
	t.Parallel()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewMLDSA87DPoPSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	const endpoint = "https://api.example.com/resource"
	raw, err := signer.SignProof("get", endpoint+"?query=ignored", "bound-token", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) <= 8<<10 || len(raw) > maxDPoPProofBytes {
		t.Fatalf("got %d proof bytes, want greater than previous 8 KiB limit and within current bound", len(raw))
	}
	v := NewDPoPValidator(WithRequiredMLDSA87Proofs(), WithRequireATH())
	r := httptest.NewRequest("GET", endpoint, nil)
	r.Header.Set("DPoP", raw)
	if err := v.verifyMachineRequest(r, "https://api.example.com", signer.Thumbprint(), "other-token"); !errors.Is(err, ErrDPoPATHMismatch) {
		t.Fatalf("wrong token proof: got %v, want ath mismatch", err)
	}
	if err := v.verifyMachineRequest(r, "https://api.example.com", signer.Thumbprint(), "bound-token"); err != nil {
		t.Fatalf("valid proof: got %v", err)
	}
	if err := v.verifyMachineRequest(r, "https://api.example.com", signer.Thumbprint(), "bound-token"); !errors.Is(err, ErrDPoPReplay) {
		t.Fatalf("replayed proof: got %v, want replay rejection", err)
	}
	sigStart := strings.LastIndexByte(raw, '.') + 1
	r.Header.Set("DPoP", raw[:sigStart]+string(raw[sigStart]^1)+raw[sigStart+1:])
	if err := v.verifyMachineRequest(r, "https://api.example.com", signer.Thumbprint(), "bound-token"); !errors.Is(err, ErrDPoPSignature) {
		t.Fatalf("tampered proof: got %v, want signature error", err)
	}
	if _, err := v.validateString(t.Context(), strings.Repeat("x", maxDPoPProofBytes+1),
		"GET", endpoint, signer.Thumbprint(), "bound-token"); !errors.Is(err, ErrDPoPMalformed) {
		t.Fatalf("oversized proof: got %v, want malformed proof error", err)
	}
	if _, err := NewMLDSA87DPoPSigner(&mldsa.PrivateKey{}); err == nil {
		t.Fatal("accepted an uninitialized key")
	}
}

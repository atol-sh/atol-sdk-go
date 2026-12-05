// Package mldsajose provides the RFC 9964 representation of pure ML-DSA-87 public keys.
package mldsajose

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Algorithm is the JOSE algorithm identifier for ML-DSA-87.
const Algorithm = "ML-DSA-87"

// PublicJWK lists the mandatory RFC 9964 thumbprint fields in lexical order.
type PublicJWK struct {
	Algorithm string `json:"alg"`
	KeyType   string `json:"kty"`
	Public    string `json:"pub"`
}

// EncodePublicJWK converts a Go ML-DSA-87 public key to its RFC 9964 representation.
func EncodePublicJWK(key *mldsa.PublicKey) PublicJWK {
	return PublicJWK{Algorithm: Algorithm, KeyType: "AKP", Public: base64.RawURLEncoding.EncodeToString(key.Bytes())}
}

// Key checks the declared algorithm and decodes the exact public-key byte string.
func (j PublicJWK) Key() (*mldsa.PublicKey, error) {
	if j.Algorithm != Algorithm || j.KeyType != "AKP" {
		return nil, errors.New("invalid ML-DSA-87 public JWK type or algorithm")
	}
	encoding := base64.RawURLEncoding.Strict()
	if len(j.Public) != encoding.EncodedLen(mldsa.MLDSA87PublicKeySize) || strings.ContainsAny(j.Public, "\r\n") {
		return nil, errors.New("invalid ML-DSA-87 public key size")
	}
	public, err := encoding.DecodeString(j.Public)
	if err != nil {
		return nil, fmt.Errorf("decode ML-DSA-87 public key: %w", err)
	}
	return mldsa.NewPublicKey(mldsa.MLDSA87(), public)
}

// Thumbprint returns the RFC 7638 SHA-256 key thumbprint for RFC 9449 DPoP.
func (j PublicJWK) Thumbprint() string {
	encoded, _ := json.Marshal(j) // PublicJWK contains only strings.
	digest := sha256.Sum256(encoded)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

package identity

import (
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/go-jose/go-jose/v4"

	"atol.sh/sdk-go/internal/mldsajose"
)

// MLDSA87 is the JOSE algorithm identifier for pure ML-DSA-87 with an empty context.
const MLDSA87 = mldsajose.Algorithm

type mldsa87Verifier struct {
	key *mldsa.PublicKey
}

// VerifyPayload verifies the signed JWS input using the RFC 9964 profile.
func (v mldsa87Verifier) VerifyPayload(payload, signature []byte, alg jose.SignatureAlgorithm) error {
	if alg != MLDSA87 || len(signature) != mldsa.MLDSA87SignatureSize {
		return errors.New("unexpected ML-DSA-87 algorithm or signature size")
	}
	return mldsa.Verify(v.key, payload, signature, nil)
}

func decodeJWKS(body []byte) (*jose.JSONWebKeySet, error) {
	var wire struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return nil, err
	}
	keySet := &jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, 0, len(wire.Keys))}
	for _, raw := range wire.Keys {
		var header struct {
			Type string `json:"kty"`
		}
		if err := json.Unmarshal(raw, &header); err != nil {
			return nil, err
		}
		var key jose.JSONWebKey
		var err error
		if header.Type == "AKP" {
			key, err = decodeMLDSA87JWK(raw)
		} else {
			err = json.Unmarshal(raw, &key)
		}
		if err != nil {
			return nil, fmt.Errorf("decode JWK: %w", err)
		}
		keySet.Keys = append(keySet.Keys, key)
	}
	return keySet, nil
}

func decodeMLDSA87JWK(raw []byte) (jose.JSONWebKey, error) {
	var wire struct {
		mldsajose.PublicJWK
		PrivateKey json.RawMessage `json:"priv"`
		KeyID      string          `json:"kid"`
		Use        string          `json:"use"`
		Operations []string        `json:"key_ops"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return jose.JSONWebKey{}, err
	}
	if wire.Algorithm != MLDSA87 || wire.PrivateKey != nil ||
		wire.KeyID == "" || (wire.Use != "" && wire.Use != "sig") ||
		(wire.Operations != nil && (len(wire.Operations) != 1 || wire.Operations[0] != "verify")) {
		return jose.JSONWebKey{}, errors.New("invalid ML-DSA-87 verification key metadata")
	}
	key, err := wire.PublicJWK.Key()
	if err != nil {
		return jose.JSONWebKey{}, fmt.Errorf("import ML-DSA-87 public key: %w", err)
	}
	return jose.JSONWebKey{Algorithm: wire.Algorithm, KeyID: wire.KeyID, Use: wire.Use, Key: mldsa87Verifier{key: key}}, nil
}

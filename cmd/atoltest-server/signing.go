package main

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"atol.sh/sdk-go/internal/mldsajose"
	"github.com/go-jose/go-jose/v4"
)

const defaultSigningAlgorithm = mldsajose.Algorithm

type server struct {
	algorithm    string
	jwk          any
	accessSigner jose.Signer
	idSigner     jose.Signer
}

func newServer(algorithm string) (*server, error) {
	switch algorithm {
	case defaultSigningAlgorithm:
		key, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			return nil, fmt.Errorf("generate ML-DSA-87 fixture key: %w", err)
		}
		digest := sha512.Sum384(key.PublicKey().Bytes())
		kid := "atoltest-" + hex.EncodeToString(digest[:])
		jwk := struct {
			mldsajose.PublicJWK
			KeyID string `json:"kid"`
			Use   string `json:"use"`
		}{PublicJWK: mldsajose.EncodePublicJWK(key.PublicKey()), KeyID: kid, Use: "sig"}
		signingKey := jose.SigningKey{Algorithm: defaultSigningAlgorithm, Key: fixtureSigner{key: key}}
		access, err := newTokenSigner(signingKey, kid, "at+jwt")
		if err != nil {
			return nil, err
		}
		id, err := newTokenSigner(signingKey, kid, "JWT")
		if err != nil {
			return nil, err
		}
		return &server{algorithm: algorithm, jwk: jwk, accessSigner: access, idSigner: id}, nil
	case string(jose.RS256):
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, fmt.Errorf("generate RSA fixture key: %w", err)
		}
		encoded, err := json.Marshal(key.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("marshal RSA public key: %w", err)
		}
		digest := sha256.Sum256(encoded)
		kid := "atoltest-" + hex.EncodeToString(digest[:8])
		jwk := jose.JSONWebKey{Key: &key.PublicKey, KeyID: kid, Algorithm: algorithm, Use: "sig"}
		signer, err := newTokenSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, kid, "")
		if err != nil {
			return nil, err
		}
		return &server{algorithm: algorithm, jwk: jwk, accessSigner: signer}, nil
	default:
		return nil, fmt.Errorf("unsupported fixture signing algorithm")
	}
}

func newTokenSigner(key jose.SigningKey, kid string, typ jose.ContentType) (jose.Signer, error) {
	options := (&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), kid)
	if typ != "" {
		options.WithType(typ)
	}
	signer, err := jose.NewSigner(key, options)
	if err != nil {
		return nil, fmt.Errorf("create fixture signer: %w", err)
	}
	return signer, nil
}

type fixtureSigner struct {
	key *mldsa.PrivateKey
}

// Public returns nil because the fixture publishes its RFC 9964 JWK separately.
func (s fixtureSigner) Public() *jose.JSONWebKey { return nil }

// Algs reports the only algorithm this fixture key can sign.
func (s fixtureSigner) Algs() []jose.SignatureAlgorithm {
	return []jose.SignatureAlgorithm{defaultSigningAlgorithm}
}

// SignPayload signs the JWS transcript with ML-DSA-87.
func (s fixtureSigner) SignPayload(payload []byte, algorithm jose.SignatureAlgorithm) ([]byte, error) {
	if algorithm != defaultSigningAlgorithm {
		return nil, jose.ErrUnsupportedAlgorithm
	}
	return s.key.Sign(nil, payload, nil)
}

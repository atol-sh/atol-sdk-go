// Package encryption derives password-based wrapping keys and opens
// application data encryption keys issued by Atol.
package encryption

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argonTime     = 1
	argonMemory   = 64 * 1024
	argonThreads  = 4
	keyBytes      = 32
	saltBytes     = 16
	v2Prefix      = "v2."
	v2SaltDomain  = "atol.dek.kek-salt.v2"
	v2WrapDomain  = "atol.dek.wrap.v2"
	wrapBlobBytes = 12 + keyBytes + 16
)

// DeriveKEK derives the v2 application-scoped wrapping key from a password.
func DeriveKEK(password, userID, clientID string) ([]byte, error) {
	scope := binary.BigEndian.AppendUint64(nil, uint64(len(userID)))
	scope = append(scope, userID...)
	scope = binary.BigEndian.AppendUint64(scope, uint64(len(clientID)))
	scope = append(scope, clientID...)
	salt, err := hkdf.Key(sha512.New384, scope, nil, v2SaltDomain, saltBytes)
	if err != nil {
		return nil, fmt.Errorf("derive wrapping key salt: %w", err)
	}
	return passwordKEK(password, salt), nil
}

// LegacyKeySource identifies the producer of an unversioned wrapped DEK.
type LegacyKeySource uint8

const (
	// LegacyAtolKey identifies an unversioned DEK emitted by the Atol issuer.
	LegacyAtolKey LegacyKeySource = iota + 1
	// LegacyGoSDKKey identifies an unversioned DEK produced by the old Go SDK.
	LegacyGoSDKKey
)

// DeriveLegacyKEK derives the exact historical KEK for an unversioned blob.
// New writes use DeriveKEK. Select the original producer explicitly because
// the legacy wire encoding cannot reliably distinguish the two profiles.
func DeriveLegacyKEK(password, userID, clientID string, source LegacyKeySource) ([]byte, error) {
	scope := []byte(userID + "|" + clientID)
	var salt []byte
	var err error
	switch source {
	case LegacyAtolKey:
		salt, err = hkdf.Key(sha256.New, []byte("atol-enc-v1"), scope, "kek-salt", saltBytes)
	case LegacyGoSDKKey:
		salt, err = hkdf.Key(sha256.New, scope, nil, "atol-enc-v1", saltBytes)
	default:
		return nil, errors.New("unknown legacy wrapping key source")
	}
	if err != nil {
		return nil, fmt.Errorf("derive legacy wrapping key salt: %w", err)
	}
	return passwordKEK(password, salt), nil
}

func passwordKEK(password string, salt []byte) []byte {
	passwordBytes := []byte(password)
	defer clear(passwordBytes)
	return argon2.IDKey(passwordBytes, salt, argonTime, argonMemory, argonThreads, keyBytes)
}

// WrapDEK returns the v2 authenticated encoding of a 256-bit DEK.
func WrapDEK(dek, kek []byte) (string, error) {
	if len(dek) != keyBytes || len(kek) != keyBytes {
		return "", errors.New("DEK and KEK must be 256 bits")
	}
	aead, err := wrappingCipher(kek)
	if err != nil {
		return "", err
	}
	wrapped := aead.Seal(nil, nil, dek, []byte(v2WrapDomain))
	return v2Prefix + base64.RawURLEncoding.EncodeToString(wrapped), nil
}

// UnwrapDEK authenticates a v2 or historical DEK with its format-specific
// KEK. The unversioned reader accepts original issuer and SDK encodings.
func UnwrapDEK(wrapped string, kek []byte) ([]byte, error) {
	data, v2 := strings.CutPrefix(wrapped, v2Prefix)
	if !v2 {
		return unwrapLegacyDEK(data, kek)
	}
	if len(kek) != keyBytes || len(data) != base64.RawURLEncoding.EncodedLen(wrapBlobBytes) ||
		strings.ContainsAny(data, "\r\n") {
		return nil, errors.New("invalid v2 wrapped DEK or KEK length")
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(data)
	if err != nil {
		return nil, fmt.Errorf("decode wrapped DEK: %w", err)
	}
	aead, err := wrappingCipher(kek)
	if err != nil {
		return nil, err
	}
	dek, err := aead.Open(nil, nil, decoded, []byte(v2WrapDomain))
	if err != nil {
		return nil, fmt.Errorf("authenticate wrapped DEK: %w", err)
	}
	return dek, nil
}

func unwrapLegacyDEK(wrapped string, kek []byte) ([]byte, error) {
	encoding := base64.StdEncoding.Strict()
	if strings.ContainsAny(wrapped, "_-") {
		encoding = base64.RawURLEncoding.Strict()
	} else if len(wrapped)%4 != 0 {
		if strings.ContainsAny(wrapped, "/+") {
			encoding = base64.RawStdEncoding.Strict()
		} else {
			encoding = base64.RawURLEncoding.Strict()
		}
	}
	decoded, err := encoding.DecodeString(wrapped)
	if err != nil {
		return nil, fmt.Errorf("decode legacy wrapped DEK: %w", err)
	}
	aead, err := wrappingCipher(kek)
	if err != nil {
		return nil, fmt.Errorf("initialize legacy AES-GCM: %w", err)
	}
	if len(decoded) < aead.Overhead() {
		return nil, errors.New("legacy wrapped DEK is too short")
	}
	// Historical envelopes already place the nonce before the ciphertext.
	dek, err := aead.Open(nil, nil, decoded, nil)
	if err != nil {
		return nil, fmt.Errorf("authenticate legacy wrapped DEK: %w", err)
	}
	return dek, nil
}

func wrappingCipher(kek []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, fmt.Errorf("initialize AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("initialize AES-GCM: %w", err)
	}
	return gcm, nil
}

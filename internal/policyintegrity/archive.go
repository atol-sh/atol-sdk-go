// Package policyintegrity verifies policy bundle commitments from the control plane.
package policyintegrity

import (
	"bytes"
	"crypto/sha512"
	"errors"
)

// Verify checks the archive commitment before any policy is loaded. An older
// server may omit the digest outside the controlled CNSA profile.
func Verify(archive, digest []byte, required bool) error {
	if len(digest) == 0 && (!required || len(archive) == 0) {
		return nil
	}
	if len(archive) == 0 || len(digest) != sha512.Size {
		return errors.New("invalid SHA-512 policy bundle commitment")
	}
	want := sha512.Sum512(archive)
	if !bytes.Equal(want[:], digest) {
		return errors.New("SHA-512 policy bundle digest mismatch")
	}
	return nil
}

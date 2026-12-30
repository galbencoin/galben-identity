package identity

import (
	"crypto/rand"
	"errors"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// PrivateKey wraps the CIRCL key so that other modules do not depend on that
// library. The zero value is not usable.
type PrivateKey struct{ key *mldsa87.PrivateKey }

// ErrSignature deliberately does not say which part of the check failed.
var ErrSignature = errors.New("invalid ML-DSA-87 key, context or signature")

// GenerateKey creates a random key from the system entropy source.
func GenerateKey() (*PrivateKey, error) {
	_, sk, err := mldsa87.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &PrivateKey{key: sk}, nil
}

// Bytes returns the expanded private key. Treat the result as a secret.
func (sk *PrivateKey) Bytes() [PrivateKeySize]byte {
	var out [PrivateKeySize]byte
	sk.key.Pack(&out)
	return out
}

// PublicKey returns the packed public key.
func (sk *PrivateKey) PublicKey() PublicKey {
	var out PublicKey
	sk.key.Public().(*mldsa87.PublicKey).Pack(&out)
	return out
}

// validContext limits signing to the known domains. A signature made for one
// purpose cannot be presented as another.
func validContext(ctx string) bool {
	return ctx == MonetaryTransferContext || ctx == StakeDepositContext || ctx == BlockContext
}

// Sign signs message under one of the protocol contexts. Signing is
// randomized, so two signatures of the same message differ.
func (sk *PrivateKey) Sign(message []byte, ctx string) (Signature, error) {
	var sig Signature
	if sk == nil || sk.key == nil || !validContext(ctx) {
		return sig, ErrSignature
	}
	err := mldsa87.SignTo(sk.key, message, []byte(ctx), true, sig[:])
	return sig, err
}

// Verify checks a signature with the same context that was used to sign.
func Verify(key PublicKey, message []byte, ctx string, sig Signature) error {
	if !validContext(ctx) {
		return ErrSignature
	}
	var pk mldsa87.PublicKey
	pk.Unpack(&key)
	if !mldsa87.Verify(&pk, message, []byte(ctx), sig[:]) {
		return ErrSignature
	}
	return nil
}

// Valid reports whether the private key has been initialized.
func (sk *PrivateKey) Valid() bool { return sk != nil && sk.key != nil }

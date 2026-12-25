package identity

import (
	"crypto/rand"
	"errors"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

type PrivateKey struct{ key *mldsa87.PrivateKey }

var ErrSignature = errors.New("invalid ML-DSA-87 key, context or signature")

func GenerateKey() (*PrivateKey, error) {
	_, sk, err := mldsa87.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &PrivateKey{key: sk}, nil
}

func (sk *PrivateKey) Bytes() [PrivateKeySize]byte {
	var out [PrivateKeySize]byte
	sk.key.Pack(&out)
	return out
}

func (sk *PrivateKey) PublicKey() PublicKey {
	var out PublicKey
	sk.key.Public().(*mldsa87.PublicKey).Pack(&out)
	return out
}

func validContext(ctx string) bool {
	return ctx == MonetaryTransferContext || ctx == StakeDepositContext || ctx == BlockContext
}

func (sk *PrivateKey) Sign(message []byte, ctx string) (Signature, error) {
	var sig Signature
	if sk == nil || sk.key == nil || !validContext(ctx) {
		return sig, ErrSignature
	}
	err := mldsa87.SignTo(sk.key, message, []byte(ctx), true, sig[:])
	return sig, err
}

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

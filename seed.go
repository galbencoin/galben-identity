package identity

import "github.com/cloudflare/circl/sign/mldsa/mldsa87"

const SeedSize = mldsa87.SeedSize

// NewKeyFromSeed reconstructs the signing key without storing the seed.
func NewKeyFromSeed(seed [SeedSize]byte) *PrivateKey {
	defer clear(seed[:])
	_, sk := mldsa87.NewKeyFromSeed(&seed)
	return &PrivateKey{key: sk}
}

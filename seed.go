package identity

import "github.com/cloudflare/circl/sign/mldsa/mldsa87"

// SeedSize is the length in bytes of the seed that determines a key pair.
const SeedSize = mldsa87.SeedSize

// NewKeyFromSeed derives a signing key and clears its local copy of the seed.
// CIRCL v1.6.5 retains a separate copy in the returned private key.
func NewKeyFromSeed(seed [SeedSize]byte) *PrivateKey {
	defer clear(seed[:])
	_, sk := mldsa87.NewKeyFromSeed(&seed)
	return &PrivateKey{key: sk}
}

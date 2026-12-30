// Recovery of keys from fixed seeds.

package identity

import (
	"crypto/mldsa"
	"encoding/hex"
	"testing"
)

func TestSeedRecovery(t *testing.T) {
	seed := [SeedSize]byte{1}
	a, b := NewKeyFromSeed(seed), NewKeyFromSeed(seed)
	if a.PublicKey() != b.PublicKey() {
		t.Fatal("seed recovery failed")
	}
	msg := []byte("test")
	sig, err := a.Sign(msg, MonetaryTransferContext)
	if err != nil {
		t.Fatal(err)
	}
	if err = Verify(b.PublicKey(), msg, MonetaryTransferContext, sig); err != nil {
		t.Fatal(err)
	}
}

// Public test vectors only. The last four come from galben-wallet/testdata/derivation-v1.json.
func TestSeedVectors(t *testing.T) {
	for _, tc := range []struct {
		name, seed, address string
	}{
		{
			"synthetic",
			"0100000000000000000000000000000000000000000000000000000000000000",
			"glb1D5w7CdFIh6NIwg0YdyHhmF7IxVVmQpJ69cn3VcjPxEWl_tq578zzLra7uIwmNnFNjvuU4A",
		},
		{
			"wallet-0",
			"ca8aea8bd0acb792350bcd5064202409faba7645994ec7fc267ab10744d7ea63",
			"glb1mWo4uheSsQc-Ziq8mFSUFg6KQ9RIQtf9rWZ44H-aLr9pz2gVd2f132uUn94hIcI8b7fgXA",
		},
		{
			"wallet-1",
			"6c385a56a42f72fcbabe83ba3ce053dad8141bffdc133576abeda9068cc842f0",
			"glb1tPoZXqql1wO8CHj11iki1Jm9lxQN4mbc-ATu_F5JKwJmbENkjeBO0mjw6FvCw6sgeOcqQg",
		},
		{
			"wallet-100",
			"2116d0f05220f72bf2b633479f3831be68694ee7db61896bf1591a5ee997d882",
			"glb1kUR6RBGaqjCJczZiAps4laCi0-WhVkq_EOgvMcFP6tO8bYnEVXWiqXY-_VM67X2ukzZ9lA",
		},
		{
			"wallet-4294967297",
			"c171eef6e694c137be60c1600b6c57c78b440f50e96e6204f5c2aeed3ebad8c8",
			"glb1mLay-aCRe_A31eCaLbuVvFHyAHqmXijQN5_5L2WoRxd7oW9bTA6fFVtDiq59mBT_wYhhQw",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seed, err := hex.DecodeString(tc.seed)
			if err != nil || len(seed) != SeedSize {
				t.Fatal("invalid test vector")
			}
			ref, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
			if err != nil {
				t.Fatal(err)
			}
			sk := NewKeyFromSeed([SeedSize]byte(seed))
			if !sk.Valid() || sk.PublicKey() != PublicKey(ref.PublicKey().Bytes()) {
				t.Fatal("public key differs from crypto/mldsa")
			}
			address := DeriveAddress(sk.PublicKey())
			if text, err := EncodeAddress(address); err != nil || text != tc.address {
				t.Fatal("unexpected derived address", err)
			}
			if got, err := DecodeAddress(tc.address); err != nil || got != address {
				t.Fatal("address decoding failed", err)
			}
		})
	}
}

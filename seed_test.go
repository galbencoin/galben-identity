package identity

import "testing"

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

package identity

import (
	"crypto/mldsa"
	"testing"
)

func TestAddressVector(t *testing.T) {
	const expected = "glb1AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vBxFQFQ"
	var a Address
	for i := range a {
		a[i] = byte(i)
	}
	if s, err := EncodeAddress(a); err != nil || s != expected {
		t.Fatal(s, err)
	}
	if got, err := DecodeAddress(expected); err != nil || got != a {
		t.Fatal(got, err)
	}
	if _, err := EncodeAddress(Address{}); err == nil {
		t.Fatal("zero address")
	}
	for _, s := range []string{"", expected + "=", "GLB1" + expected[4:], expected[:73] + "R", expected[:68] + "AAAAAA", expected[:10] + "!" + expected[11:]} {
		if _, err := DecodeAddress(s); err == nil {
			t.Fatal(s)
		}
	}
}

func TestMLDSA87Interop(t *testing.T) {
	sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := sk.PublicKey()
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pub[:])
	if err != nil || len(sk.Bytes()) != PrivateKeySize {
		t.Fatal(err)
	}
	msg := []byte("Galben")
	for _, ctx := range []string{BlockContext, StakeDepositContext, MonetaryTransferContext} {
		sig, err := sk.Sign(msg, ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := mldsa.Verify(pk, msg, sig[:], &mldsa.Options{Context: ctx}); err != nil {
			t.Fatal(err)
		}
		if err := Verify(pub, msg, ctx, sig); err != nil {
			t.Fatal(err)
		}
		sig[0] ^= 1
		if Verify(pub, msg, ctx, sig) == nil {
			t.Fatal("tampered signature")
		}
	}
	other, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := other.Sign(nil, msg, &mldsa.Options{Context: BlockContext})
	if err != nil {
		t.Fatal(err)
	}
	key := PublicKey(other.PublicKey().Bytes())
	if err := Verify(key, msg, BlockContext, Signature(raw)); err != nil {
		t.Fatal(err)
	}
	if Verify(key, msg, StakeDepositContext, Signature(raw)) == nil {
		t.Fatal("cross-context signature")
	}
	if _, err := sk.Sign(msg, ""); err == nil {
		t.Fatal("empty context")
	}
}

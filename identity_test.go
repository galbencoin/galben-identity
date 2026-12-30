// Addresses, keys and signatures, compared with the standard library.

package identity

import (
	"crypto/mldsa"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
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
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("Galben")
	for _, tc := range []struct {
		ctx, expected string
	}{
		{BlockContext, "GALBEN_BLOCK"},
		{StakeDepositContext, "GALBEN_STAKE_DEPOSIT"},
		{MonetaryTransferContext, "GALBEN_MONETARY_TRANSFER"},
	} {
		ctx := tc.ctx
		sig, err := sk.Sign(msg, ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := mldsa.Verify(pk, msg, sig[:], &mldsa.Options{Context: tc.expected}); err != nil {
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

func TestZeroAddressChecksum(t *testing.T) {
	const zero = "glb1AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAFVReAQ"
	if a, err := DecodeAddress(zero); err != ErrAddress || a != (Address{}) {
		t.Fatal("zero address with valid checksum accepted")
	}
}

func TestAddressLength(t *testing.T) {
	text, err := EncodeAddress(Address{1})
	if err != nil {
		t.Fatal(err)
	}
	for n := range text {
		if a, err := DecodeAddress(text[:n]); err != ErrAddress || a != (Address{}) {
			t.Fatal("truncated address accepted", n)
		}
	}
	if _, err := DecodeAddress(text + "A"); err != ErrAddress {
		t.Fatal("extended address accepted")
	}
	if a, err := DecodeAddress(text); err != nil || a != (Address{1}) {
		t.Fatal(a, err)
	}
}

func TestPrivateKeyBytes(t *testing.T) {
	sk := NewKeyFromSeed([SeedSize]byte{1})
	packed := sk.Bytes()
	defer clear(packed[:])
	var restored mldsa87.PrivateKey
	restored.Unpack(&packed)
	var pub PublicKey
	restored.Public().(*mldsa87.PublicKey).Pack(&pub)
	if pub != sk.PublicKey() {
		t.Fatal("public key changed after unpacking")
	}
	var expected [PrivateKeySize]byte
	defer clear(expected[:])
	sk.key.Pack(&expected)
	if packed != expected {
		t.Fatal("private key encoding differs from CIRCL")
	}
}

func TestUninitializedKey(t *testing.T) {
	for _, sk := range []*PrivateKey{nil, {}} {
		if sk.Valid() {
			t.Fatal("uninitialized key reported as valid")
		}
		if sig, err := sk.Sign([]byte("test"), BlockContext); err != ErrSignature || sig != (Signature{}) {
			t.Fatal("uninitialized signing key accepted")
		}
	}
}

func TestUnsupportedContexts(t *testing.T) {
	seed := [SeedSize]byte{1}
	sk := NewKeyFromSeed(seed)
	ref, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed[:])
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("Galben")
	for _, ctx := range []string{"", "GALBEN"} {
		if _, err := sk.Sign(msg, ctx); err != ErrSignature {
			t.Fatal("unsupported signing context", ctx)
		}
		opts := &mldsa.Options{Context: ctx}
		raw, err := ref.Sign(nil, msg, opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := mldsa.Verify(ref.PublicKey(), msg, raw, opts); err != nil {
			t.Fatal(err)
		}
		if Verify(sk.PublicKey(), msg, ctx, Signature(raw)) != ErrSignature {
			t.Fatal("unsupported verification context", ctx)
		}
	}
}

func TestConcurrentSigning(t *testing.T) {
	sk := NewKeyFromSeed([SeedSize]byte{1})
	pub := sk.PublicKey()
	for _, ctx := range []string{BlockContext, StakeDepositContext, MonetaryTransferContext} {
		t.Run(ctx, func(t *testing.T) {
			t.Parallel()
			for i := range 8 {
				msg := []byte{byte(i)}
				sig, err := sk.Sign(msg, ctx)
				if err != nil {
					t.Fatal(err)
				}
				if sk.PublicKey() != pub || Verify(pub, msg, ctx, sig) != nil {
					t.Fatal("inconsistent key or signature")
				}
			}
		})
	}
}

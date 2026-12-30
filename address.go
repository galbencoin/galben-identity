// Package identity provides ML-DSA-87 keys, signatures and Galben addresses.
package identity

import (
	"encoding/base64"
	"errors"
	"strings"

	"galben.org/node/internal/crypto"
)

// Fixed-size arrays make these values comparable and usable as map keys.
type Address = [AddressSize]byte
type PublicKey = [PublicKeySize]byte
type Signature = [SignatureSize]byte

// ErrAddress reports text or bytes that are not a canonical address.
var ErrAddress = errors.New("invalid Galben address")

// DeriveAddress returns the SHA3-384 digest of the public key.
func DeriveAddress(key PublicKey) Address { return crypto.SHA3Sum384(key[:]) }

// EncodeAddress returns the canonical text: prefix, address and checksum. It
// rejects the all-zero address.
func EncodeAddress(a Address) (string, error) {
	if a == (Address{}) {
		return "", ErrAddress
	}
	digest := crypto.SHA3Sum384(append([]byte(AddressPrefix), a[:]...))
	enc := base64.RawURLEncoding
	return AddressPrefix + enc.EncodeToString(a[:]) + enc.EncodeToString(digest[:ChecksumSize]), nil
}

// DecodeAddress parses canonical text only. Any other spelling of the same
// bytes returns ErrAddress.
func DecodeAddress(text string) (Address, error) {
	var a Address
	if len(text) != EncodedAddressSize || !strings.HasPrefix(text, AddressPrefix) {
		return a, ErrAddress
	}
	// Strict rejects nonzero padding bits, and the later comparison covers
	// the checksum characters.
	body := text[len(AddressPrefix) : len(AddressPrefix)+EncodedAddressBodySize]
	n, err := base64.RawURLEncoding.Strict().Decode(a[:], []byte(body))
	if err != nil || n != AddressSize {
		return Address{}, ErrAddress
	}
	// Comparing the complete canonical encoding checks the checksum and padding.
	canonical, err := EncodeAddress(a)
	if err != nil || canonical != text {
		return Address{}, ErrAddress
	}
	return a, nil
}

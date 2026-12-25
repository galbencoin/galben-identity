package identity

import (
	"encoding/base64"
	"errors"
	"strings"

	"galben.org/node/internal/crypto"
)

type Address = [AddressSize]byte
type PublicKey = [PublicKeySize]byte
type Signature = [SignatureSize]byte

var ErrAddress = errors.New("invalid Galben address")

func DeriveAddress(key PublicKey) Address { return crypto.SHA3Sum384(key[:]) }

func EncodeAddress(a Address) (string, error) {
	if a == (Address{}) {
		return "", ErrAddress
	}
	digest := crypto.SHA3Sum384(append([]byte(AddressPrefix), a[:]...))
	enc := base64.RawURLEncoding
	return AddressPrefix + enc.EncodeToString(a[:]) + enc.EncodeToString(digest[:ChecksumSize]), nil
}

func DecodeAddress(text string) (Address, error) {
	var a Address
	if len(text) != EncodedAddressSize || !strings.HasPrefix(text, AddressPrefix) {
		return a, ErrAddress
	}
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

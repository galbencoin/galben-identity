# galben-identity

Provides Galben cryptographic identities, signatures and addresses.

This repository is an internal Go module of the Galben node (`galben.org/node/internal/identity`).

## Features

- ML-DSA-87 key generation, signing and verification
- Deterministic key recovery from a 32-byte seed
- Address derivation from public keys
- Address encoding and decoding

## Key handling

Use `GenerateKey` or `NewKeyFromSeed` to initialize a private key. Check
`Valid()` before calling `PublicKey()` or `Bytes()` on a key that might be
nil or uninitialized. `Sign` returns `ErrSignature` for such keys.

`NewKeyFromSeed` clears its local copy of the seed. The caller owns the
original array. CIRCL v1.6.5 keeps a separate copy in the private key.
Treat the seed and the 4,896-byte expanded key returned by `Bytes()` as
secret. The fixed seeds in the tests are public test data.

### Sizes

| Value | Bytes |
|---|---:|
| Seed | 32 |
| Private key (expanded) | 4,896 |
| Public key | 2,592 |
| Signature | 4,627 |

## Signing contexts

`Sign` and `Verify` accept only these exact context strings and return
`ErrSignature` for any other value. Use the same context for both operations.

| Constant | Context |
|---|---|
| `BlockContext` | `GALBEN_BLOCK` |
| `StakeDepositContext` | `GALBEN_STAKE_DEPOSIT` |
| `MonetaryTransferContext` | `GALBEN_MONETARY_TRANSFER` |

## Addresses

`DeriveAddress` computes SHA3-384 over the public key. The canonical
74-character representation consists of the prefix `glb1`, the 48-byte
address encoded in 64 characters, and a 4-byte checksum encoded in six
characters. Both fields use unpadded Base64URL. The checksum is the first
four bytes of SHA3-384 over the prefix followed by the raw address.
The all-zero address is invalid even with a matching checksum.

`EncodeAddress` and `DecodeAddress` convert between both forms.
`DecodeAddress` accepts only the canonical text and returns `ErrAddress`
otherwise. A valid checksum does not prove that anyone controls the address.

## Flow

```text
seed or system entropy -> PrivateKey -> PublicKey -> DeriveAddress -> Address
                              |                                         |
                         Sign(message, context)                  EncodeAddress
                              |                                         |
                         Verify(key, message, context, signature)   "glb1..."
```

## Ports and adapters

This module wraps CIRCL. No other module imports the signature library directly.

| Side | Counterpart | Detail |
| --- | --- | --- |
| Outbound | `github.com/cloudflare/circl/sign/mldsa/mldsa87` | ML-DSA-87 implementation, used only in `keys.go` and `seed.go` |
| Outbound | `galben-crypto` | SHA3-384 for addresses and checksums |
| Implemented port | `block.Signer` in `galben-block` | `*PrivateKey` has the `PublicKey` and `Sign` methods that the port requires. An external signer can take its place. |
| Consumers | `galben-transaction`, `galben-block`, `galben-poas-asr`, `galben-state`, `galben-validation`, `galben-mining`, `galben-node` and others | Keys, addresses and signature checks |

## Example

Save this as `example_test.go` in this directory and run `go test -run Example`.

```go
package identity_test

import (
	"fmt"

	"galben.org/node/internal/identity"
)

func Example() {
	key, err := identity.GenerateKey()
	if err != nil {
		panic(err)
	}
	public := key.PublicKey()
	text, _ := identity.EncodeAddress(identity.DeriveAddress(public))
	address, err := identity.DecodeAddress(text)
	fmt.Println(len(text), text[:4], address == identity.DeriveAddress(public), err)

	message := []byte("block hash")
	signature, _ := key.Sign(message, identity.BlockContext)
	fmt.Println(identity.Verify(public, message, identity.BlockContext, signature))
	fmt.Println(identity.Verify(public, message, identity.StakeDepositContext, signature))
	// Output:
	// 74 glb1 true <nil>
	// <nil>
	// invalid ML-DSA-87 key, context or signature
}
```

## Requirements

- Go 1.27.4 or later, as specified in `go.mod`.
- The `galben-crypto` and CIRCL versions pinned in `go.mod`, from the module cache or a configured proxy. The sibling `galben-crypto` checkout can replace the pinned version in a local Go workspace.

## Build

This is a library, so `go build` only checks that it compiles:

```sh
GOWORK=off go build ./...
```

## Testing

With the required module versions available, run from this directory:

```sh
GOWORK=off go test -count=1 ./...
```

To use local sources, run from the common parent of both repositories.
If a workspace already exists, replace `go work init` with `go work use`.

```sh
go work init ./galben-identity ./galben-crypto
cd galben-identity
go test -count=1 -cover ./...
go test -race -shuffle=on -count=1 ./...
go test -race -shuffle=on -count=1 -tags=testnet ./...
```

The recovery tests compare public keys with Go's `crypto/mldsa` and check
fixed addresses, including four vectors from the wallet test suite. The
vectors are embedded so the tests run independently of the wallet and RPC
repositories.

## License

Released into the public domain under the Unlicense. See [LICENSE](LICENSE) for details.

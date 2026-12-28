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

## Signing contexts

`Sign` and `Verify` accept only these exact context strings. Use the same
context for both operations.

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

## Requirements

- Go 1.27.4 or later, as specified in `go.mod`.
- The sibling `galben-crypto` module in a Go workspace, or access to the module versions in `go.mod`.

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

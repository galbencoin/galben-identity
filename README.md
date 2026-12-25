# galben-identity

Provides Galben cryptographic identities, signatures and addresses.

This repository is an internal Go module of the Galben node (`galben.org/node/internal/identity`).

## Features

- ML-DSA-87 key generation, signing and verification
- Address derivation from public keys
- Address encoding and decoding

## Requirements

- Go 1.27.4 or later, as specified in `go.mod`.
- The related Galben modules in sibling directories, using the shared Go workspace.

## Testing

Run from this repository directory:

```sh
go test ./...
```

## License

Released into the public domain under the Unlicense. See [LICENSE](LICENSE) for details.

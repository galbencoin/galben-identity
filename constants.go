package identity

// Sizes, text format and signing domains. They are part of the protocol.
const (
	// ML-DSA-87 key and signature sizes in bytes.
	PrivateKeySize = 4_896
	PublicKeySize  = 2_592
	SignatureSize  = 4_627

	// Binary address and checksum sizes in bytes.
	AddressSize  = 48
	ChecksumSize = 4

	// Address prefix and unpadded Base64URL lengths in characters.
	AddressPrefix          = "glb1"
	EncodedAddressBodySize = 64
	EncodedChecksumSize    = 6
	EncodedAddressSize     = len(AddressPrefix) + EncodedAddressBodySize + EncodedChecksumSize

	// ML-DSA-87 signing contexts.
	MonetaryTransferContext = "GALBEN_MONETARY_TRANSFER"
	StakeDepositContext     = "GALBEN_STAKE_DEPOSIT"
	BlockContext            = "GALBEN_BLOCK"
)

// Package siwe implements Sign in with Ethereum (EIP-4361).
//
// This is a Go port of the canonical TypeScript library
// (@signinwithethereum/siwe). It supports message parsing, construction,
// EIP-191 signature verification, and (opt-in) EIP-1271 contract-wallet
// verification through an external signer interface.
package siwe

import (
	"context"
	"crypto/ecdsa"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
)

// NewMessage constructs a Message from explicit fields, applying the same
// validation as ParseMessage. Optional fields are passed via the options map
// with the same keys as the TS/Python APIs (`statement`, `chainId`,
// `issuedAt`, `expirationTime`, `notBefore`, `requestId`, `resources`,
// `scheme`). Values may be typed (int, string, *string, []string, time.Time)
// or passed through from JSON decoding (float64 for numbers).
func NewMessage(domain, address, uri, nonce string, options map[string]interface{}) (*Message, error) {
	return InitMessage(domain, address, uri, nonce, options)
}

// InitMessage is retained for backward compatibility; prefer NewMessage.
func InitMessage(domain, address, uri, nonce string, options map[string]interface{}) (*Message, error) {
	m := &Message{
		Domain:  domain,
		URI:     uri,
		Version: "1",
		Nonce:   nonce,
		ChainID: 1,
	}

	if v, ok := options["version"]; ok {
		s, err := asString(v, "version")
		if err != nil {
			return nil, err
		}
		if s != nil {
			m.Version = *s
		}
	}

	// address: accept with 0x prefix, validate EIP-55 where applicable.
	if err := applyAddress(m, address); err != nil {
		return nil, err
	}

	if v, ok := options["scheme"]; ok {
		s, err := asString(v, "scheme")
		if err != nil {
			return nil, err
		}
		if s != nil {
			m.Scheme = s
		}
	}

	if v, ok := options["statement"]; ok {
		s, err := asString(v, "statement")
		if err != nil {
			return nil, err
		}
		m.Statement = s
	}

	if v, ok := options["chainId"]; ok {
		c, err := asInt(v, "chainId")
		if err != nil {
			return nil, err
		}
		m.ChainID = c
	}

	if v, ok := options["issuedAt"]; ok {
		t, err := asTimestamp(v, "issuedAt")
		if err != nil {
			return nil, err
		}
		if t != nil {
			m.IssuedAt = *t
		}
	}
	if m.IssuedAt == "" {
		m.IssuedAt = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	}

	if v, ok := options["expirationTime"]; ok {
		t, err := asTimestamp(v, "expirationTime")
		if err != nil {
			return nil, err
		}
		m.ExpirationTime = t
	}

	if v, ok := options["notBefore"]; ok {
		t, err := asTimestamp(v, "notBefore")
		if err != nil {
			return nil, err
		}
		m.NotBefore = t
	}

	if v, ok := options["requestId"]; ok {
		s, err := asString(v, "requestId")
		if err != nil {
			return nil, err
		}
		m.RequestID = s
	}

	if v, ok := options["resources"]; ok {
		rs, err := asStrings(v, "resources")
		if err != nil {
			return nil, err
		}
		if rs != nil {
			m.Resources = rs
			m.resourcesSet = true
		}
	}

	if err := m.Validate(); err != nil {
		return nil, err
	}
	return m, nil
}

func applyAddress(m *Message, address string) error {
	if address == "" {
		return newErrorWith(ErrInvalidAddress, "0x + 40 hex", "")
	}
	if !strings.HasPrefix(address, "0x") || len(address) != 42 {
		return newErrorWith(ErrInvalidAddress, "0x + 40 hex", address)
	}
	hexPart := address[2:]
	for i := 0; i < len(hexPart); i++ {
		if !isHEXDIG(hexPart[i]) {
			return newErrorWith(ErrInvalidAddress, "hex characters", address)
		}
	}
	b, err := hex.DecodeString(hexPart)
	if err != nil || len(b) != 20 {
		return newErrorWith(ErrInvalidAddress, "valid hex", address)
	}
	copy(m.Address[:], b)
	switch classifyAddressCase(hexPart) {
	case "mixed":
		if !isEIP55(address) {
			return newErrorWith(ErrInvalidAddress, "EIP-55 checksum", address)
		}
	case "upper", "lower":
		raw := hexPart
		m.AddressRaw = &raw
		m.Warnings = append(m.Warnings, fmt.Sprintf("address is not EIP-55 checksummed - %s", address))
	}
	return nil
}

// Option type coercions to support JSON-decoded inputs and typed inputs alike.

func asString(v interface{}, key string) (*string, error) {
	switch x := v.(type) {
	case nil:
		return nil, nil
	case string:
		s := x
		return &s, nil
	case *string:
		return copyStringPtr(x), nil
	}
	return nil, newErrorWith(ErrInvalidParams, "string for "+key, fmt.Sprintf("%T", v))
}

func asInt(v interface{}, key string) (int, error) {
	switch x := v.(type) {
	case int:
		return x, nil
	case int64:
		return int(x), nil
	case float64:
		return int(x), nil
	case string:
		n, err := strconv.Atoi(x)
		if err != nil {
			return 0, newErrorWith(ErrInvalidParams, "integer for "+key, x)
		}
		return n, nil
	}
	return 0, newErrorWith(ErrInvalidParams, "integer for "+key, fmt.Sprintf("%T", v))
}

func asTimestamp(v interface{}, key string) (*string, error) {
	switch x := v.(type) {
	case nil:
		return nil, nil
	case time.Time:
		s := x.UTC().Format("2006-01-02T15:04:05.000Z")
		return &s, nil
	case *time.Time:
		if x == nil {
			return nil, nil
		}
		s := x.UTC().Format("2006-01-02T15:04:05.000Z")
		return &s, nil
	case string:
		if !isValidISO8601(x) {
			return nil, newErrorWith(ErrInvalidTimeFormat, "ISO 8601 for "+key, x)
		}
		s := x
		return &s, nil
	case *string:
		if x == nil {
			return nil, nil
		}
		if !isValidISO8601(*x) {
			return nil, newErrorWith(ErrInvalidTimeFormat, "ISO 8601 for "+key, *x)
		}
		s := *x
		return &s, nil
	}
	return nil, newErrorWith(ErrInvalidParams, "ISO 8601 string or time.Time for "+key, fmt.Sprintf("%T", v))
}

func asStrings(v interface{}, key string) ([]string, error) {
	switch x := v.(type) {
	case nil:
		return nil, nil
	case []string:
		out := make([]string, len(x))
		copy(out, x)
		return out, nil
	case []interface{}:
		out := make([]string, len(x))
		for i, item := range x {
			s, ok := item.(string)
			if !ok {
				return nil, newErrorWith(ErrInvalidParams, "string in "+key, fmt.Sprintf("%T", item))
			}
			out[i] = s
		}
		return out, nil
	}
	return nil, newErrorWith(ErrInvalidParams, "[]string for "+key, fmt.Sprintf("%T", v))
}

// EIP191Hash returns the EIP-191 personal-message hash of the prepared message.
func (m *Message) EIP191Hash() common.Hash {
	data := []byte(m.String())
	return crypto.Keccak256Hash([]byte(fmt.Sprintf("\x19Ethereum Signed Message:\n%d%s", len(data), data)))
}

// eip191Hash is kept for backward compatibility (lowercase name referenced by old tests).
func (m *Message) eip191Hash() common.Hash { return m.EIP191Hash() }

// VerifyEIP191 verifies a 65-byte EOA signature (hex encoded, with or without 0x
// prefix) against the message. Returns the recovered ECDSA public key on success.
func (m *Message) VerifyEIP191(signature string) (*ecdsa.PublicKey, error) {
	if signature == "" {
		return nil, newErrorWith(ErrInvalidSignature, "signature", "")
	}
	sig, err := hexutil.Decode(signatureEnsurePrefix(signature))
	if err != nil {
		return nil, newErrorWith(ErrInvalidSignature, "hex-encoded signature", signature)
	}
	if len(sig) != 65 {
		return nil, newErrorWith(ErrInvalidSignature, "65-byte signature", fmt.Sprintf("%d bytes", len(sig)))
	}
	// Normalize the recovery byte: accept 27/28 or 0/1.
	sig[64] %= 27
	if sig[64] > 1 {
		return nil, newErrorWith(ErrInvalidSignature, "valid recovery byte", fmt.Sprintf("%d", sig[64]))
	}
	pub, err := crypto.SigToPub(m.EIP191Hash().Bytes(), sig)
	if err != nil {
		return nil, newErrorWith(ErrInvalidSignature, "recoverable signature", signature)
	}
	if crypto.PubkeyToAddress(*pub) != m.Address {
		return nil, newErrorWith(ErrInvalidSignature, m.Address.Hex(), crypto.PubkeyToAddress(*pub).Hex())
	}
	return pub, nil
}

func signatureEnsurePrefix(s string) string {
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		return s
	}
	return "0x" + s
}

// VerifyParams carries optional binding checks performed during Verify.
type VerifyParams struct {
	// Scheme binding. If non-nil, the message's scheme must match exactly.
	Scheme *string
	// Domain binding. Required.
	Domain *string
	// Nonce binding. Required.
	Nonce *string
	// URI binding. Optional (required in strict mode).
	URI *string
	// ChainID binding. Optional (required in strict mode).
	ChainID *int
	// RequestID binding. Optional.
	RequestID *string
	// Timestamp for time-window checks. Nil uses the current time.
	Time *time.Time
}

// VerifyOptions configures verification.
type VerifyOptions struct {
	// ContractVerifier, if non-nil, is consulted for EIP-1271 / EIP-6492
	// contract-wallet signatures when the ECDSA recovery path does not match.
	ContractVerifier ContractSignatureVerifier
	// Strict additionally requires URI and ChainID bindings.
	Strict bool
}

// ContractSignatureVerifier is the pluggable backend for smart-contract wallet
// signature verification (EIP-1271 and EIP-6492). The Go library does not
// ship a built-in RPC client because choice of client (ethclient, web3go,
// gnosis-safe-sdk, etc.) is environment-specific; implementations typically
// wrap go-ethereum's ethclient.
type ContractSignatureVerifier interface {
	// VerifyContractSignature reports whether `sig` is a valid signature of
	// `hash` (the EIP-191 prehash) for `address` on `chainID`. Implementations
	// should return (false, err) for transport errors distinct from a simple
	// "not valid" result.
	VerifyContractSignature(ctx context.Context, address common.Address, hash common.Hash, sig []byte, chainID int) (bool, error)
}

// VerifyResult is returned by Verify. ECDSAPublicKey is populated on a
// successful EOA recovery; ContractVerified is true when EIP-1271/6492
// verification succeeded.
type VerifyResult struct {
	ECDSAPublicKey   *ecdsa.PublicKey
	ContractVerified bool
}

// VerifyWith runs full verification (binding checks + signature) using the
// supplied params and options. The signature is a hex string (with or without
// 0x prefix).
func (m *Message) VerifyWith(ctx context.Context, signature string, params VerifyParams, opts VerifyOptions) (*VerifyResult, error) {
	if params.Domain == nil {
		return nil, newError(ErrMissingDomain)
	}
	if params.Nonce == nil {
		return nil, newError(ErrMissingNonce)
	}
	if opts.Strict {
		if params.URI == nil {
			return nil, newError(ErrMissingURI)
		}
		if params.ChainID == nil {
			return nil, newError(ErrMissingChainID)
		}
	}

	if params.Scheme != nil {
		got := ""
		if m.Scheme != nil {
			got = *m.Scheme
		}
		if *params.Scheme != got {
			return nil, newErrorWith(ErrSchemeMismatch, *params.Scheme, got)
		}
	}
	if *params.Domain != m.Domain {
		return nil, newErrorWith(ErrDomainMismatch, *params.Domain, m.Domain)
	}
	if *params.Nonce != m.Nonce {
		return nil, newErrorWith(ErrNonceMismatch, *params.Nonce, m.Nonce)
	}
	if params.URI != nil && *params.URI != m.URI {
		return nil, newErrorWith(ErrURIMismatch, *params.URI, m.URI)
	}
	if params.ChainID != nil && *params.ChainID != m.ChainID {
		return nil, newErrorWith(ErrChainIDMismatch, strconv.Itoa(*params.ChainID), strconv.Itoa(m.ChainID))
	}
	if params.RequestID != nil {
		got := ""
		if m.RequestID != nil {
			got = *m.RequestID
		}
		if *params.RequestID != got {
			return nil, newErrorWith(ErrRequestIDMismatch, *params.RequestID, got)
		}
	}

	// Time window
	when := time.Now().UTC()
	if params.Time != nil {
		when = *params.Time
	}
	if _, err := m.ValidAt(when); err != nil {
		return nil, err
	}

	// Try EOA recovery first for 65-byte signatures.
	pub, eoaErr := m.VerifyEIP191(signature)
	if eoaErr == nil {
		return &VerifyResult{ECDSAPublicKey: pub}, nil
	}

	// Fall back to contract-wallet verification if configured.
	if opts.ContractVerifier != nil {
		sig, err := hexutil.Decode(signatureEnsurePrefix(signature))
		if err != nil {
			return nil, newErrorWith(ErrInvalidSignature, "hex-encoded signature", signature)
		}
		ok, err := opts.ContractVerifier.VerifyContractSignature(ctx, m.Address, m.EIP191Hash(), sig, m.ChainID)
		if err != nil {
			return nil, err
		}
		if ok {
			return &VerifyResult{ContractVerified: true}, nil
		}
	}
	return nil, eoaErr
}

// Verify is retained for backward compatibility with the previous signature
// `Verify(signature, domain, nonce, timestamp)`. Prefer VerifyWith for full
// functionality.
func (m *Message) Verify(signature string, domain *string, nonce *string, timestamp *time.Time) (*ecdsa.PublicKey, error) {
	// Legacy callers pass nil for domain/nonce; match prior behavior by only
	// enforcing time/window checks and EOA recovery.
	if timestamp != nil {
		if _, err := m.ValidAt(*timestamp); err != nil {
			return nil, err
		}
	} else {
		if _, err := m.ValidNow(); err != nil {
			return nil, err
		}
	}
	if domain != nil && *domain != m.Domain {
		return nil, newErrorWith(ErrDomainMismatch, *domain, m.Domain)
	}
	if nonce != nil && *nonce != m.Nonce {
		return nil, newErrorWith(ErrNonceMismatch, *nonce, m.Nonce)
	}
	return m.VerifyEIP191(signature)
}

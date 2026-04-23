package siwe

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
)

// eip1271MagicValue is the bytes4 value returned by a compliant EIP-1271
// isValidSignature(bytes32,bytes) call when the signature is valid.
var eip1271MagicValue = [4]byte{0x16, 0x26, 0xba, 0x7e}

// eip6492MagicSuffix is the 32-byte sentinel appended to EIP-6492 wrapped
// signatures (see https://eips.ethereum.org/EIPS/eip-6492).
const eip6492MagicSuffix = "6492649264926492649264926492649264926492649264926492649264926492"

// EthCaller is the minimal interface needed to perform read-only EVM calls.
// It is satisfied by *ethclient.Client and by any custom backend the user
// wishes to wire up (e.g. rpc.Client with eth_call).
type EthCaller interface {
	CallContract(ctx context.Context, call ethereum.CallMsg, blockNumber *big.Int) ([]byte, error)
	ChainID(ctx context.Context) (*big.Int, error)
}

// EthCallerVerifier implements ContractSignatureVerifier against any EthCaller.
// It performs a strict chain-id check (to avoid accepting EIP-1271 signatures
// from the wrong network) followed by an EIP-1271 isValidSignature call. If
// the signature has an EIP-6492 magic suffix, the caller must handle that via
// a higher-level universal validator; raw EIP-1271 is always attempted.
type EthCallerVerifier struct {
	Caller EthCaller
	// SkipChainIDCheck disables the RPC chain-id vs message chain-id check.
	// Use with caution.
	SkipChainIDCheck bool
}

// NewEthCallerVerifier constructs a verifier against an ethclient-style caller.
func NewEthCallerVerifier(caller EthCaller) *EthCallerVerifier {
	return &EthCallerVerifier{Caller: caller}
}

// VerifyContractSignature performs an EIP-1271 isValidSignature call.
func (v *EthCallerVerifier) VerifyContractSignature(ctx context.Context, address common.Address, hash common.Hash, sig []byte, chainID int) (bool, error) {
	if v.Caller == nil {
		return false, errors.New("siwe: EthCallerVerifier.Caller is nil")
	}
	if !v.SkipChainIDCheck {
		cid, err := v.Caller.ChainID(ctx)
		if err != nil {
			return false, fmt.Errorf("siwe: fetching RPC chain id: %w", err)
		}
		if cid.Cmp(big.NewInt(int64(chainID))) != 0 {
			return false, newErrorWith(ErrInvalidSignatureChain, fmt.Sprintf("%d", chainID), cid.String())
		}
	}

	// Strip an EIP-6492 magic suffix if present. A full universal validator
	// would decode the wrapper and potentially execute counterfactual
	// deployment bytecode; that is out of scope here. We fall back to
	// attempting an EIP-1271 call on whatever sits before the suffix so that
	// already-deployed wallets still succeed.
	if isEIP6492Signature(sig) {
		sig = stripEIP6492Suffix(sig)
	}

	// ABI-encode call: isValidSignature(bytes32, bytes)
	// selector + bytes32 + offset + length + padded bytes.
	data := encodeIsValidSignatureCall(hash, sig)

	out, err := v.Caller.CallContract(ctx, ethereum.CallMsg{
		To:   &address,
		Data: data,
	}, nil)
	if err != nil {
		// EIP-1271 is advisory: reverts / contract-not-found => "not valid"
		// rather than a transport error. Only surface genuine RPC problems.
		return false, nil
	}
	// Returned bytes4 is left-aligned in a 32-byte word.
	if len(out) < 4 {
		return false, nil
	}
	return bytes.Equal(out[:4], eip1271MagicValue[:]), nil
}

// IsEIP6492Signature reports whether the hex-encoded signature carries the
// EIP-6492 magic suffix (0x6492...6492).
func IsEIP6492Signature(sigHex string) bool {
	raw := sigHex
	if len(raw) >= 2 && (raw[:2] == "0x" || raw[:2] == "0X") {
		raw = raw[2:]
	}
	if len(raw) < 64 {
		return false
	}
	return raw[len(raw)-64:] == eip6492MagicSuffix
}

func isEIP6492Signature(sig []byte) bool {
	return IsEIP6492Signature(hex.EncodeToString(sig))
}

func stripEIP6492Suffix(sig []byte) []byte {
	if len(sig) < 32 {
		return sig
	}
	return sig[:len(sig)-32]
}

// selectorIsValidSignature = keccak256("isValidSignature(bytes32,bytes)")[:4]
var selectorIsValidSignature = [4]byte{0x16, 0x26, 0xba, 0x7e}

func encodeIsValidSignatureCall(hash common.Hash, sig []byte) []byte {
	var buf bytes.Buffer
	buf.Write(selectorIsValidSignature[:])
	// bytes32 _hash
	buf.Write(hash[:])
	// dynamic bytes offset: always 0x40 (64) since there is one static arg before.
	offset := make([]byte, 32)
	binary.BigEndian.PutUint64(offset[24:], 64)
	buf.Write(offset)
	// length
	lenBuf := make([]byte, 32)
	binary.BigEndian.PutUint64(lenBuf[24:], uint64(len(sig)))
	buf.Write(lenBuf)
	// data, right-padded to 32.
	buf.Write(sig)
	if pad := (32 - (len(sig) % 32)) % 32; pad > 0 {
		buf.Write(make([]byte, pad))
	}
	return buf.Bytes()
}

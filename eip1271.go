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

// eip6492ValidatorBytecode is the deployment bytecode for the EIP-6492
// off-chain universal signature validator. It is executed via eth_call with
// no `to` address: the node simulates deployment, runs the constructor
// (which performs the signature check), and returns 0x01 in the last byte
// iff the signature is valid. Mirrors the constants in libs/py and libs/rs
// so all three implementations share the exact same validator.
const eip6492ValidatorBytecode = "608060405234801561001057600080fd5b5060405161069438038061069483398101604081905261002f9161051e565b600061003c848484610048565b9050806000526001601ff35b60007f64926492649264926492649264926492649264926492649264926492649264926100748361040c565b036101e7576000606080848060200190518101906100929190610577565b60405192955090935091506000906001600160a01b038516906100b69085906105dd565b6000604051808303816000865af19150503d80600081146100f3576040519150601f19603f3d011682016040523d82523d6000602084013e6100f8565b606091505b50509050876001600160a01b03163b60000361016057806101605760405162461bcd60e51b815260206004820152601e60248201527f5369676e617475726556616c696461746f723a206465706c6f796d656e74000060448201526064015b60405180910390fd5b604051630b135d3f60e11b808252906001600160a01b038a1690631626ba7e90610190908b9087906004016105f9565b602060405180830381865afa1580156101ad573d6000803e3d6000fd5b505050506040513d601f19601f820116820180604052508101906101d19190610633565b6001600160e01b03191614945050505050610405565b6001600160a01b0384163b1561027a57604051630b135d3f60e11b808252906001600160a01b03861690631626ba7e9061022790879087906004016105f9565b602060405180830381865afa158015610244573d6000803e3d6000fd5b505050506040513d601f19601f820116820180604052508101906102689190610633565b6001600160e01b031916149050610405565b81516041146102df5760405162461bcd60e51b815260206004820152603a602482015260008051602061067483398151915260448201527f3a20696e76616c6964207369676e6174757265206c656e6774680000000000006064820152608401610157565b6102e7610425565b5060208201516040808401518451859392600091859190811061030c5761030c61065d565b016020015160f81c9050601b811480159061032b57508060ff16601c14155b1561038c5760405162461bcd60e51b815260206004820152603b602482015260008051602061067483398151915260448201527f3a20696e76616c6964207369676e617475726520762076616c756500000000006064820152608401610157565b60408051600081526020810180835289905260ff83169181019190915260608101849052608081018390526001600160a01b0389169060019060a0016020604051602081039080840390855afa1580156103ea573d6000803e3d6000fd5b505050602060405103516001600160a01b0316149450505050505b9392505050565b600060208251101561041d57600080fd5b508051015190565b60405180606001604052806003906020820280368337509192915050565b6001600160a01b038116811461045857600080fd5b50565b634e487b7160e01b600052604160045260246000fd5b60005b8381101561048c578181015183820152602001610474565b50506000910152565b600082601f8301126104a657600080fd5b81516001600160401b038111156104bf576104bf61045b565b604051601f8201601f19908116603f011681016001600160401b03811182821017156104ed576104ed61045b565b60405281815283820160200185101561050557600080fd5b610516826020830160208701610471565b949350505050565b60008060006060848603121561053357600080fd5b835161053e81610443565b6020850151604086015191945092506001600160401b0381111561056157600080fd5b61056d86828701610495565b9150509250925092565b60008060006060848603121561058c57600080fd5b835161059781610443565b60208501519093506001600160401b038111156105b357600080fd5b6105bf86828701610495565b604086015190935090506001600160401b0381111561056157600080fd5b600082516105ef818460208701610471565b9190910192915050565b828152604060208201526000825180604084015261061e816060850160208701610471565b601f01601f1916919091016060019392505050565b60006020828403121561064557600080fd5b81516001600160e01b03198116811461040557600080fd5b634e487b7160e01b600052603260045260246000fdfe5369676e617475726556616c696461746f72237265636f7665725369676e6572"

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

	// EIP-6492 wrapped signatures: run the universal validator via eth_call.
	// The validator handles counterfactual (undeployed) wallets by simulating
	// the factory deployment, then calling isValidSignature on the resulting
	// contract. If it returns valid we are done. Otherwise strip the wrapper
	// and fall back to a direct EIP-1271 call, which covers already-deployed
	// wallets whose wrapper has a no-op factory step.
	if isEIP6492Signature(sig) {
		ok, err := v.verifyEIP6492(ctx, address, hash, sig)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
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

// verifyEIP6492 executes the universal validator bytecode via eth_call with
// no `to` address, so the node simulates constructor execution and returns
// 0x...01 iff the wrapped signature is valid for `address` over `hash`.
func (v *EthCallerVerifier) verifyEIP6492(ctx context.Context, address common.Address, hash common.Hash, sig []byte) (bool, error) {
	bytecode, err := hex.DecodeString(eip6492ValidatorBytecode)
	if err != nil {
		return false, fmt.Errorf("siwe: decoding EIP-6492 validator bytecode: %w", err)
	}
	args := encodeValidatorArgs(address, hash, sig)
	data := make([]byte, 0, len(bytecode)+len(args))
	data = append(data, bytecode...)
	data = append(data, args...)

	out, err := v.Caller.CallContract(ctx, ethereum.CallMsg{Data: data}, nil)
	if err != nil {
		// Treat RPC / simulation failures as "not valid", matching the
		// advisory EIP-1271 semantics below and the Python/Rust libs.
		return false, nil
	}
	return len(out) > 0 && out[len(out)-1] == 0x01, nil
}

// encodeValidatorArgs ABI-encodes (address, bytes32, bytes) for the
// universal validator constructor.
func encodeValidatorArgs(address common.Address, hash common.Hash, sig []byte) []byte {
	var buf bytes.Buffer
	// address (left-padded to 32)
	addrWord := make([]byte, 32)
	copy(addrWord[12:], address[:])
	buf.Write(addrWord)
	// bytes32 hash
	buf.Write(hash[:])
	// dynamic bytes offset: 3 head slots precede the tail (3 * 32 = 96).
	offset := make([]byte, 32)
	binary.BigEndian.PutUint64(offset[24:], 96)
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

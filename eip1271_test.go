package siwe

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeCaller is a scripted EthCaller: each CallContract invocation consumes
// the next response, and records the calls for inspection.
type fakeCaller struct {
	chainID   *big.Int
	responses []callResponse
	calls     []ethereum.CallMsg
}

type callResponse struct {
	out []byte
	err error
}

type fakeRPCError struct {
	code int
	msg  string
}

func (e fakeRPCError) Error() string  { return e.msg }
func (e fakeRPCError) ErrorCode() int { return e.code }

func (f *fakeCaller) CallContract(_ context.Context, call ethereum.CallMsg, _ *big.Int) ([]byte, error) {
	f.calls = append(f.calls, call)
	if len(f.responses) == 0 {
		return nil, errors.New("fakeCaller: no more scripted responses")
	}
	r := f.responses[0]
	f.responses = f.responses[1:]
	return r.out, r.err
}

func (f *fakeCaller) ChainID(_ context.Context) (*big.Int, error) {
	return f.chainID, nil
}

func wrapAs6492(inner []byte) []byte {
	suffix, _ := hex.DecodeString(eip6492MagicSuffix)
	out := make([]byte, 0, len(inner)+32)
	out = append(out, inner...)
	out = append(out, suffix...)
	return out
}

func eip1271MagicReturn() []byte {
	// 32-byte word with the magic value left-aligned.
	out := make([]byte, 32)
	copy(out[:4], eip1271MagicValue[:])
	return out
}

func word(lastByte byte) []byte {
	out := make([]byte, 32)
	out[31] = lastByte
	return out
}

func TestEIP6492CounterfactualValid(t *testing.T) {
	addr := common.HexToAddress("0x71C7656EC7ab88b098defB751B7401B5f6d8976F")
	hash := common.HexToHash("0xdeadbeef")
	inner := bytes.Repeat([]byte{0xaa}, 65)
	sig := wrapAs6492(inner)

	caller := &fakeCaller{
		chainID: big.NewInt(1),
		responses: []callResponse{
			{out: word(0x01)}, // validator returns success
		},
	}
	v := NewEthCallerVerifier(caller)
	ok, err := v.VerifyContractSignature(context.Background(), addr, hash, sig, 1)
	require.NoError(t, err)
	assert.True(t, ok)
	require.Len(t, caller.calls, 1)
	// Validator call has no `to` and data starts with the validator bytecode.
	assert.Nil(t, caller.calls[0].To, "validator call must have nil To")
	expectedPrefix, _ := hex.DecodeString(eip6492ValidatorBytecode)
	assert.True(t, bytes.HasPrefix(caller.calls[0].Data, expectedPrefix))
}

func TestEIP6492ValidatorRejects(t *testing.T) {
	addr := common.HexToAddress("0x71C7656EC7ab88b098defB751B7401B5f6d8976F")
	hash := common.HexToHash("0xdeadbeef")
	sig := wrapAs6492(bytes.Repeat([]byte{0xbb}, 65))

	caller := &fakeCaller{
		chainID:   big.NewInt(1),
		responses: []callResponse{{out: word(0x00)}},
	}
	v := NewEthCallerVerifier(caller)
	ok, err := v.VerifyContractSignature(context.Background(), addr, hash, sig, 1)
	require.NoError(t, err)
	assert.False(t, ok)
	// Wrapped sig is fully handled by the validator — no EIP-1271 retry.
	assert.Len(t, caller.calls, 1)
}

func TestEIP6492ValidatorRevertYieldsFalse(t *testing.T) {
	addr := common.HexToAddress("0x71C7656EC7ab88b098defB751B7401B5f6d8976F")
	hash := common.HexToHash("0xdeadbeef")
	sig := wrapAs6492(bytes.Repeat([]byte{0xcc}, 65))

	caller := &fakeCaller{
		chainID:   big.NewInt(1),
		responses: []callResponse{{err: fakeRPCError{code: 3, msg: "execution reverted"}}},
	}
	v := NewEthCallerVerifier(caller)
	ok, err := v.VerifyContractSignature(context.Background(), addr, hash, sig, 1)
	require.NoError(t, err)
	assert.False(t, ok)
	assert.Len(t, caller.calls, 1)
}

func TestEIP6492ValidatorTransportErrorSurfaces(t *testing.T) {
	addr := common.HexToAddress("0x71C7656EC7ab88b098defB751B7401B5f6d8976F")
	hash := common.HexToHash("0xdeadbeef")
	sig := wrapAs6492(bytes.Repeat([]byte{0xcc}, 65))

	caller := &fakeCaller{
		chainID:   big.NewInt(1),
		responses: []callResponse{{err: errors.New("connection reset")}},
	}
	v := NewEthCallerVerifier(caller)
	ok, err := v.VerifyContractSignature(context.Background(), addr, hash, sig, 1)
	require.Error(t, err)
	assert.False(t, ok)
	assert.Len(t, caller.calls, 1)
}

func TestEIP1271PlainSignatureUnchanged(t *testing.T) {
	addr := common.HexToAddress("0x71C7656EC7ab88b098defB751B7401B5f6d8976F")
	hash := common.HexToHash("0xdeadbeef")
	sig := bytes.Repeat([]byte{0xdd}, 65)

	caller := &fakeCaller{
		chainID: big.NewInt(1),
		responses: []callResponse{
			{out: eip1271MagicReturn()},
		},
	}
	v := NewEthCallerVerifier(caller)
	ok, err := v.VerifyContractSignature(context.Background(), addr, hash, sig, 1)
	require.NoError(t, err)
	assert.True(t, ok)
	require.Len(t, caller.calls, 1)
	require.NotNil(t, caller.calls[0].To)
	assert.Equal(t, addr, *caller.calls[0].To)
}

func TestEIP1271RevertYieldsFalse(t *testing.T) {
	addr := common.HexToAddress("0x71C7656EC7ab88b098defB751B7401B5f6d8976F")
	hash := common.HexToHash("0xdeadbeef")
	sig := bytes.Repeat([]byte{0xdd}, 65)

	caller := &fakeCaller{
		chainID:   big.NewInt(1),
		responses: []callResponse{{err: fakeRPCError{code: 3, msg: "execution reverted"}}},
	}
	v := NewEthCallerVerifier(caller)
	ok, err := v.VerifyContractSignature(context.Background(), addr, hash, sig, 1)
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestEIP1271TransportErrorSurfaces(t *testing.T) {
	addr := common.HexToAddress("0x71C7656EC7ab88b098defB751B7401B5f6d8976F")
	hash := common.HexToHash("0xdeadbeef")
	sig := bytes.Repeat([]byte{0xdd}, 65)

	caller := &fakeCaller{
		chainID:   big.NewInt(1),
		responses: []callResponse{{err: errors.New("connection reset")}},
	}
	v := NewEthCallerVerifier(caller)
	ok, err := v.VerifyContractSignature(context.Background(), addr, hash, sig, 1)
	require.Error(t, err)
	assert.False(t, ok)
}

func TestIsEIP6492Signature(t *testing.T) {
	assert.True(t, IsEIP6492Signature("0x"+strings.Repeat("aa", 65)+eip6492MagicSuffix))
	assert.True(t, IsEIP6492Signature(strings.Repeat("aa", 65)+eip6492MagicSuffix))
	assert.False(t, IsEIP6492Signature("0x"+strings.Repeat("aa", 65)))
	assert.False(t, IsEIP6492Signature("0x"+eip6492MagicSuffix[:62]))
}

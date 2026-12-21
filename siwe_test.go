package siwe

import (
	"context"
	"crypto/ecdsa"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testDomain     = "example.com"
	testAddressStr = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F"
	testURI        = "https://example.com"
	testVersion    = "1"
	testStatement  = "Example statement for SIWE"
	testRequestID  = "some-id"
	testChainID    = 1
)

var (
	testNonce          = GenerateNonce()
	testIssuedAt       = time.Now().UTC().Format(time.RFC3339)
	testExpirationTime = time.Now().UTC().Add(48 * time.Hour).Format(time.RFC3339)
	testNotBefore      = time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339)
	testResources      = []string{"https://example.com/resources/1", "https://example.com/resources/2"}
	testOptions        = map[string]interface{}{
		"statement":      testStatement,
		"chainId":        testChainID,
		"issuedAt":       testIssuedAt,
		"expirationTime": testExpirationTime,
		"notBefore":      testNotBefore,
		"requestId":      testRequestID,
		"resources":      testResources,
	}
)

func TestCreate(t *testing.T) {
	m, err := InitMessage(testDomain, testAddressStr, testURI, testNonce, testOptions)
	require.NoError(t, err)

	assert.Equal(t, testDomain, m.Domain)
	assert.Equal(t, common.HexToAddress(testAddressStr), m.Address)
	assert.Equal(t, testURI, m.URI)
	assert.Equal(t, testVersion, m.Version)
	require.NotNil(t, m.Statement)
	assert.Equal(t, testStatement, *m.Statement)
	assert.Equal(t, testNonce, m.Nonce)
	assert.Equal(t, testChainID, m.ChainID)
	assert.Equal(t, testIssuedAt, m.IssuedAt)
	require.NotNil(t, m.ExpirationTime)
	assert.Equal(t, testExpirationTime, *m.ExpirationTime)
	require.NotNil(t, m.NotBefore)
	assert.Equal(t, testNotBefore, *m.NotBefore)
	require.NotNil(t, m.RequestID)
	assert.Equal(t, testRequestID, *m.RequestID)
	assert.Equal(t, testResources, m.Resources)
}

func TestCreateRequired(t *testing.T) {
	m, err := InitMessage(testDomain, testAddressStr, testURI, GenerateNonce(), map[string]interface{}{})
	require.NoError(t, err)
	assert.Equal(t, testDomain, m.Domain)
	assert.Equal(t, testURI, m.URI)
	assert.Equal(t, testVersion, m.Version)
	assert.Nil(t, m.Statement)
	assert.NotEmpty(t, m.Nonce)
	assert.Equal(t, 1, m.ChainID)
	assert.NotEmpty(t, m.IssuedAt)
	assert.Nil(t, m.ExpirationTime)
	assert.Nil(t, m.NotBefore)
	assert.Nil(t, m.RequestID)
	assert.Nil(t, m.Resources)
}

func TestCreateEmpty(t *testing.T) {
	_, err := InitMessage("", testAddressStr, testURI, GenerateNonce(), nil)
	assert.Error(t, err)

	_, err = InitMessage(testDomain, "", testURI, GenerateNonce(), nil)
	assert.Error(t, err)

	_, err = InitMessage(testDomain, testAddressStr, "", GenerateNonce(), nil)
	assert.Error(t, err)

	_, err = InitMessage(testDomain, testAddressStr, testURI, "", nil)
	assert.Error(t, err)
}

func TestPrepareParseRoundtrip(t *testing.T) {
	m, err := InitMessage(testDomain, testAddressStr, testURI, testNonce, testOptions)
	require.NoError(t, err)
	s := m.String()
	parsed, err := ParseMessage(s)
	require.NoError(t, err)
	assert.Equal(t, s, parsed.String())
}

func TestParseRejectsNonCanonicalMessage(t *testing.T) {
	m, err := InitMessage(testDomain, testAddressStr, testURI, testNonce, testOptions)
	require.NoError(t, err)

	cases := map[string]string{
		"leading-zero chain ID": strings.Replace(m.String(), "Chain ID: 1", "Chain ID: 01", 1),
		"trailing newline":      m.String() + "\n",
	}
	for name, msg := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseMessage(msg)
			require.Error(t, err)
		})
	}
}

func TestStatementRejectsNonABNFChars(t *testing.T) {
	for _, stmt := range []string{`"`, "%", `\`, "^"} {
		t.Run(stmt, func(t *testing.T) {
			_, err := InitMessage(testDomain, testAddressStr, testURI, testNonce, map[string]interface{}{
				"statement": stmt,
			})
			require.Error(t, err)
			var e *Error
			require.ErrorAs(t, err, &e)
			assert.Equal(t, ErrInvalidStatement, e.Type)
		})
	}
}

func TestEIP191Verify(t *testing.T) {
	privateKey, addressHex := makeWallet(t)
	m, err := InitMessage(testDomain, addressHex, testURI, testNonce, testOptions)
	require.NoError(t, err)

	hash := m.EIP191Hash()
	sig, err := crypto.Sign(hash.Bytes(), privateKey)
	require.NoError(t, err)
	sig[64] += 27
	_, err = m.VerifyEIP191(hexutil.Encode(sig))
	assert.NoError(t, err)
}

func TestEIP191VerifyAcceptsCompactRecoveryByte(t *testing.T) {
	privateKey, addressHex := makeWallet(t)
	m, err := InitMessage(testDomain, addressHex, testURI, testNonce, testOptions)
	require.NoError(t, err)

	sig, err := crypto.Sign(m.EIP191Hash().Bytes(), privateKey)
	require.NoError(t, err)
	_, err = m.VerifyEIP191(hexutil.Encode(sig))
	assert.NoError(t, err)
}

func TestEIP191VerifyRejectsInvalidRecoveryByte(t *testing.T) {
	privateKey, addressHex := makeWallet(t)
	m, err := InitMessage(testDomain, addressHex, testURI, testNonce, testOptions)
	require.NoError(t, err)

	sig, err := crypto.Sign(m.EIP191Hash().Bytes(), privateKey)
	require.NoError(t, err)
	sig[64] = 54

	_, err = m.VerifyEIP191(hexutil.Encode(sig))
	require.Error(t, err)
	var e *Error
	require.ErrorAs(t, err, &e)
	assert.Equal(t, ErrInvalidSignature, e.Type)
}

func TestEIP191VerifyRejectsHighSSignature(t *testing.T) {
	privateKey, addressHex := makeWallet(t)
	m, err := InitMessage(testDomain, addressHex, testURI, testNonce, testOptions)
	require.NoError(t, err)

	sig, err := crypto.Sign(m.EIP191Hash().Bytes(), privateKey)
	require.NoError(t, err)
	n := crypto.S256().Params().N
	halfN := new(big.Int).Rsh(new(big.Int).Set(n), 1)
	s := new(big.Int).SetBytes(sig[32:64])
	highS := new(big.Int).Sub(n, s)
	require.Positive(t, highS.Cmp(halfN))
	copy(sig[32:64], make([]byte, 32))
	highSBytes := highS.Bytes()
	copy(sig[64-len(highSBytes):64], highSBytes)
	sig[64] ^= 1

	_, err = m.VerifyEIP191(hexutil.Encode(sig))
	require.Error(t, err)
	var e *Error
	require.ErrorAs(t, err, &e)
	assert.Equal(t, ErrInvalidSignature, e.Type)
}

func TestVerifyWithFailsClosed(t *testing.T) {
	_, addr := makeWallet(t)
	m, err := InitMessage(testDomain, addr, testURI, testNonce, testOptions)
	require.NoError(t, err)

	full := bindingsFor(m)
	cases := []struct {
		name    string
		mutate  func(p *VerifyParams)
		wantErr ErrorType
	}{
		{"missing domain", func(p *VerifyParams) { p.Domain = nil }, ErrMissingDomain},
		{"missing nonce", func(p *VerifyParams) { p.Nonce = nil }, ErrMissingNonce},
		{"missing uri", func(p *VerifyParams) { p.URI = nil }, ErrMissingURI},
		{"missing chainID", func(p *VerifyParams) { p.ChainID = nil }, ErrMissingChainID},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := full
			tc.mutate(&p)
			_, err := m.VerifyWith(context.Background(), zeroSig, p, VerifyOptions{})
			require.Error(t, err)
			var e *Error
			require.ErrorAs(t, err, &e)
			assert.Equal(t, tc.wantErr, e.Type)
		})
	}
}

func TestEIP191VerifyTampered(t *testing.T) {
	priv, addr := makeWallet(t)
	_, otherAddr := makeWallet(t)
	m, _ := InitMessage(testDomain, addr, testURI, testNonce, testOptions)
	hash := m.EIP191Hash()
	sig, _ := crypto.Sign(hash.Bytes(), priv)
	sig[64] += 27
	m2, _ := InitMessage(testDomain, otherAddr, testURI, testNonce, testOptions)
	_, err := m2.VerifyEIP191(hexutil.Encode(sig))
	assert.Error(t, err)
}

func TestExpired(t *testing.T) {
	_, addr := makeWallet(t)
	m, err := InitMessage(testDomain, addr, testURI, GenerateNonce(), map[string]interface{}{
		"expirationTime": time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339),
	})
	require.NoError(t, err)
	_, err = m.VerifyWith(context.Background(), zeroSig, bindingsFor(m), VerifyOptions{})
	assert.Error(t, err)
	var e *Error
	assert.ErrorAs(t, err, &e)
	assert.Equal(t, ErrExpiredMessage, e.Type)
}

func TestNotYetValid(t *testing.T) {
	_, addr := makeWallet(t)
	m, err := InitMessage(testDomain, addr, testURI, GenerateNonce(), map[string]interface{}{
		"notBefore": time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
	})
	require.NoError(t, err)
	_, err = m.VerifyWith(context.Background(), zeroSig, bindingsFor(m), VerifyOptions{})
	assert.Error(t, err)
	var e *Error
	assert.ErrorAs(t, err, &e)
	assert.Equal(t, ErrNotYetValidMessage, e.Type)
}

// zeroSig is an all-zero 65-byte signature. Tests that only exercise pre-
// signature checks (bindings, time window) use this to bypass the need for a
// real signature; signature verification never runs when an earlier check
// fails.
const zeroSig = "0x" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"00"

// bindingsFor returns VerifyParams that mirror the message's own fields, so
// the binding checks pass and the later time/signature checks are exercised.
func bindingsFor(m *Message) VerifyParams {
	d, n, u, c := m.Domain, m.Nonce, m.URI, m.ChainID
	return VerifyParams{Domain: &d, Nonce: &n, URI: &u, ChainID: &c}
}

func makeWallet(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	priv, err := crypto.GenerateKey()
	require.NoError(t, err)
	pub := priv.Public().(*ecdsa.PublicKey)
	return priv, crypto.PubkeyToAddress(*pub).Hex()
}

func TestVerifyTimeFieldsAfterConstruction(t *testing.T) {
	for _, field := range []string{"issuedAt", "expirationTime", "notBefore"} {
		t.Run(field, func(t *testing.T) {
			for _, invalid := range []string{
				"", "not-a-date", "2024-02-29T00:00:00Z\n ", "2024-02-30T00:00:00Z",
				"2024-02-29T00:00:00+00:60", "2024-02-29T00:00:00-24:00",
			} {
				m, err := InitMessage(testDomain, testAddressStr, testURI, testNonce, nil)
				require.NoError(t, err)
				switch field {
				case "issuedAt":
					m.IssuedAt = invalid
				case "expirationTime":
					m.ExpirationTime = &invalid
				case "notBefore":
					m.NotBefore = &invalid
				}
				_, err = m.VerifyWith(context.Background(), "", bindingsFor(m), VerifyOptions{})
				require.ErrorIs(t, err, &Error{Type: ErrInvalidTimeFormat}, "%s = %q", field, invalid)
			}
		})
	}
}

func TestValidityAtTimeBoundaries(t *testing.T) {
	m, err := InitMessage(testDomain, testAddressStr, testURI, testNonce, map[string]interface{}{
		"notBefore":      "2024-02-29T13:00:00+01:00",
		"expirationTime": "2024-02-29T12:00:00.001Z",
	})
	require.NoError(t, err)
	start := time.Date(2024, 2, 29, 12, 0, 0, 0, time.UTC)
	ok, err := m.ValidAt(start)
	require.NoError(t, err)
	require.True(t, ok)
	_, err = m.ValidAt(start.Add(time.Millisecond))
	require.ErrorIs(t, err, &Error{Type: ErrExpiredMessage})
}

func TestFractionalTimeBounds(t *testing.T) {
	m, err := InitMessage(testDomain, testAddressStr, testURI, testNonce, map[string]interface{}{
		"notBefore":      "2024-02-29t12:00:00.0000000001z",
		"expirationTime": "2024-02-29T13:30:00.0000000011+01:30",
	})
	require.NoError(t, err)
	start := time.Date(2024, 2, 29, 12, 0, 0, 0, time.UTC)
	_, err = m.ValidAt(start)
	require.ErrorIs(t, err, &Error{Type: ErrNotYetValidMessage})
	_, err = m.ValidAt(start.Add(time.Nanosecond))
	require.NoError(t, err)
	_, err = m.ValidAt(start.Add(2 * time.Nanosecond))
	require.ErrorIs(t, err, &Error{Type: ErrExpiredMessage})
}

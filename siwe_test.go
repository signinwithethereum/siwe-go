package siwe

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- unit-ish tests -----------------------------------------------------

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

// --- shared test-vectors integration -----------------------------------

const vectorsRoot = "test-vectors/vectors"

func loadJSON(t *testing.T, name string) map[string]interface{} {
	t.Helper()
	path := filepath.Join(vectorsRoot, name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	var out map[string]interface{}
	require.NoError(t, json.Unmarshal(raw, &out))
	return out
}

func TestVectorsParsingPositive(t *testing.T) {
	cases := loadJSON(t, "parsing/parsing_positive.json")
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			data := v.(map[string]interface{})
			msg := data["message"].(string)
			fields := data["fields"].(map[string]interface{})
			m, err := ParseMessage(msg)
			require.NoError(t, err)

			assertField(t, fields, "domain", m.Domain)
			assertField(t, fields, "address", addressWithOriginalCase(m))
			assertField(t, fields, "uri", m.URI)
			assertField(t, fields, "version", m.Version)
			assert.Equal(t, int(fields["chainId"].(float64)), m.ChainID)
			assertField(t, fields, "nonce", m.Nonce)
			assertField(t, fields, "issuedAt", m.IssuedAt)

			if s, ok := fields["statement"]; ok && s != nil {
				require.NotNil(t, m.Statement)
				assert.Equal(t, s.(string), *m.Statement)
			}
			if s, ok := fields["scheme"]; ok && s != nil {
				require.NotNil(t, m.Scheme)
				assert.Equal(t, s.(string), *m.Scheme)
			}
			if r, ok := fields["resources"]; ok {
				arr := r.([]interface{})
				expected := make([]string, len(arr))
				for i, it := range arr {
					expected[i] = it.(string)
				}
				assert.Equal(t, expected, m.Resources)
			}

			// Roundtrip: the message must re-render exactly as given.
			assert.Equal(t, msg, m.String())
		})
	}
}

func TestVectorsParsingNegative(t *testing.T) {
	cases := loadJSON(t, "parsing/parsing_negative.json")
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseMessage(v.(string))
			assert.Error(t, err, "%s should have failed parse", name)
		})
	}
}

func TestVectorsParsingWarnings(t *testing.T) {
	cases := loadJSON(t, "parsing/parsing_warnings.json")
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			data := v.(map[string]interface{})
			msg := data["message"].(string)
			expected := int(data["expectedWarnings"].(float64))
			m, err := ParseMessage(msg)
			require.NoError(t, err)
			assert.Len(t, m.Warnings, expected)
		})
	}
}

func TestVectorsGrammarValidSpecification(t *testing.T) {
	cases := loadJSON(t, "grammar/valid_specification.json")
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			data := v.(map[string]interface{})
			msg := data["msg"].(string)
			items := data["items"].(map[string]interface{})

			m, err := ParseMessage(msg)
			require.NoError(t, err)

			// statement: null / "" / non-empty
			if s, ok := items["statement"]; ok {
				if s == nil {
					assert.Nil(t, m.Statement)
				} else {
					require.NotNil(t, m.Statement, "expected non-nil statement for %s", name)
					assert.Equal(t, s.(string), *m.Statement)
				}
			}
			// requestId: null / "" / non-empty
			if r, ok := items["requestId"]; ok {
				if r == nil {
					assert.Nil(t, m.RequestID)
				} else {
					require.NotNil(t, m.RequestID)
					assert.Equal(t, r.(string), *m.RequestID)
				}
			}
			// resources: null (absent) / [] / non-empty
			if r, ok := items["resources"]; ok {
				if r == nil {
					assert.Nil(t, m.Resources)
				} else {
					arr := r.([]interface{})
					expected := make([]string, len(arr))
					for i, it := range arr {
						expected[i] = it.(string)
					}
					require.NotNil(t, m.Resources, "expected non-nil resources for %s", name)
					assert.Equal(t, expected, m.Resources)
				}
			}

			// Full roundtrip
			assert.Equal(t, msg, m.String())
		})
	}
}

func TestVectorsGrammarValidURIs(t *testing.T) {
	cases := loadJSON(t, "grammar/valid_uris.json")
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			data := v.(map[string]interface{})
			msg := data["msg"].(string)
			m, err := ParseMessage(msg)
			require.NoError(t, err)
			_ = m
		})
	}
}

func TestVectorsGrammarInvalidURIs(t *testing.T) {
	cases := loadJSON(t, "grammar/invalid_uris.json")
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseMessage(v.(string))
			assert.Error(t, err)
		})
	}
}

func TestVectorsGrammarValidResources(t *testing.T) {
	cases := loadJSON(t, "grammar/valid_resources.json")
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			data := v.(map[string]interface{})
			msg := data["msg"].(string)
			m, err := ParseMessage(msg)
			require.NoError(t, err)

			arr := data["resources"].([]interface{})
			expected := make([]string, len(arr))
			for i, it := range arr {
				expected[i] = it.(string)
			}
			assert.Equal(t, expected, m.Resources)
		})
	}
}

func TestVectorsGrammarInvalidResources(t *testing.T) {
	cases := loadJSON(t, "grammar/invalid_resources.json")
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseMessage(v.(string))
			assert.Error(t, err)
		})
	}
}

func TestVectorsGrammarValidChars(t *testing.T) {
	cases := loadJSON(t, "grammar/valid_chars.json")
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			data := v.(map[string]interface{})
			rule := data["rule"].(string)
			input := data["input"].(string)
			ok := validateGrammarRule(rule, input)
			assert.True(t, ok, "rule %s should accept %q", rule, input)
		})
	}
}

func TestVectorsGrammarInvalidChars(t *testing.T) {
	cases := loadJSON(t, "grammar/invalid_chars.json")
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			data := v.(map[string]interface{})
			rule := data["rule"].(string)
			input := data["input"].(string)
			ok := validateGrammarRule(rule, input)
			assert.False(t, ok, "rule %s should reject %q", rule, input)
		})
	}
}

// validateGrammarRule exposes ABNF-rule validation to the char-test vectors.
func validateGrammarRule(rule, input string) bool {
	switch rule {
	case "scheme":
		return isValidScheme(input)
	case "statement":
		return len(input) > 0 && isValidStatement(input)
	case "pct-encoded":
		return pPctEncoded(input, 0) == len(input)
	case "userinfo":
		return pUserinfo(input, 0) == len(input)
	case "IPvFuture":
		return pIPvFuture(input, 0, len(input))
	case "reg-name":
		return pRegName(input, 0) == len(input)
	case "segment-nz":
		return pSegmentNZ(input, 0) == len(input)
	case "fragment":
		return pQueryOrFragment(input, 0) == len(input)
	}
	return false
}

func TestVectorsVerificationPositive(t *testing.T) {
	cases := loadJSON(t, "verification/verification_positive.json")
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			data := v.(map[string]interface{})
			m, err := InitMessage(
				data["domain"].(string),
				data["address"].(string),
				data["uri"].(string),
				data["nonce"].(string),
				data,
			)
			require.NoError(t, err)

			params := bindingsFor(m)
			if val, ok := data["time"]; ok {
				tp, err := parseISO8601(val.(string))
				require.NoError(t, err)
				params.Time = &tp
			}
			_, err = m.VerifyWith(context.Background(), data["signature"].(string), params, VerifyOptions{})
			assert.NoError(t, err)
		})
	}
}

func TestVectorsVerificationNegative(t *testing.T) {
	cases := loadJSON(t, "verification/verification_negative.json")
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			data := v.(map[string]interface{})
			m, err := InitMessage(
				data["domain"].(string),
				data["address"].(string),
				data["uri"].(string),
				data["nonce"].(string),
				data,
			)
			// Vectors with invalid time fields are expected to fail at InitMessage.
			if name == "invalid issuedAt" || name == "invalid expirationTime" || name == "invalid notBefore" {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)

			params := bindingsFor(m)
			if val, ok := data["domainBinding"]; ok {
				s := val.(string)
				params.Domain = &s
			}
			if val, ok := data["matchNonce"]; ok {
				s := val.(string)
				params.Nonce = &s
			}
			if val, ok := data["time"]; ok {
				tp, perr := parseISO8601(val.(string))
				require.NoError(t, perr)
				params.Time = &tp
			}

			_, err = m.VerifyWith(context.Background(), data["signature"].(string), params, VerifyOptions{})
			assert.Error(t, err, "%s should fail verification", name)
		})
	}
}

func TestVectorsObjectsMessageObjects(t *testing.T) {
	cases := loadJSON(t, "objects/message_objects.json")
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			data := v.(map[string]interface{})
			obj := data["msg"].(map[string]interface{})
			errString := data["error"].(string)
			m, err := messageFromObject(obj)
			if errString == "none" {
				require.NoError(t, err, "case %s unexpectedly errored", name)
				if w, ok := data["expectedWarnings"]; ok {
					assert.Len(t, m.Warnings, int(w.(float64)))
				}
			} else {
				assert.Error(t, err)
			}
		})
	}
}

func TestVectorsObjectsParsingNegative(t *testing.T) {
	cases := loadJSON(t, "objects/parsing_negative_objects.json")
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			obj := v.(map[string]interface{})
			_, err := messageFromObject(obj)
			assert.Error(t, err)
		})
	}
}

// messageFromObject builds a Message from a JSON field object, performing the
// same validations as the string parser.
func messageFromObject(fields map[string]interface{}) (*Message, error) {
	domain, ok := fields["domain"].(string)
	if !ok {
		return nil, newError(ErrInvalidDomain)
	}
	address, ok := fields["address"].(string)
	if !ok {
		return nil, newError(ErrInvalidAddress)
	}
	uri, ok := fields["uri"].(string)
	if !ok {
		return nil, newError(ErrInvalidURI)
	}
	nonce, ok := fields["nonce"].(string)
	if !ok {
		return nil, newError(ErrInvalidNonce)
	}
	// Require all the mandatory fields exist
	if _, ok := fields["version"]; !ok {
		return nil, newError(ErrInvalidMessageVersion)
	}
	if _, ok := fields["chainId"]; !ok {
		return nil, newError(ErrUnableToParseMessage)
	}
	if _, ok := fields["issuedAt"]; !ok {
		return nil, newError(ErrUnableToParseMessage)
	}
	return InitMessage(domain, address, uri, nonce, fields)
}

// assertField compares fields[key] to got when the key is present in the
// expected JSON object; missing keys are ignored.
func assertField(t *testing.T, fields map[string]interface{}, key, got string) {
	t.Helper()
	if v, ok := fields[key]; ok && v != nil {
		assert.Equal(t, v, got, "field %s", key)
	}
}

// addressWithOriginalCase returns the message's address as it would appear in
// the source message. When AddressRaw is set we emit that exact hex; otherwise
// we emit the EIP-55 checksummed form.
func addressWithOriginalCase(m *Message) string {
	if m.AddressRaw != nil {
		return "0x" + *m.AddressRaw
	}
	return eip55(m.Address)
}

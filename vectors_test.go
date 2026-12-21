package siwe

import (
	"context"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The submodule pins the same fixtures as the other SIWE implementations.
func loadVectors[T any](t *testing.T, file string) map[string]T {
	t.Helper()
	path := filepath.Join("test-vectors", "vectors", file)
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		t.Fatalf("missing %s. Run git submodule update --init -- test-vectors", path)
	}
	require.NoError(t, err)
	var cases map[string]T
	require.NoError(t, json.Unmarshal(raw, &cases), "decoding %s", path)
	require.NotEmpty(t, cases, "no cases in %s", path)
	return cases
}

type parsingVector struct {
	Message string
	Fields  struct {
		Scheme         *string
		Domain         string
		Address        string
		Statement      *string
		URI            string
		Version        string
		ChainID        int
		Nonce          string
		IssuedAt       string
		ExpirationTime *string
		NotBefore      *string
		RequestID      *string
		Resources      []string
	}
	ExpectedWarnings int
}

func TestVectorsParsingPositive(t *testing.T) {
	testParsingVectors(t, "parsing/parsing_positive.json")
}

func TestVectorsParsingWarnings(t *testing.T) {
	testParsingVectors(t, "parsing/parsing_warnings.json")
}

func testParsingVectors(t *testing.T, file string) {
	t.Helper()
	for name, v := range loadVectors[parsingVector](t, file) {
		t.Run(name, func(t *testing.T) {
			m, err := ParseMessage(v.Message)
			require.NoError(t, err)
			f := v.Fields
			assert.Equal(t, f.Domain, m.Domain)
			assert.Equal(t, f.Address, addressWithOriginalCase(m))
			assert.Equal(t, f.URI, m.URI)
			assert.Equal(t, f.Version, m.Version)
			assert.Equal(t, f.ChainID, m.ChainID)
			assert.Equal(t, f.Nonce, m.Nonce)
			assert.Equal(t, f.IssuedAt, m.IssuedAt)
			assert.Equal(t, f.Statement, m.Statement)
			assert.Equal(t, f.Scheme, m.Scheme)
			assert.Equal(t, f.RequestID, m.RequestID)
			assert.Equal(t, f.ExpirationTime, m.ExpirationTime)
			assert.Equal(t, f.NotBefore, m.NotBefore)
			assert.Equal(t, f.Resources, m.Resources)
			assert.Len(t, m.Warnings, v.ExpectedWarnings)
			assert.Equal(t, v.Message, m.String())
		})
	}
}

func TestVectorsParsingNegative(t *testing.T) {
	testInvalidMessages(t, "parsing/parsing_negative.json")
}

func TestVectorsGrammarInvalidURIs(t *testing.T) {
	testInvalidMessages(t, "grammar/invalid_uris.json")
}

func TestVectorsGrammarInvalidResources(t *testing.T) {
	testInvalidMessages(t, "grammar/invalid_resources.json")
}

func testInvalidMessages(t *testing.T, file string) {
	t.Helper()
	for name, msg := range loadVectors[string](t, file) {
		t.Run(name, func(t *testing.T) {
			_, err := ParseMessage(msg)
			assert.Error(t, err)
		})
	}
}

func TestVectorsGrammarValidSpecification(t *testing.T) {
	type vector struct {
		Msg   string
		Items struct {
			Statement, RequestID *string
			Resources            []string
		}
	}
	for name, v := range loadVectors[vector](t, "grammar/valid_specification.json") {
		t.Run(name, func(t *testing.T) {
			m, err := ParseMessage(v.Msg)
			require.NoError(t, err)
			// Preserve the difference between absent and explicitly empty fields.
			assert.Equal(t, v.Items.Statement, m.Statement)
			assert.Equal(t, v.Items.RequestID, m.RequestID)
			assert.Equal(t, v.Items.Resources, m.Resources)
			assert.Equal(t, v.Msg, m.String())
		})
	}
}

func TestVectorsGrammarValidURIs(t *testing.T) {
	type vector struct{ Msg string }
	for name, v := range loadVectors[vector](t, "grammar/valid_uris.json") {
		t.Run(name, func(t *testing.T) {
			m, err := ParseMessage(v.Msg)
			require.NoError(t, err)
			assert.Equal(t, v.Msg, m.String())
		})
	}
}

func TestVectorsGrammarValidResources(t *testing.T) {
	type vector struct {
		Msg       string
		Resources []string
	}
	for name, v := range loadVectors[vector](t, "grammar/valid_resources.json") {
		t.Run(name, func(t *testing.T) {
			m, err := ParseMessage(v.Msg)
			require.NoError(t, err)
			assert.Equal(t, v.Resources, m.Resources)
			assert.Equal(t, v.Msg, m.String())
		})
	}
}

func TestVectorsGrammarValidChars(t *testing.T) {
	testCharacterVectors(t, "grammar/valid_chars.json")
}

func TestVectorsGrammarInvalidChars(t *testing.T) {
	testCharacterVectors(t, "grammar/invalid_chars.json")
}

func testCharacterVectors(t *testing.T, file string) {
	t.Helper()
	type vector struct {
		Rule, Input string
		Answer      bool
	}
	for name, v := range loadVectors[vector](t, file) {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, v.Answer, validateGrammarRule(t, v.Rule, v.Input), "rule %s on %q", v.Rule, v.Input)
		})
	}
}

// validateGrammarRule exposes ABNF-rule validation to the char-test vectors.
func validateGrammarRule(t *testing.T, rule, input string) bool {
	t.Helper()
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
	t.Fatalf("unsupported grammar rule %q", rule)
	return false
}

// messageFromObject builds a Message from a JSON field object, performing the
// same validations as the string parser.
func messageFromObject(fields map[string]any) (*Message, error) {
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
	// Explicit objects must include the fields that InitMessage can default.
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

// addressWithOriginalCase returns the message's address as it would appear in
// the source message. When AddressRaw is set we emit that exact hex; otherwise
// we emit the EIP-55 checksummed form.
func addressWithOriginalCase(m *Message) string {
	if m.AddressRaw != nil {
		return "0x" + *m.AddressRaw
	}
	return eip55(m.Address)
}

func TestVectorsVerificationPositive(t *testing.T) {
	for name, fields := range loadVectors[map[string]any](t, "verification/verification_positive.json") {
		t.Run(name, func(t *testing.T) {
			m, err := messageFromObject(fields)
			require.NoError(t, err)
			assert.NoError(t, verifyVector(t, m, fields))
		})
	}
}

func TestVectorsVerificationNegative(t *testing.T) {
	// These fixtures do not specify an error code. Check the expected failure
	// so an unrelated signature error cannot hide a missed time or binding check.
	expected := map[string]ErrorType{
		"expired message":        ErrExpiredMessage,
		"domain binding":         ErrDomainMismatch,
		"custom time":            ErrExpiredMessage,
		"custom nonce":           ErrNonceMismatch,
		"malformed signature":    ErrInvalidSignature,
		"wrong signature":        ErrInvalidSignature,
		"not yet valid":          ErrNotYetValidMessage,
		"invalid issuedAt":       ErrInvalidTimeFormat,
		"invalid expirationTime": ErrInvalidTimeFormat,
		"invalid notBefore":      ErrInvalidTimeFormat,
	}
	for name, fields := range loadVectors[map[string]any](t, "verification/verification_negative.json") {
		t.Run(name, func(t *testing.T) {
			want, ok := expected[name]
			require.True(t, ok, "missing expected error for %q", name)
			m, err := messageFromObject(fields)
			if want != ErrInvalidTimeFormat {
				require.NoError(t, err)
				err = verifyVector(t, m, fields)
			}
			assert.ErrorIs(t, err, newError(want))
		})
	}
}

func verifyVector(t *testing.T, m *Message, fields map[string]any) error {
	t.Helper()
	stringField := func(key string) string {
		t.Helper()
		value, ok := fields[key].(string)
		require.True(t, ok, "expected a string for %q", key)
		return value
	}
	params := bindingsFor(m)
	if _, ok := fields["domainBinding"]; ok {
		domain := stringField("domainBinding")
		params.Domain = &domain
	}
	if _, ok := fields["matchNonce"]; ok {
		nonce := stringField("matchNonce")
		params.Nonce = &nonce
	}
	// Keep the shared 2021/2100 validity windows independent of wall time.
	when := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, ok := fields["time"]; ok {
		var err error
		when, err = parseISO8601(stringField("time"))
		require.NoError(t, err)
	}
	params.Time = &when
	_, err := m.VerifyWith(context.Background(), stringField("signature"), params, VerifyOptions{})
	return err
}

func TestVectorsVerificationEIP1271(t *testing.T) {
	type vector struct{ Message, Signature string }
	for name, v := range loadVectors[vector](t, "verification/eip1271.json") {
		t.Run(name, func(t *testing.T) {
			m, err := ParseMessage(v.Message)
			require.NoError(t, err)
			require.Equal(t, v.Message, m.String())
			signature, err := hexutil.Decode(v.Signature)
			require.NoError(t, err)

			// Exercise the wallet call with the original signed bytes offline.
			caller := &fakeCaller{
				chainID:   big.NewInt(int64(m.ChainID)),
				responses: []callResponse{{out: eip1271MagicReturn()}},
			}
			opts := VerifyOptions{ContractVerifier: NewEthCallerVerifier(caller)}
			result, err := m.VerifyWith(context.Background(), v.Signature, bindingsFor(m), opts)
			require.NoError(t, err)
			assert.True(t, result.ContractVerified)
			require.Len(t, caller.calls, 1)
			assert.Equal(t, &m.Address, caller.calls[0].To)
			assert.Equal(t, encodeIsValidSignatureCall(m.EIP191Hash(), signature), caller.calls[0].Data)
		})
	}
}

func TestVectorsObjectsMessageObjects(t *testing.T) {
	type vector struct {
		Msg              map[string]any
		Error            string
		ExpectedWarnings int
	}
	for name, v := range loadVectors[vector](t, "objects/message_objects.json") {
		t.Run(name, func(t *testing.T) {
			m, err := messageFromObject(v.Msg)
			if v.Error == "none" {
				require.NoError(t, err)
				assert.Len(t, m.Warnings, v.ExpectedWarnings)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

func TestVectorsObjectsParsingNegative(t *testing.T) {
	for name, fields := range loadVectors[map[string]any](t, "objects/parsing_negative_objects.json") {
		t.Run(name, func(t *testing.T) {
			_, err := messageFromObject(fields)
			assert.Error(t, err)
		})
	}
}

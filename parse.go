package siwe

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/ethereum/go-ethereum/common"
)

// ParseMessage parses an EIP-4361 formatted message into a Message.
//
// The parser is line-based and follows the ABNF grammar in
// `test-vectors/../ts/packages/siwe-parser/lib/siwe-abnf.txt`. It preserves
// the original address hex case when constructing an AddressRaw, so that
// roundtripping (parse -> String) produces byte-identical output for
// signatures to remain valid.
func ParseMessage(s string) (*Message, error) {
	return parseMessage(s)
}

const (
	preamble = " wants you to sign in with your Ethereum account:"
	tagURI   = "URI: "
	tagVer   = "Version: "
	tagChain = "Chain ID: "
	tagNonce = "Nonce: "
	tagIAT   = "Issued At: "
	tagExp   = "Expiration Time: "
	tagNBF   = "Not Before: "
	tagRID   = "Request ID: "
	tagRes   = "Resources:"
)

func parseMessage(s string) (*Message, error) {
	lines := strings.Split(s, "\n")
	idx := 0
	next := func() (string, bool) {
		if idx >= len(lines) {
			return "", false
		}
		l := lines[idx]
		idx++
		return l, true
	}

	// 1. preamble line: [scheme "://"] domain " wants you to sign..."
	line, ok := next()
	if !ok {
		return nil, newErrorWith(ErrUnableToParseMessage, "preamble", "")
	}
	if !strings.HasSuffix(line, preamble) {
		return nil, newErrorWith(ErrUnableToParseMessage, "preamble suffix", line)
	}
	prefix := strings.TrimSuffix(line, preamble)

	m := &Message{}
	if i := strings.Index(prefix, "://"); i != -1 {
		scheme := prefix[:i]
		if !isValidScheme(scheme) {
			return nil, newErrorWith(ErrInvalidURI, "valid scheme", scheme)
		}
		domain := prefix[i+3:]
		if !validateAuthority(domain) {
			return nil, newErrorWith(ErrInvalidDomain, "valid RFC 3986 authority", domain)
		}
		m.Scheme = &scheme
		m.Domain = domain
	} else {
		if !validateAuthority(prefix) {
			return nil, newErrorWith(ErrInvalidDomain, "valid RFC 3986 authority", prefix)
		}
		m.Domain = prefix
	}

	// 2. address line: "0x" 40*hex
	line, ok = next()
	if !ok {
		return nil, newErrorWith(ErrInvalidAddress, "address line", "")
	}
	if len(line) != 42 || line[0] != '0' || line[1] != 'x' {
		return nil, newErrorWith(ErrInvalidAddress, "0x + 40 hex", line)
	}
	hexPart := line[2:]
	for i := 0; i < len(hexPart); i++ {
		if !isHEXDIG(hexPart[i]) {
			return nil, newErrorWith(ErrInvalidAddress, "hex characters", line)
		}
	}
	addr, err := hex.DecodeString(hexPart)
	if err != nil || len(addr) != 20 {
		return nil, newErrorWith(ErrInvalidAddress, "valid hex", line)
	}
	var a common.Address
	copy(a[:], addr)
	m.Address = a
	switch classifyAddressCase(hexPart) {
	case "mixed":
		if !isEIP55(line) {
			return nil, newErrorWith(ErrInvalidAddress, "EIP-55 checksum", line)
		}
	case "upper", "lower":
		raw := hexPart
		m.AddressRaw = &raw
		m.Warnings = append(m.Warnings, fmt.Sprintf("address is not EIP-55 checksummed - %s", line))
	}

	// 3. statement block: three variants per ABNF
	//    a) LF statement LF LF          -> explicit statement
	//    b) empty-statement (LF LF LF)  -> explicit empty statement
	//    c) LF LF                       -> no statement
	line, ok = next()
	if !ok {
		return nil, newErrorWith(ErrUnableToParseMessage, "blank line after address", "")
	}
	if line != "" {
		return nil, newErrorWith(ErrUnableToParseMessage, "blank line after address", line)
	}
	// Peek at the next line. Three possibilities:
	// - empty  -> could be empty-statement or no-statement; peek further
	// - nonempty -> statement, consume it, then require blank line, then URI
	line, ok = next()
	if !ok {
		return nil, newErrorWith(ErrUnableToParseMessage, "content after address", "")
	}
	var uriLine string
	switch {
	case line == "":
		// Either no-statement (next is URI) or empty-statement (next is blank, then URI).
		peek, havePeek := next()
		if !havePeek {
			return nil, newErrorWith(ErrUnableToParseMessage, "URI line", "")
		}
		if peek == "" {
			// empty-statement: next real line is URI
			empty := ""
			m.Statement = &empty
			uri, ok2 := next()
			if !ok2 {
				return nil, newErrorWith(ErrUnableToParseMessage, "URI line", "")
			}
			uriLine = uri
		} else {
			// no statement; peek is URI line
			uriLine = peek
		}
	default:
		if !isValidStatement(line) {
			return nil, newErrorWith(ErrInvalidStatement, "printable ASCII no LF", line)
		}
		stmt := line
		m.Statement = &stmt
		blank, ok2 := next()
		if !ok2 || blank != "" {
			return nil, newErrorWith(ErrUnableToParseMessage, "blank line after statement", blank)
		}
		uri, ok3 := next()
		if !ok3 {
			return nil, newErrorWith(ErrUnableToParseMessage, "URI line", "")
		}
		uriLine = uri
	}

	// 4. URI
	if !strings.HasPrefix(uriLine, tagURI) {
		return nil, newErrorWith(ErrUnableToParseMessage, "URI tag", uriLine)
	}
	uri := strings.TrimPrefix(uriLine, tagURI)
	if !validateURI(uri) {
		return nil, newErrorWith(ErrInvalidURI, "valid RFC 3986 URI", uri)
	}
	m.URI = uri

	// 5. Version
	line, ok = next()
	if !ok || !strings.HasPrefix(line, tagVer) {
		return nil, newErrorWith(ErrUnableToParseMessage, "Version tag", line)
	}
	ver := strings.TrimPrefix(line, tagVer)
	if ver != "1" {
		return nil, newErrorWith(ErrInvalidMessageVersion, "1", ver)
	}
	m.Version = ver

	// 6. Chain ID
	line, ok = next()
	if !ok || !strings.HasPrefix(line, tagChain) {
		return nil, newErrorWith(ErrUnableToParseMessage, "Chain ID tag", line)
	}
	chainStr := strings.TrimPrefix(line, tagChain)
	if chainStr == "" {
		return nil, newErrorWith(ErrUnableToParseMessage, "positive integer", chainStr)
	}
	for i := 0; i < len(chainStr); i++ {
		if !isDIGIT(chainStr[i]) {
			return nil, newErrorWith(ErrUnableToParseMessage, "positive integer", chainStr)
		}
	}
	cid, err := strconv.Atoi(chainStr)
	if err != nil {
		return nil, newErrorWith(ErrUnableToParseMessage, "integer chain ID", chainStr)
	}
	if len(chainStr) > 1 && chainStr[0] == '0' {
		return nil, newErrorWith(ErrUnableToParseMessage, "canonical chain ID", chainStr)
	}
	m.ChainID = cid

	// 7. Nonce
	line, ok = next()
	if !ok || !strings.HasPrefix(line, tagNonce) {
		return nil, newErrorWith(ErrUnableToParseMessage, "Nonce tag", line)
	}
	nonce := strings.TrimPrefix(line, tagNonce)
	if err := validateNonce(nonce); err != nil {
		return nil, err
	}
	m.Nonce = nonce

	// 8. Issued At
	line, ok = next()
	if !ok || !strings.HasPrefix(line, tagIAT) {
		return nil, newErrorWith(ErrUnableToParseMessage, "Issued At tag", line)
	}
	iat := strings.TrimPrefix(line, tagIAT)
	if !isValidISO8601(iat) {
		return nil, newErrorWith(ErrInvalidTimeFormat, "ISO 8601", iat)
	}
	m.IssuedAt = iat

	// 9. Optional Expiration Time / Not Before / Request ID / Resources (ordered)
	line, ok = next()
	if ok {
		if strings.HasPrefix(line, tagExp) {
			exp := strings.TrimPrefix(line, tagExp)
			if !isValidISO8601(exp) {
				return nil, newErrorWith(ErrInvalidTimeFormat, "ISO 8601", exp)
			}
			m.ExpirationTime = &exp
			line, ok = next()
		}
	}
	if ok {
		if strings.HasPrefix(line, tagNBF) {
			nbf := strings.TrimPrefix(line, tagNBF)
			if !isValidISO8601(nbf) {
				return nil, newErrorWith(ErrInvalidTimeFormat, "ISO 8601", nbf)
			}
			m.NotBefore = &nbf
			line, ok = next()
		}
	}
	if ok {
		if strings.HasPrefix(line, tagRID) {
			rid := strings.TrimPrefix(line, tagRID)
			if !isValidRequestID(rid) {
				return nil, newErrorWith(ErrInvalidRequestID, "*pchar", rid)
			}
			m.RequestID = &rid
			line, ok = next()
		}
	}
	if ok {
		if line == tagRes {
			resources := []string{}
			for {
				rl, rok := next()
				if !rok {
					break
				}
				if !strings.HasPrefix(rl, "- ") {
					return nil, newErrorWith(ErrUnableToParseMessage, "resource list item", rl)
				}
				r := strings.TrimPrefix(rl, "- ")
				if !validateURI(r) {
					return nil, newErrorWith(ErrInvalidURI, "valid RFC 3986 URI", r)
				}
				resources = append(resources, r)
			}
			m.Resources = resources
			m.resourcesSet = true
		} else if line != "" || idx < len(lines) {
			// Unexpected trailing content (non-empty line not matching any tag).
			return nil, newErrorWith(ErrUnableToParseMessage, "known field tag", line)
		}
	}
	if idx < len(lines) && m.Resources == nil {
		// There was extra content after the last expected field.
		return nil, newErrorWith(ErrUnableToParseMessage, "end of message", strings.Join(lines[idx:], "\n"))
	}

	if rendered := m.String(); rendered != s {
		return nil, newErrorWith(ErrUnableToParseMessage, "canonical EIP-4361 message", "non-canonical serialization")
	}

	return m, nil
}

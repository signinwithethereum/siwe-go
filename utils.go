package siwe

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

const nonceAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// GenerateNonce returns a cryptographically random 17-character alphanumeric
// nonce suitable for the EIP-4361 `nonce` field.
func GenerateNonce() string {
	// 17 chars of 62-symbol alphabet ≈ 101 bits of entropy.
	out := make([]byte, 17)
	buf := make([]byte, 17)
	if _, err := rand.Read(buf); err != nil {
		// crypto/rand should not fail in practice; if it does, panic is the
		// least worst option since returning a weak nonce would silently
		// compromise replay resistance.
		panic(fmt.Errorf("siwe: crypto/rand failed: %w", err))
	}
	for i, b := range buf {
		out[i] = nonceAlphabet[int(b)%len(nonceAlphabet)]
	}
	return string(out)
}

// validateNonce enforces the EIP-4361 nonce rule: 8+ alphanumeric characters.
func validateNonce(n string) error {
	if len(n) < 8 {
		return newErrorWith(ErrInvalidNonce, "8+ alphanumeric characters", n)
	}
	for i := 0; i < len(n); i++ {
		b := n[i]
		if !isALPHA(b) && !isDIGIT(b) {
			return newErrorWith(ErrInvalidNonce, "alphanumeric characters only", n)
		}
	}
	return nil
}

// isValidScheme validates an RFC 3986 URI scheme per the ABNF.
func isValidScheme(s string) bool {
	if s == "" {
		return false
	}
	return pScheme(s, 0) == len(s)
}

// isValidStatement validates the EIP-4361 ABNF statement rule. Per the ABNF:
//
//	statement = *( reserved / unreserved / " " )
//
// In effect: printable ASCII reserved and unreserved URI characters plus space.
// Line breaks are disallowed. The empty string is permitted (see
// `empty-statement` in the grammar).
func isValidStatement(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isStatementChar(s[i]) {
			return false
		}
	}
	return true
}

func isStatementChar(b byte) bool {
	return isALPHA(b) || isDIGIT(b) ||
		b == ' ' ||
		b == ':' || b == '/' || b == '?' || b == '#' || b == '[' || b == ']' || b == '@' ||
		b == '!' || b == '$' || b == '&' || b == '\'' || b == '(' || b == ')' || b == '*' ||
		b == '+' || b == ',' || b == ';' || b == '=' ||
		b == '-' || b == '.' || b == '_' || b == '~'
}

// isValidRequestID validates the EIP-4361 ABNF request-id rule (`*pchar`).
func isValidRequestID(s string) bool {
	for i := 0; i < len(s); {
		if j := pPctEncoded(s, i); j != -1 {
			i = j
			continue
		}
		if isPcharLiteral(s[i]) {
			i++
			continue
		}
		return false
	}
	return true
}

// isValidISO8601 validates a strict ISO 8601 / RFC 3339 datetime string using
// Go's time package. Rejects loose formats like "Wed Oct 05 2011".
func isValidISO8601(s string) bool {
	_, err := parseISO8601(s)
	return err == nil
}

// parseISO8601 parses a datetime per the EIP-4361 `date-time` rule (RFC 3339
// date-time). Accepts fractional seconds of any precision and timezone
// offsets including "Z".
func parseISO8601(s string) (time.Time, error) {
	// Must match: full-date "T" full-time where full-time = partial-time time-offset.
	// Validate structure with a regex-style scan, then let time.Parse enforce
	// the semantic ranges (e.g. month 1-12, day in month range).
	if !syntacticISO8601(s) {
		return time.Time{}, fmt.Errorf("invalid ISO 8601 syntax: %q", s)
	}
	// RFC3339Nano covers fractional seconds and any offset including Z.
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	// Some RFC 3339 corners (e.g. upper-case T/Z omitted) fall through. Try a
	// lower/upper-case normalized variant since the ABNF is case-insensitive
	// on the T and Z literals but RFC3339Nano only accepts uppercase.
	norm := strings.ReplaceAll(s, "t", "T")
	norm = strings.ReplaceAll(norm, "z", "Z")
	return time.Parse(time.RFC3339Nano, norm)
}

// beforeTimestamp compares a nanosecond clock with a parsed RFC 3339 bound.
// time.Parse truncates fractional digits beyond nanoseconds. At equality a
// nonzero discarded digit means the signed instant is still in the future.
func beforeTimestamp(when, bound time.Time, raw string) bool {
	if !when.Equal(bound) {
		return when.Before(bound)
	}
	_, fraction, ok := strings.Cut(raw, ".")
	if !ok {
		return false
	}
	if zone := strings.IndexAny(fraction, "Zz+-"); zone > 9 {
		return strings.Trim(fraction[9:zone], "0") != ""
	}
	return false
}

// syntacticISO8601 checks YYYY-MM-DDTHH:MM:SS[.frac][Z|±HH:MM] shape quickly
// before handing to time.Parse. Rejects garbage like "Wed Oct 05 ...".
func syntacticISO8601(s string) bool {
	// Minimum: 2006-01-02T15:04:05Z → 20 chars
	if len(s) < 20 {
		return false
	}
	if !(isDIGIT(s[0]) && isDIGIT(s[1]) && isDIGIT(s[2]) && isDIGIT(s[3])) {
		return false
	}
	if s[4] != '-' || !isDIGIT(s[5]) || !isDIGIT(s[6]) {
		return false
	}
	if s[7] != '-' || !isDIGIT(s[8]) || !isDIGIT(s[9]) {
		return false
	}
	if s[10] != 'T' && s[10] != 't' {
		return false
	}
	if !isDIGIT(s[11]) || !isDIGIT(s[12]) || s[13] != ':' {
		return false
	}
	if !isDIGIT(s[14]) || !isDIGIT(s[15]) || s[16] != ':' {
		return false
	}
	if !isDIGIT(s[17]) || !isDIGIT(s[18]) {
		return false
	}
	i := 19
	if i < len(s) && s[i] == '.' {
		i++
		start := i
		for i < len(s) && isDIGIT(s[i]) {
			i++
		}
		if i == start {
			return false
		}
	}
	if i >= len(s) {
		return false
	}
	if s[i] == 'Z' || s[i] == 'z' {
		return i+1 == len(s)
	}
	if s[i] == '+' || s[i] == '-' {
		if i+6 != len(s) {
			return false
		}
		// time.Parse can normalize out-of-range offset components.
		return isDIGIT(s[i+1]) && isDIGIT(s[i+2]) && s[i+1:i+3] <= "23" &&
			s[i+3] == ':' && isDIGIT(s[i+4]) && isDIGIT(s[i+5]) && s[i+4:i+6] <= "59"
	}
	return false
}

// eip55 returns the EIP-55 checksummed hex address (with `0x` prefix).
func eip55(addr common.Address) string {
	raw := hex.EncodeToString(addr[:])
	hash := crypto.Keccak256([]byte(raw))
	out := make([]byte, 42)
	out[0] = '0'
	out[1] = 'x'
	for i := 0; i < 40; i++ {
		c := raw[i]
		hv := hash[i/2]
		if i%2 == 0 {
			hv >>= 4
		}
		if (c >= 'a' && c <= 'f') && (hv&0x8) != 0 {
			out[2+i] = c - 32 // to upper
		} else {
			out[2+i] = c
		}
	}
	return string(out)
}

// isEIP55 reports whether a mixed-case address matches the EIP-55 checksum.
func isEIP55(addressWithPrefix string) bool {
	if !strings.HasPrefix(addressWithPrefix, "0x") || len(addressWithPrefix) != 42 {
		return false
	}
	// Reject if the hex contains any non-hex characters.
	for i := 2; i < 42; i++ {
		if !isHEXDIG(addressWithPrefix[i]) {
			return false
		}
	}
	var addr common.Address
	_, err := hex.Decode(addr[:], []byte(addressWithPrefix[2:]))
	if err != nil {
		return false
	}
	return eip55(addr) == addressWithPrefix
}

// classifyAddressCase returns one of "upper", "lower", "mixed" for a 40-char
// hex string (no 0x prefix). Distinguishes between addresses where the checksum
// can be enforced ("mixed") and where it cannot ("upper"/"lower").
func classifyAddressCase(hexPart string) string {
	hasLower := false
	hasUpper := false
	for i := 0; i < len(hexPart); i++ {
		b := hexPart[i]
		if b >= 'a' && b <= 'f' {
			hasLower = true
		}
		if b >= 'A' && b <= 'F' {
			hasUpper = true
		}
	}
	if hasLower && hasUpper {
		return "mixed"
	}
	if hasUpper {
		return "upper"
	}
	return "lower"
}

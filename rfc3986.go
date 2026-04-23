package siwe

import "strconv"

// This file implements a strict RFC 3986 URI validator following the ABNF
// grammar used by the canonical EIP-4361 parser
// (ts/packages/siwe-parser/lib/siwe-abnf.txt). The implementation is a
// straightforward recursive-descent parser: each `p*` helper returns the
// index after consuming the rule on success, or -1 on failure.
//
// The grammar is ASCII-only, so we operate on bytes directly.

func isALPHA(b byte) bool  { return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') }
func isDIGIT(b byte) bool  { return b >= '0' && b <= '9' }
func isHEXDIG(b byte) bool { return isDIGIT(b) || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F') }

// scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )
func pScheme(s string, i int) int {
	if i >= len(s) || !isALPHA(s[i]) {
		return -1
	}
	i++
	for i < len(s) {
		b := s[i]
		if isALPHA(b) || isDIGIT(b) || b == '+' || b == '-' || b == '.' {
			i++
			continue
		}
		break
	}
	return i
}

// pct-encoded = "%" HEXDIG HEXDIG
func pPctEncoded(s string, i int) int {
	if i+2 >= len(s) || s[i] != '%' || !isHEXDIG(s[i+1]) || !isHEXDIG(s[i+2]) {
		return -1
	}
	return i + 3
}

// userinfo = *(%d97-122 / %d65-90 / %d48-57 / pct-encoded / %d33 / %d36 /
//             %d38-46 / %d58-59 / %d61 / %d95 / %d126)
func isUserinfoChar(b byte) bool {
	return isALPHA(b) || isDIGIT(b) ||
		b == '!' || b == '$' ||
		(b >= '&' && b <= '.') || // 38-46: & ' ( ) * + , - .
		b == ':' || b == ';' || b == '=' || b == '_' || b == '~'
}

func pUserinfo(s string, i int) int {
	for i < len(s) {
		if j := pPctEncoded(s, i); j != -1 {
			i = j
			continue
		}
		if i < len(s) && isUserinfoChar(s[i]) {
			i++
			continue
		}
		break
	}
	return i
}

// reg-name-char = %d97-122 / %d65-90 / %d48-57 / pct-encoded / %d33 / %d36 /
//                 %d38-46 / %d59 / %d61 / %d95 / %d126
func isRegNameChar(b byte) bool {
	return isALPHA(b) || isDIGIT(b) ||
		b == '!' || b == '$' ||
		(b >= '&' && b <= '.') ||
		b == ';' || b == '=' || b == '_' || b == '~'
}

func pRegName(s string, i int) int {
	for i < len(s) {
		if j := pPctEncoded(s, i); j != -1 {
			i = j
			continue
		}
		if i < len(s) && isRegNameChar(s[i]) {
			i++
			continue
		}
		break
	}
	return i
}

// dec-octet: 1-3 digits, value 0-255, leading zeros allowed per the relaxed
// grammar in the EIP-4361 ABNF ("early RFC 790 did show leading-zero padding").
func pDecOctet(s string, i int) int {
	start := i
	for i < len(s) && isDIGIT(s[i]) && i-start < 3 {
		i++
	}
	if i == start {
		return -1
	}
	n, err := strconv.Atoi(s[start:i])
	if err != nil || n > 255 {
		return -1
	}
	return i
}

// IPv4address = dec-octet "." dec-octet "." dec-octet "." dec-octet
func pIPv4(s string, i int) int {
	for d := 0; d < 4; d++ {
		j := pDecOctet(s, i)
		if j == -1 {
			return -1
		}
		i = j
		if d < 3 {
			if i >= len(s) || s[i] != '.' {
				return -1
			}
			i++
		}
	}
	return i
}

// pH16: 1-4 HEXDIG
func pH16(s string, i int) int {
	start := i
	for i < len(s) && isHEXDIG(s[i]) && i-start < 4 {
		i++
	}
	if i == start {
		return -1
	}
	return i
}

// IPv6address: parse per ABNF nodcolon / dcolon with optional trailing IPv4.
// We check the canonical forms via a single enumerated parser.
//
// nodcolon = (h16n *h16cn) [":" IPv4address]
// dcolon   = [h16 *h16c] "::" (((h16n *h16cn) [":" IPv4address]) / [IPv4address])
//
// We implement IPv6address as follows: scan until ']' (caller provides the
// brackets). Count `h16` groups and presence of "::". Validate total group
// count with or without a trailing IPv4.
func pIPv6(s string, i, end int) bool {
	// Walk up to `end` counting colons and h16 groups.
	// Accept the shapes:
	//   h16 (":" h16){7}                           -- 8 groups, no ::
	//   h16 (":" h16){0,6} IPv4                    -- 6 groups + IPv4 (no ::)
	//   (h16 (":" h16)*)? "::" (h16 (":" h16)*)?   -- with ::
	//   (h16 (":" h16)*)? "::" (h16 ":"){0,n} IPv4 -- :: + IPv4
	//
	// We parse left of "::", optional "::", right of "::", optional trailing IPv4.

	left, leftCount, leftOK := parseH16Group(s, i, end)
	if !leftOK {
		return false
	}
	hasDouble := false
	// After left group, check "::" marker.
	if left+1 < end && s[left] == ':' && s[left+1] == ':' {
		hasDouble = true
		left += 2
	}
	// Now parse right side until we optionally hit an IPv4.
	right, rightCount, rightOK := parseH16Group(s, left, end)
	if !rightOK {
		return false
	}
	// Optional trailing IPv4. After a colon when h16 groups exist on either
	// side; or directly when following "::" with no right-side h16 groups.
	hasIPv4 := false
	if right < end {
		if s[right] == ':' && (leftCount > 0 || rightCount > 0) {
			if j := pIPv4(s, right+1); j != -1 && j == end {
				hasIPv4 = true
				right = j
			}
		} else if hasDouble && rightCount == 0 {
			if j := pIPv4(s, right); j != -1 && j == end {
				hasIPv4 = true
				right = j
			}
		}
	}

	// After a trailing IPv4, the four octets count as two 16-bit groups.
	if right != end {
		return false
	}

	total := leftCount + rightCount
	if hasIPv4 {
		total += 2
	}
	if hasDouble {
		// "::" replaces at least one group; total must be <= 8 and <= 7 effective.
		return total <= 7
	}
	// No "::": must have exactly 8 groups (possibly with IPv4 counting as 2).
	return total == 8
}

// parseH16Group parses zero or more h16 separated by ":" (not starting at "::").
// Returns new index, group count, and success. Stops at "::" or non-hex boundary.
func parseH16Group(s string, i, end int) (int, int, bool) {
	count := 0
	for i < end {
		// Peek: if we're at "::", stop (do not consume).
		if i+1 < end && s[i] == ':' && s[i+1] == ':' {
			break
		}
		// If starting with ":" this is only valid after at least one group.
		if s[i] == ':' {
			if count == 0 {
				break
			}
			// Consume separator.
			i++
			if i >= end {
				return i, count, false
			}
		}
		// Try to parse h16 here.
		j := pH16(s, i)
		if j == -1 {
			if count == 0 {
				// Zero groups - still OK.
				return i, 0, true
			}
			return i, count, false
		}
		// If followed by ".", this h16 is actually the first octet of an IPv4;
		// don't consume it here.
		if j < end && s[j] == '.' {
			if count == 0 {
				return i, 0, true
			}
			// Roll back to the colon before this h16.
			return i - 1, count, true
		}
		count++
		i = j
	}
	return i, count, true
}

// IPvFuture = "v" 1*HEXDIG "." 1*( userinfo-like-chars )
func pIPvFuture(s string, i, end int) bool {
	if i >= end || (s[i] != 'v' && s[i] != 'V') {
		return false
	}
	i++
	start := i
	for i < end && isHEXDIG(s[i]) {
		i++
	}
	if i == start {
		return false
	}
	if i >= end || s[i] != '.' {
		return false
	}
	i++
	if i >= end {
		return false
	}
	for i < end {
		b := s[i]
		if isUserinfoChar(b) {
			i++
			continue
		}
		return false
	}
	return true
}

// IP-literal = "[" (IPv6address / IPvFuture) "]"
func pIPLiteral(s string, i int) int {
	if i >= len(s) || s[i] != '[' {
		return -1
	}
	// Find closing bracket.
	end := -1
	for j := i + 1; j < len(s); j++ {
		if s[j] == ']' {
			end = j
			break
		}
	}
	if end == -1 {
		return -1
	}
	inner := i + 1
	if pIPv6(s, inner, end) || pIPvFuture(s, inner, end) {
		return end + 1
	}
	return -1
}

// host = IP-literal / (IPv4address !reg-name-char) / reg-name
func pHost(s string, i int) int {
	if j := pIPLiteral(s, i); j != -1 {
		return j
	}
	// Try IPv4address but only if the next char after is not a reg-name char.
	if j := pIPv4(s, i); j != -1 {
		if j == len(s) || !(isRegNameChar(s[j]) || s[j] == '%') {
			return j
		}
	}
	return pRegName(s, i)
}

// port = *DIGIT
func pPort(s string, i int) int {
	for i < len(s) && isDIGIT(s[i]) {
		i++
	}
	return i
}

// authority = [ userinfo "@" ] host [ ":" port ]
func pAuthority(s string, i int) int {
	// Look for "@" to detect userinfo. Must appear before the next "/", "?", "#".
	at := -1
	for j := i; j < len(s); j++ {
		if s[j] == '@' {
			at = j
			break
		}
		if s[j] == '/' || s[j] == '?' || s[j] == '#' {
			break
		}
	}
	if at != -1 {
		if j := pUserinfo(s, i); j != at {
			return -1
		}
		i = at + 1
	}
	i = pHost(s, i)
	if i == -1 {
		return -1
	}
	if i < len(s) && s[i] == ':' {
		i = pPort(s, i+1)
	}
	return i
}

// pchar = unreserved / pct-encoded / sub-delims / ":" / "@"
//
// Bytes per ABNF: %d97-122 / %d65-90 / %d48-57 / pct-encoded / %d33 / %d36 /
//                 %d38-46 / %d58-59 / %d61 / %d64 / %d95 / %d126
func isPcharLiteral(b byte) bool {
	return isALPHA(b) || isDIGIT(b) ||
		b == '!' || b == '$' ||
		(b >= '&' && b <= '.') ||
		b == ':' || b == ';' || b == '=' || b == '@' || b == '_' || b == '~'
}

func pSegment(s string, i int) int {
	for i < len(s) {
		if j := pPctEncoded(s, i); j != -1 {
			i = j
			continue
		}
		if i < len(s) && isPcharLiteral(s[i]) {
			i++
			continue
		}
		break
	}
	return i
}

func pSegmentNZ(s string, i int) int {
	start := i
	i = pSegment(s, i)
	if i == start {
		return -1
	}
	return i
}

// path-abempty = *( "/" segment )
func pPathAbempty(s string, i int) int {
	for i < len(s) && s[i] == '/' {
		i++
		i = pSegment(s, i)
	}
	return i
}

// path-absolute = "/" [ segment-nz *( "/" segment ) ]
func pPathAbsolute(s string, i int) int {
	if i >= len(s) || s[i] != '/' {
		return -1
	}
	i++
	j := pSegmentNZ(s, i)
	if j == -1 {
		return i
	}
	i = j
	for i < len(s) && s[i] == '/' {
		i++
		i = pSegment(s, i)
	}
	return i
}

// path-rootless = segment-nz *( "/" segment )
func pPathRootless(s string, i int) int {
	j := pSegmentNZ(s, i)
	if j == -1 {
		return -1
	}
	i = j
	for i < len(s) && s[i] == '/' {
		i++
		i = pSegment(s, i)
	}
	return i
}

// hier-part = "//" authority path-abempty / path-absolute / path-rootless / path-empty
func pHierPart(s string, i int) int {
	if i+1 < len(s) && s[i] == '/' && s[i+1] == '/' {
		j := pAuthority(s, i+2)
		if j == -1 {
			return -1
		}
		return pPathAbempty(s, j)
	}
	if j := pPathAbsolute(s, i); j != -1 {
		return j
	}
	if j := pPathRootless(s, i); j != -1 {
		return j
	}
	// path-empty
	return i
}

// query = *(pchar / "/" / "?")
// fragment = *(pchar / "/" / "?")
func pQueryOrFragment(s string, i int) int {
	for i < len(s) {
		if j := pPctEncoded(s, i); j != -1 {
			i = j
			continue
		}
		if i < len(s) {
			b := s[i]
			if isPcharLiteral(b) || b == '/' || b == '?' {
				i++
				continue
			}
		}
		break
	}
	return i
}

// validateURI returns nil iff s is a syntactically valid RFC 3986 URI per the
// EIP-4361 ABNF.
func validateURI(s string) bool {
	i := pScheme(s, 0)
	if i == -1 || i >= len(s) || s[i] != ':' {
		return false
	}
	i++
	i = pHierPart(s, i)
	if i == -1 {
		return false
	}
	if i < len(s) && s[i] == '?' {
		i = pQueryOrFragment(s, i+1)
	}
	if i < len(s) && s[i] == '#' {
		i = pQueryOrFragment(s, i+1)
	}
	return i == len(s)
}

// validateAuthority returns true iff s is a valid RFC 3986 authority
// (used for the `domain` field per the EIP-4361 ABNF).
func validateAuthority(s string) bool {
	if s == "" {
		return false
	}
	return pAuthority(s, 0) == len(s)
}

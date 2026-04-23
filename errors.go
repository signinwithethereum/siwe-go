package siwe

import "fmt"

// ErrorType is a structured error type for SIWE validation and verification.
type ErrorType string

// Error type codes. These match the identifiers used by the canonical
// TypeScript implementation (@signinwithethereum/siwe).
const (
	ErrExpiredMessage         ErrorType = "Expired message."
	ErrInvalidDomain          ErrorType = "Invalid domain."
	ErrSchemeMismatch         ErrorType = "Scheme does not match provided scheme for verification."
	ErrDomainMismatch         ErrorType = "Domain does not match provided domain for verification."
	ErrNonceMismatch          ErrorType = "Nonce does not match provided nonce for verification."
	ErrURIMismatch            ErrorType = "URI does not match provided URI for verification."
	ErrChainIDMismatch        ErrorType = "Chain ID does not match provided chain ID for verification."
	ErrRequestIDMismatch      ErrorType = "Request ID does not match provided request ID for verification."
	ErrInvalidAddress         ErrorType = "Invalid address."
	ErrInvalidURI             ErrorType = "URI does not conform to RFC 3986."
	ErrInvalidNonce           ErrorType = "Nonce size smaller then 8 characters or is not alphanumeric."
	ErrNotYetValidMessage     ErrorType = "Message is not valid yet."
	ErrInvalidSignature       ErrorType = "Signature does not match address of the message."
	ErrInvalidSignatureChain  ErrorType = "Contract wallet verification provider chain does not match message chain ID."
	ErrInvalidTimeFormat      ErrorType = "Invalid time format."
	ErrInvalidMessageVersion  ErrorType = "Invalid message version."
	ErrUnableToParseMessage   ErrorType = "Unable to parse the message."
	ErrMissingDomain          ErrorType = "Domain is required for verification."
	ErrMissingNonce           ErrorType = "Nonce is required for verification."
	ErrMissingURI             ErrorType = "URI is required in strict mode."
	ErrMissingChainID         ErrorType = "Chain ID is required in strict mode."
	ErrInvalidParams          ErrorType = "Invalid parameters passed to verify."
	ErrMalformedMessage       ErrorType = "Message could not be prepared for signing."
	ErrInvalidStatement       ErrorType = "Statement contains invalid characters."
	ErrInvalidRequestID       ErrorType = "Request ID contains invalid characters."
)

// Error is a structured SIWE error. It carries a type code plus optional
// expected/received context so callers can match against specific failures
// without parsing free-form messages.
type Error struct {
	Type     ErrorType
	Expected string
	Received string
}

func (e *Error) Error() string {
	switch {
	case e.Expected != "" && e.Received != "":
		return fmt.Sprintf("%s Expected: %s. Received: %s.", e.Type, e.Expected, e.Received)
	case e.Expected != "":
		return fmt.Sprintf("%s Expected: %s.", e.Type, e.Expected)
	case e.Received != "":
		return fmt.Sprintf("%s Received: %s.", e.Type, e.Received)
	default:
		return string(e.Type)
	}
}

// Is supports errors.Is matching by type code.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	if !ok {
		return false
	}
	return e.Type == t.Type
}

func newError(t ErrorType) error { return &Error{Type: t} }

func newErrorWith(t ErrorType, expected, received string) error {
	return &Error{Type: t, Expected: expected, Received: received}
}

// Legacy error types, kept for backward compatibility with prior releases of
// this package. New code should use the typed Error above together with the
// Err* constants.

// ExpiredMessage is a legacy error returned when the message has expired.
type ExpiredMessage struct{ string }

// InvalidMessage is a legacy error returned for malformed / invalid messages.
type InvalidMessage struct{ string }

// InvalidSignature is a legacy error returned when signature verification fails.
type InvalidSignature struct{ string }

func (m *ExpiredMessage) Error() string   { return fmt.Sprintf("Expired Message: %s", m.string) }
func (m *InvalidMessage) Error() string   { return fmt.Sprintf("Invalid Message: %s", m.string) }
func (m *InvalidSignature) Error() string { return fmt.Sprintf("Invalid Signature: %s", m.string) }

package skadnetwork

import (
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrInvalidJSON indicates that the input is not a valid single JSON object
	// or contains duplicate keys.
	ErrInvalidJSON = errors.New("skadnetwork: invalid JSON")

	// ErrUnsupportedVersion indicates that the "version" field is not supported.
	ErrUnsupportedVersion = errors.New("skadnetwork: unsupported version")

	// ErrSchemaViolation indicates that a postback, ad impression, or web ad
	// payload violates SKAdNetwork structural, type, range, format, or
	// cross-field rules.
	ErrSchemaViolation = errors.New("skadnetwork: schema validation failed")

	// ErrInvalidSignature indicates that a postback, ad impression, or web ad
	// response signature is not valid Base64, was checked against an invalid or
	// non-P-256 public key in [VerifyImpression] or [VerifyWebAdResponse], or
	// failed cryptographic verification.
	ErrInvalidSignature = errors.New("skadnetwork: invalid attribution signature")
)

// FieldIssue describes a single validation issue on a specific field (or on
// the payload as a whole when Field is empty).
type FieldIssue struct {
	// Field is the parameter name (for example, "campaign-id" or "source_domain"),
	// or empty when the issue applies to the payload as a whole.
	Field string `json:"field,omitempty"`

	// Message describes why validation failed.
	Message string `json:"message"`
}

// String formats the issue in a human-readable form ("field: message" or "message").
func (f FieldIssue) String() string {
	if f.Field == "" {
		return f.Message
	}
	return fmt.Sprintf("%s: %s", f.Field, f.Message)
}

// ValidationError is returned when a postback, ad impression, or web ad
// payload fails validation.
//
// Use [errors.Is] to match the high-level error category ([ErrInvalidJSON],
// [ErrUnsupportedVersion], [ErrSchemaViolation], or [ErrInvalidSignature]) and
// [errors.As] to inspect individual field-level [ValidationError.Issues].
type ValidationError struct {
	// Kind is the sentinel error categorizing the failure.
	Kind error

	// Issues lists the specific problems found in deterministic order.
	Issues []FieldIssue
}

// Error implements the error interface.
func (e *ValidationError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if len(e.Issues) == 0 {
		if e.Kind != nil {
			return e.Kind.Error()
		}
		return "skadnetwork: validation failed"
	}

	parts := make([]string, len(e.Issues))
	for i, issue := range e.Issues {
		parts[i] = issue.String()
	}
	if e.Kind != nil {
		return fmt.Sprintf("%s: %s", e.Kind.Error(), strings.Join(parts, "; "))
	}
	return strings.Join(parts, "; ")
}

// Unwrap returns the underlying sentinel error for use with [errors.Is].
func (e *ValidationError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Kind
}

func newValidationError(kind error, issues ...FieldIssue) *ValidationError {
	return &ValidationError{
		Kind:   kind,
		Issues: issues,
	}
}

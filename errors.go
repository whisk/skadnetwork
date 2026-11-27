package skadnetwork

import (
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrInvalidJSON indicates that the input is not a valid JSON object.
	ErrInvalidJSON = errors.New("skadnetwork: invalid JSON")

	// ErrUnsupportedVersion indicates that the postback version is not supported.
	ErrUnsupportedVersion = errors.New("skadnetwork: unsupported version")

	// ErrSchemaViolation indicates that the postback violates SKAdNetwork structural,
	// type, range, format, or cross-field rules.
	ErrSchemaViolation = errors.New("skadnetwork: schema validation failed")

	// ErrInvalidSignature indicates that attribution-signature failed cryptographic verification.
	ErrInvalidSignature = errors.New("skadnetwork: invalid attribution signature")
)

// FieldIssue describes a single validation issue on a specific postback field or rule.
type FieldIssue struct {
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

// String formats the issue in a human-readable form.
func (f FieldIssue) String() string {
	if f.Field == "" {
		return f.Message
	}
	return fmt.Sprintf("%s: %s", f.Field, f.Message)
}

// ValidationError is returned when a postback fails validation.
//
// Use errors.Is to match the high-level error category (ErrInvalidJSON,
// ErrUnsupportedVersion, ErrSchemaViolation, or ErrInvalidSignature) and
// errors.As to inspect individual field-level Issues.
type ValidationError struct {
	Kind   error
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

// Unwrap returns the underlying sentinel error for use with errors.Is.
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

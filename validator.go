package skadnetwork

import (
	"crypto/ecdsa"
	"encoding/base64"
	"fmt"
	"io"
)

// Mode controls how strictly a [Validator] handles unknown JSON fields.
type Mode uint8

const (
	// ModeStrict is the default mode. It enforces all SKAdNetwork structural,
	// cross-field, and cryptographic rules and rejects unknown JSON properties.
	ModeStrict Mode = iota

	// ModePermissive enforces all SKAdNetwork structural, cross-field, and
	// cryptographic rules identically to [ModeStrict], but allows extra unknown
	// JSON properties (captured in [Postback.Extra]).
	ModePermissive
)

const defaultMaxPostbackBytes = 64 << 10 // 64 KiB safety limit for ValidateReader

// Option configures a [Validator] created by [NewValidator].
type Option func(*Validator)

// WithMode sets the validation mode ([ModeStrict] or [ModePermissive]).
func WithMode(m Mode) Option {
	return func(v *Validator) {
		v.mode = m
	}
}

// WithPublicKey overrides Apple's built-in public keys for all SKAdNetwork versions.
// Passing nil restores Apple's default keys.
func WithPublicKey(key *PublicKey) Option {
	return func(v *Validator) {
		v.customKey = key
	}
}

// WithECDSAPublicKey wraps a standard library [*ecdsa.PublicKey] and overrides
// Apple's built-in public keys for all SKAdNetwork versions. Passing nil restores
// Apple's default keys.
func WithECDSAPublicKey(key *ecdsa.PublicKey) Option {
	return func(v *Validator) {
		if key == nil {
			v.customKey = nil
			return
		}
		v.customKey = &PublicKey{ecdsa: key}
	}
}

// WithSkipSignatureVerification disables cryptographic signature verification.
// This is intended solely for local development or synthetic fixture testing.
func WithSkipSignatureVerification() Option {
	return func(v *Validator) {
		v.skipSignature = true
	}
}

// Validator validates SKAdNetwork install-validation postbacks (versions 2.0–4.0).
//
// A Validator is immutable after construction and safe for concurrent use by
// multiple goroutines.
type Validator struct {
	mode          Mode
	customKey     *PublicKey
	skipSignature bool
}

var defaultValidator = NewValidator()

// NewValidator creates a new immutable, goroutine-safe SKAdNetwork postback validator.
// By default it uses [ModeStrict] and Apple's built-in production public keys.
func NewValidator(opts ...Option) *Validator {
	v := &Validator{
		mode: ModeStrict,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(v)
		}
	}
	return v
}

// Validate parses and validates an SKAdNetwork postback JSON payload using the
// default validator ([ModeStrict] with Apple's built-in production keys).
func Validate(data []byte) (*Postback, error) {
	return defaultValidator.Validate(data)
}

// ValidateString parses and validates an SKAdNetwork postback JSON string using
// the default validator ([ModeStrict] with Apple's built-in production keys).
func ValidateString(s string) (*Postback, error) {
	return defaultValidator.ValidateString(s)
}

// ValidateReader reads and validates an SKAdNetwork postback from r (up to 64 KiB)
// using the default validator ([ModeStrict] with Apple's built-in production keys).
func ValidateReader(r io.Reader) (*Postback, error) {
	return defaultValidator.ValidateReader(r)
}

// Validate parses and validates an SKAdNetwork postback JSON payload.
//
// On success it returns the typed [*Postback] and a nil error.
// On failure it returns a nil [*Postback] and a [*ValidationError] wrapping one of
// [ErrInvalidJSON], [ErrUnsupportedVersion], [ErrSchemaViolation], or [ErrInvalidSignature].
func (v *Validator) Validate(data []byte) (*Postback, error) {
	rawFields, err := decodeRawObject(data)
	if err != nil {
		return nil, err
	}

	p, err := parseAndValidateFields(rawFields, v.mode)
	if err != nil {
		return nil, err
	}

	if v.skipSignature {
		return p, nil
	}

	if err := v.verifySignature(p); err != nil {
		return nil, err
	}
	return p, nil
}

// ValidateString parses and validates an SKAdNetwork postback JSON string.
func (v *Validator) ValidateString(s string) (*Postback, error) {
	return v.Validate([]byte(s))
}

// ValidateReader reads and validates an SKAdNetwork postback from r.
// Input larger than 64 KiB is rejected with [ErrInvalidJSON]; underlying reader
// I/O errors are returned directly.
func (v *Validator) ValidateReader(r io.Reader) (*Postback, error) {
	if r == nil {
		return nil, newValidationError(ErrInvalidJSON, FieldIssue{Message: "nil reader"})
	}
	data, err := io.ReadAll(io.LimitReader(r, defaultMaxPostbackBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > defaultMaxPostbackBytes {
		return nil, newValidationError(ErrInvalidJSON, FieldIssue{
			Message: fmt.Sprintf("postback exceeds maximum allowed size of %d bytes", defaultMaxPostbackBytes),
		})
	}
	return v.Validate(data)
}

func (v *Validator) verifySignature(p *Postback) error {
	pubKey := v.customKey
	if pubKey == nil {
		var err error
		pubKey, err = ApplePublicKey(p.Version)
		if err != nil {
			return newValidationError(ErrUnsupportedVersion, FieldIssue{Field: "version", Message: err.Error()})
		}
	}

	sigBytes, err := base64.StdEncoding.DecodeString(p.AttributionSignature)
	if err != nil || len(sigBytes) == 0 {
		return newValidationError(ErrInvalidSignature, FieldIssue{
			Field:   "attribution-signature",
			Message: "invalid base64 encoding",
		})
	}

	msg := []byte(p.SignableString())
	if !pubKey.VerifyASN1(msg, sigBytes) {
		return newValidationError(ErrInvalidSignature, FieldIssue{
			Field:   "attribution-signature",
			Message: "signature verification failed",
		})
	}
	return nil
}

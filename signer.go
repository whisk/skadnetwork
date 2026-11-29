package skadnetwork

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
)

// Signer signs and verifies SKAdNetwork ad impressions (versions 2.1–4.0) using an
// ad network's NIST P-256 (prime256v1) ECDSA private key.
//
// A Signer is immutable after construction and safe for concurrent use by
// multiple goroutines.
type Signer struct {
	key *PrivateKey
}

// NewSigner creates a new immutable, goroutine-safe SKAdNetwork ad impression signer
// from a parsed [*PrivateKey].
func NewSigner(key *PrivateKey) (*Signer, error) {
	if key == nil || key.ecdsa == nil {
		return nil, errors.New("skadnetwork: nil private key")
	}
	return &Signer{key: key}, nil
}

// NewSignerFromECDSA creates a new SKAdNetwork ad impression signer from a standard
// library NIST P-256 [*ecdsa.PrivateKey].
func NewSignerFromECDSA(priv *ecdsa.PrivateKey) (*Signer, error) {
	key, err := PrivateKeyFromECDSA(priv)
	if err != nil {
		return nil, err
	}
	return &Signer{key: key}, nil
}

// PublicKey returns the [*PublicKey] corresponding to the signer's private key,
// or nil if s is nil.
func (s *Signer) PublicKey() *PublicKey {
	if s == nil {
		return nil
	}
	return s.key.PublicKey()
}

// Sign validates imp and generates a Base64-encoded ASN.1 DER ECDSA-SHA256 signature
// over [Impression.SignableString].
//
// On validation failure it returns an empty string and a [*ValidationError] wrapping
// [ErrUnsupportedVersion] or [ErrSchemaViolation].
func (s *Signer) Sign(imp *Impression) (string, error) {
	if s == nil || s.key == nil {
		return "", errors.New("skadnetwork: nil signer")
	}
	if err := imp.Validate(); err != nil {
		return "", err
	}
	der, err := s.key.SignASN1([]byte(imp.SignableString()))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

// Verify validates imp and checks that signature is a valid Base64-encoded ECDSA-SHA256
// signature produced by s's key over [Impression.SignableString].
//
// On failure it returns a [*ValidationError] wrapping [ErrUnsupportedVersion],
// [ErrSchemaViolation], or [ErrInvalidSignature].
func (s *Signer) Verify(imp *Impression, signature string) error {
	if s == nil || s.key == nil {
		return errors.New("skadnetwork: nil signer")
	}
	return VerifyImpression(imp, signature, s.key.PublicKey())
}

// VerifyImpression validates imp and verifies a Base64-encoded ASN.1 DER ECDSA-SHA256
// ad impression signature against pub (which must be a NIST P-256 public key).
//
// On failure it returns a [*ValidationError] wrapping [ErrUnsupportedVersion],
// [ErrSchemaViolation], or [ErrInvalidSignature].
func VerifyImpression(imp *Impression, signature string, pub *PublicKey) error {
	if err := imp.Validate(); err != nil {
		return err
	}
	if pub == nil || pub.ecdsa == nil || pub.ecdsa.Curve != elliptic.P256() {
		return newValidationError(ErrInvalidSignature, FieldIssue{
			Field:   "attribution-signature",
			Message: "public key must be NIST P-256",
		})
	}
	sigBytes, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || len(sigBytes) == 0 {
		return newValidationError(ErrInvalidSignature, FieldIssue{
			Field:   "attribution-signature",
			Message: "invalid base64 encoding",
		})
	}
	if !pub.VerifyASN1([]byte(imp.SignableString()), sigBytes) {
		return newValidationError(ErrInvalidSignature, FieldIssue{
			Field:   "attribution-signature",
			Message: "signature verification failed",
		})
	}
	return nil
}

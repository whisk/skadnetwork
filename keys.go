package skadnetwork

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

const (
	// Apple's NIST P-256 public key for SKAdNetwork versions 2.1, 2.2, 3.0, and 4.0.
	// https://developer.apple.com/documentation/storekit/verifying-an-install-validation-postback
	applePublicKeyP256Base64 = `MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWdp8GPcGqmhgzEFj9Z2nSpQVddayaPe4FMzqM9wib1+aHaaIzoHoLN9zW4K8y4SPykE3YVK3sVqW6Af0lfx3gg==`

	// Apple's NIST P-192 public key for SKAdNetwork version 2.0.
	// https://developer.apple.com/documentation/storekit/skadnetwork-2-release-notes
	applePublicKeyP192Base64 = `MEkwEwYHKoZIzj0CAQYIKoZIzj0DAQEDMgAEMyHD625uvsmGq4C43cQ9BnfN2xslVT5V1nOmAMP6qaRRUll3PB1JYmgSm+62sosG`
)

var (
	applePublicKeyP256 = mustParsePublicKey(applePublicKeyP256Base64)
	applePublicKeyP192 = mustParsePublicKey(applePublicKeyP192Base64)
)

// PublicKey represents an ECDSA public key (NIST P-256/P-384/P-521 or NIST P-192)
// capable of verifying SKAdNetwork postback signatures via [WithPublicKey].
//
// A PublicKey is immutable and safe for concurrent use by multiple goroutines.
type PublicKey struct {
	ecdsa *ecdsa.PublicKey
	p192  *p192PublicKey
}

// ParsePublicKey parses an ECDSA SubjectPublicKeyInfo (SPKI) public key encoded as
// either PEM ("-----BEGIN PUBLIC KEY-----") or Base64 DER, supporting both standard
// NIST curves (such as P-256) and NIST P-192 (prime192v1).
func ParsePublicKey(encoded string) (*PublicKey, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return nil, errors.New("skadnetwork: empty public key")
	}

	if strings.Contains(trimmed, "-----BEGIN") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil {
			return nil, errors.New("skadnetwork: invalid PEM public key")
		}
		return ParsePKIXPublicKey(block.Bytes)
	}

	// Strip embedded whitespace/newlines in base64 strings.
	clean := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, trimmed)

	der, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("skadnetwork: failed to decode base64 public key: %w", err)
	}
	return ParsePKIXPublicKey(der)
}

// ParsePKIXPublicKey parses a DER-encoded ASN.1 SubjectPublicKeyInfo (SPKI) ECDSA public key.
// It supports both standard Go crypto/x509 ECDSA curves (such as NIST P-256) and NIST P-192.
func ParsePKIXPublicKey(der []byte) (*PublicKey, error) {
	if len(der) == 0 {
		return nil, errors.New("skadnetwork: empty DER public key")
	}

	if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
		ecdsaPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("skadnetwork: expected ECDSA public key, got %T", pub)
		}
		return &PublicKey{ecdsa: ecdsaPub}, nil
	} else {
		p192Pub, p192Err := parseP192PKIXPublicKey(der)
		if p192Err == nil {
			return &PublicKey{p192: p192Pub}, nil
		}
		return nil, fmt.Errorf("skadnetwork: failed to parse ECDSA public key: %w", err)
	}
}

// PublicKeyFromECDSA wraps a standard library [*ecdsa.PublicKey] into a [*PublicKey].
func PublicKeyFromECDSA(pub *ecdsa.PublicKey) (*PublicKey, error) {
	if pub == nil || pub.Curve == nil || pub.X == nil || pub.Y == nil {
		return nil, errors.New("skadnetwork: nil or incomplete ECDSA public key")
	}
	return &PublicKey{ecdsa: pub}, nil
}

// ApplePublicKey returns Apple's official built-in public key for the given
// SKAdNetwork version ("2.0", "2.1", "2.2", "3.0", or "4.0"), or an error
// wrapping [ErrUnsupportedVersion].
func ApplePublicKey(version string) (*PublicKey, error) {
	switch version {
	case "4.0", "3.0", "2.2", "2.1":
		return applePublicKeyP256, nil
	case "2.0":
		return applePublicKeyP192, nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedVersion, version)
	}
}

// VerifyASN1 verifies an ASN.1 DER-encoded ECDSA signature over SHA-256(msg).
func (k *PublicKey) VerifyASN1(msg, sig []byte) bool {
	if k == nil {
		return false
	}
	if k.ecdsa != nil {
		hash := sha256.Sum256(msg)
		return ecdsa.VerifyASN1(k.ecdsa, hash[:], sig)
	}
	if k.p192 != nil {
		return k.p192.verifyASN1(msg, sig)
	}
	return false
}

func mustParsePublicKey(encoded string) *PublicKey {
	k, err := ParsePublicKey(encoded)
	if err != nil {
		panic(fmt.Sprintf("skadnetwork: failed to parse built-in Apple public key: %v", err))
	}
	return k
}

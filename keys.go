package skadnetwork

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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

// PublicKey represents an ECDSA public key (standard NIST curves such as P-256,
// or NIST P-192) capable of verifying SKAdNetwork postback signatures via
// [WithPublicKey] and ad impression or web ad signatures via [VerifyImpression]
// and [VerifyWebAdResponse] (NIST P-256).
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
		if k.ecdsa.Curve == nil || k.ecdsa.X == nil || k.ecdsa.Y == nil {
			return false
		}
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

// PrivateKey represents an ad network's NIST P-256 (prime256v1) ECDSA private key
// used to sign SKAdNetwork ad impressions (versions 2.1–4.0) via [NewSigner].
//
// A PrivateKey is immutable and safe for concurrent use by multiple goroutines.
type PrivateKey struct {
	ecdsa *ecdsa.PrivateKey
}

// ParsePrivateKey parses a NIST P-256 (prime256v1) ECDSA private key encoded as
// PEM ("-----BEGIN PRIVATE KEY-----" PKCS#8 or "-----BEGIN EC PRIVATE KEY-----" SEC 1,
// optionally preceded by an "EC PARAMETERS" block) or Base64-encoded DER (PKCS#8 or SEC 1).
func ParsePrivateKey(encoded string) (*PrivateKey, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return nil, errors.New("skadnetwork: empty private key")
	}

	if strings.Contains(trimmed, "-----BEGIN") {
		rest := []byte(trimmed)
		var keyBlock *pem.Block
		for len(bytes.TrimSpace(rest)) > 0 {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				return nil, errors.New("skadnetwork: invalid PEM private key")
			}
			switch block.Type {
			case "EC PARAMETERS":
				// OpenSSL `ecparam -genkey` without `-noout` emits an EC PARAMETERS
				// block ahead of the EC PRIVATE KEY block; ignore it.
				continue
			case "PRIVATE KEY":
				if keyBlock != nil {
					return nil, errors.New("skadnetwork: multiple private key blocks in PEM data")
				}
				keyBlock = block
			case "EC PRIVATE KEY":
				if keyBlock != nil {
					return nil, errors.New("skadnetwork: multiple private key blocks in PEM data")
				}
				keyBlock = block
			default:
				return nil, fmt.Errorf("skadnetwork: unexpected PEM block type %q", block.Type)
			}
		}
		if keyBlock == nil {
			return nil, errors.New("skadnetwork: no private key block found in PEM data")
		}
		switch keyBlock.Type {
		case "PRIVATE KEY":
			return parsePKCS8PrivateKey(keyBlock.Bytes)
		case "EC PRIVATE KEY":
			return parseSEC1PrivateKey(keyBlock.Bytes)
		}
	}

	clean := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, trimmed)

	der, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("skadnetwork: failed to decode base64 private key: %w", err)
	}
	return ParseDERPrivateKey(der)
}

// ParseDERPrivateKey parses a DER-encoded PKCS#8 or SEC 1 NIST P-256 (prime256v1)
// ECDSA private key.
func ParseDERPrivateKey(der []byte) (*PrivateKey, error) {
	if len(der) == 0 {
		return nil, errors.New("skadnetwork: empty DER private key")
	}
	if pk, err := parsePKCS8PrivateKey(der); err == nil {
		return pk, nil
	}
	if pk, err := parseSEC1PrivateKey(der); err == nil {
		return pk, nil
	}
	return nil, errors.New("skadnetwork: failed to parse DER private key (expected NIST P-256 PKCS#8 or SEC 1 EC private key)")
}

// PrivateKeyFromECDSA wraps a standard library [*ecdsa.PrivateKey] into a [*PrivateKey].
// Only NIST P-256 (prime256v1) keys are accepted for SKAdNetwork 2.1–4.0 signing.
func PrivateKeyFromECDSA(priv *ecdsa.PrivateKey) (*PrivateKey, error) {
	if priv == nil || priv.Curve == nil || priv.D == nil || priv.X == nil || priv.Y == nil {
		return nil, errors.New("skadnetwork: nil or incomplete ECDSA private key")
	}
	if priv.Curve != elliptic.P256() {
		return nil, fmt.Errorf("skadnetwork: ad network private key must use NIST P-256 (prime256v1), got %s", priv.Curve.Params().Name)
	}
	n := priv.Curve.Params().N
	if priv.D.Sign() <= 0 || priv.D.Cmp(n) >= 0 {
		return nil, errors.New("skadnetwork: ECDSA private scalar out of range")
	}
	if !priv.Curve.IsOnCurve(priv.X, priv.Y) {
		return nil, errors.New("skadnetwork: ECDSA public key point is not on P-256 curve")
	}
	return &PrivateKey{ecdsa: priv}, nil
}

// PublicKey returns the [*PublicKey] corresponding to k, or nil if k is nil.
func (k *PrivateKey) PublicKey() *PublicKey {
	if k == nil || k.ecdsa == nil {
		return nil
	}
	return &PublicKey{ecdsa: &k.ecdsa.PublicKey}
}

// SignASN1 signs SHA-256(msg) using ECDSA and returns the ASN.1 DER-encoded signature.
func (k *PrivateKey) SignASN1(msg []byte) ([]byte, error) {
	if k == nil || k.ecdsa == nil {
		return nil, errors.New("skadnetwork: nil private key")
	}
	hash := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, k.ecdsa, hash[:])
	if err != nil {
		return nil, fmt.Errorf("skadnetwork: ECDSA sign failed: %w", err)
	}
	return sig, nil
}

func parsePKCS8PrivateKey(der []byte) (*PrivateKey, error) {
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("skadnetwork: failed to parse PKCS#8 private key: %w", err)
	}
	ecdsaPriv, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("skadnetwork: expected ECDSA private key, got %T", parsed)
	}
	return PrivateKeyFromECDSA(ecdsaPriv)
}

func parseSEC1PrivateKey(der []byte) (*PrivateKey, error) {
	ecdsaPriv, err := x509.ParseECPrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("skadnetwork: failed to parse SEC 1 EC private key: %w", err)
	}
	return PrivateKeyFromECDSA(ecdsaPriv)
}

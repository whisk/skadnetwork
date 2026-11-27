package skadnetwork

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"testing"
)

func TestAppleBuiltInPublicKeys(t *testing.T) {
	for _, ver := range []string{"2.0", "2.1", "2.2", "3.0", "4.0"} {
		k, err := ApplePublicKey(ver)
		if err != nil {
			t.Fatalf("ApplePublicKey(%q) unexpected error: %v", ver, err)
		}
		if k == nil {
			t.Fatalf("ApplePublicKey(%q) returned nil key", ver)
		}
	}

	if _, err := ApplePublicKey("1.0"); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("expected ErrUnsupportedVersion for 1.0, got %v", err)
	}
	if _, err := ApplePublicKey("5.0"); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("expected ErrUnsupportedVersion for 5.0, got %v", err)
	}
}

func TestParsePublicKeyFormats(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate P-256 key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("failed to marshal P-256 SPKI: %v", err)
	}

	b64 := base64.StdEncoding.EncodeToString(der)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

	kFromB64, err := ParsePublicKey(b64)
	if err != nil {
		t.Fatalf("ParsePublicKey(base64) failed: %v", err)
	}
	kFromPEM, err := ParsePublicKey(string(pemBytes))
	if err != nil {
		t.Fatalf("ParsePublicKey(PEM) failed: %v", err)
	}
	kFromECDSA, err := PublicKeyFromECDSA(&priv.PublicKey)
	if err != nil {
		t.Fatalf("PublicKeyFromECDSA failed: %v", err)
	}

	// Verify Apple's P-192 key parses from both Base64 and PEM.
	p192DER, _ := base64.StdEncoding.DecodeString(applePublicKeyP192Base64)
	p192PEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: p192DER})
	if _, err := ParsePublicKey(string(p192PEM)); err != nil {
		t.Fatalf("ParsePublicKey(P-192 PEM) failed: %v", err)
	}

	msg := []byte("hello skadnetwork")
	digest := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("failed to sign: %v", err)
	}

	for name, k := range map[string]*PublicKey{
		"base64": kFromB64,
		"pem":    kFromPEM,
		"ecdsa":  kFromECDSA,
	} {
		if !k.VerifyASN1(msg, sig) {
			t.Errorf("%s key failed to verify valid signature", name)
		}
	}
}

func TestParsePublicKeyErrors(t *testing.T) {
	cases := []string{
		"",
		"   ",
		"not-valid-base64!!!",
		"-----BEGIN PUBLIC KEY-----\ninvalid\n-----END PUBLIC KEY-----",
		base64.StdEncoding.EncodeToString([]byte{0x01, 0x02, 0x03}),
	}
	for _, tc := range cases {
		if _, err := ParsePublicKey(tc); err == nil {
			t.Errorf("expected ParsePublicKey(%q) to fail", tc)
		}
	}

	if _, err := PublicKeyFromECDSA(nil); err == nil {
		t.Error("expected PublicKeyFromECDSA(nil) to fail")
	}
}

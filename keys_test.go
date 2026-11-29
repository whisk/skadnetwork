package skadnetwork

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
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

func TestParsePrivateKeyFormats(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate P-256 key: %v", err)
	}

	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey failed: %v", err)
	}
	sec1DER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey failed: %v", err)
	}

	pkcs8PEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER})
	sec1PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1DER})

	// Simulate `openssl ecparam -name prime256v1 -genkey` (without -noout), which
	// prepends an EC PARAMETERS block containing the P-256 OID.
	p256OIDBytes, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7})
	ecParamsPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: p256OIDBytes}),
		sec1PEM...,
	)

	pkcs8B64 := base64.StdEncoding.EncodeToString(pkcs8DER)
	sec1B64 := base64.StdEncoding.EncodeToString(sec1DER)

	keys := map[string]*PrivateKey{}
	for name, input := range map[string]string{
		"pkcs8-pem":        string(pkcs8PEM),
		"sec1-pem":         string(sec1PEM),
		"sec1-with-params": string(ecParamsPEM),
		"pkcs8-b64":        pkcs8B64,
		"sec1-b64":         "  " + sec1B64[:20] + "\n" + sec1B64[20:] + "  ",
	} {
		k, parseErr := ParsePrivateKey(input)
		if parseErr != nil {
			t.Fatalf("ParsePrivateKey(%s) failed: %v", name, parseErr)
		}
		keys[name] = k
	}

	kFromECDSA, err := PrivateKeyFromECDSA(priv)
	if err != nil {
		t.Fatalf("PrivateKeyFromECDSA failed: %v", err)
	}
	keys["ecdsa"] = kFromECDSA

	msg := []byte("skadnetwork-impression-test")
	for name, k := range keys {
		sig, signErr := k.SignASN1(msg)
		if signErr != nil {
			t.Fatalf("%s SignASN1 failed: %v", name, signErr)
		}
		if !k.PublicKey().VerifyASN1(msg, sig) {
			t.Errorf("%s PublicKey failed to verify signature", name)
		}
	}
}

func TestParsePrivateKeyErrors(t *testing.T) {
	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384DER, _ := x509.MarshalECPrivateKey(p384Priv)
	p384PEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: p384DER}))

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPKCS8, _ := x509.MarshalPKCS8PrivateKey(rsaPriv)
	rsaPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaPKCS8}))

	p256Priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sec1DER, _ := x509.MarshalECPrivateKey(p256Priv)
	sec1Block := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1DER})
	doublePEM := string(append(append([]byte{}, sec1Block...), sec1Block...))

	pubDER, _ := x509.MarshalPKIXPublicKey(&p256Priv.PublicKey)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	p256OIDBytes, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7})
	paramsOnlyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: p256OIDBytes}))

	cases := map[string]string{
		"empty":       "",
		"whitespace":  "   ",
		"bad-base64":  "not-base64!!!",
		"bad-der":     base64.StdEncoding.EncodeToString([]byte{0x30, 0x01, 0x00}),
		"bad-pem":     "-----BEGIN EC PRIVATE KEY-----\ninvalid\n-----END EC PRIVATE KEY-----",
		"p384":        p384PEM,
		"rsa-pkcs8":   rsaPEM,
		"double-key":  doublePEM,
		"public-pem":  pubPEM,
		"params-only": paramsOnlyPEM,
	}
	for name, tc := range cases {
		if _, err := ParsePrivateKey(tc); err == nil {
			t.Errorf("expected ParsePrivateKey(%s) to fail", name)
		}
	}

	if _, err := ParseDERPrivateKey(nil); err == nil {
		t.Error("expected ParseDERPrivateKey(nil) to fail")
	}
	if _, err := PrivateKeyFromECDSA(nil); err == nil {
		t.Error("expected PrivateKeyFromECDSA(nil) to fail")
	}
	if _, err := PrivateKeyFromECDSA(p384Priv); err == nil {
		t.Error("expected PrivateKeyFromECDSA(P-384) to fail")
	}
}

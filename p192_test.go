package skadnetwork

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"math/big"
	"testing"
)

func generateP192KeyPair(t *testing.T) (*big.Int, *p192PublicKey) {
	t.Helper()
	// Sample private key d in [1, n-1].
	max := new(big.Int).Sub(p192N, big.NewInt(1))
	d, err := rand.Int(rand.Reader, max)
	if err != nil {
		t.Fatalf("failed to generate P-192 private key: %v", err)
	}
	d.Add(d, big.NewInt(1))

	qx, qy := p192ScalarMult(p192Gx, p192Gy, d)
	if !p192IsOnCurve(qx, qy) {
		t.Fatal("generated P-192 public key is not on curve")
	}
	return d, &p192PublicKey{x: qx, y: qy}
}

func signP192ASN1(t *testing.T, d *big.Int, msg []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(msg)
	e := new(big.Int).SetBytes(digest[:p192ByteLen])

	max := new(big.Int).Sub(p192N, big.NewInt(1))
	for {
		k, err := rand.Int(rand.Reader, max)
		if err != nil {
			t.Fatalf("failed to sample nonce: %v", err)
		}
		k.Add(k, big.NewInt(1))

		rx, _ := p192ScalarMult(p192Gx, p192Gy, k)
		r := new(big.Int).Mod(rx, p192N)
		if r.Sign() == 0 {
			continue
		}

		kInv := new(big.Int).ModInverse(k, p192N)
		s := new(big.Int).Mul(r, d)
		s.Add(s, e)
		s.Mul(s, kInv)
		s.Mod(s, p192N)
		if s.Sign() == 0 {
			continue
		}

		sig, err := asn1.Marshal(ecdsaASN1Signature{R: r, S: s})
		if err != nil {
			t.Fatalf("failed to marshal ASN.1 signature: %v", err)
		}
		return sig
	}
}

func marshalP192SPKI(t *testing.T, pub *p192PublicKey) []byte {
	t.Helper()
	uncompressed := make([]byte, 1+2*p192ByteLen)
	uncompressed[0] = 0x04
	pub.x.FillBytes(uncompressed[1 : 1+p192ByteLen])
	pub.y.FillBytes(uncompressed[1+p192ByteLen:])

	spki := spkiPublicKeyInfo{
		Algorithm: spkiAlgorithmIdentifier{
			Algorithm:  oidPublicKeyECDSA,
			Parameters: oidNamedCurveP192,
		},
		PublicKey: asn1.BitString{
			Bytes:     uncompressed,
			BitLength: len(uncompressed) * 8,
		},
	}
	der, err := asn1.Marshal(spki)
	if err != nil {
		t.Fatalf("failed to marshal P-192 SPKI: %v", err)
	}
	return der
}

func TestP192CurveParameters(t *testing.T) {
	if !p192IsOnCurve(p192Gx, p192Gy) {
		t.Fatal("P-192 generator G is not on curve")
	}
	// n * G must be the point at infinity.
	ix, iy := p192ScalarMult(p192Gx, p192Gy, p192N)
	if ix != nil || iy != nil {
		t.Fatalf("expected n*G = infinity, got (%v, %v)", ix, iy)
	}
	// (n + 1) * G must equal G.
	nPlus1 := new(big.Int).Add(p192N, big.NewInt(1))
	gx, gy := p192ScalarMult(p192Gx, p192Gy, nPlus1)
	if gx.Cmp(p192Gx) != 0 || gy.Cmp(p192Gy) != 0 {
		t.Fatal("expected (n+1)*G == G")
	}
}

func TestP192SignAndVerifyRoundTrip(t *testing.T) {
	d, pub := generateP192KeyPair(t)
	der := marshalP192SPKI(t, pub)

	parsed, err := ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatalf("ParsePKIXPublicKey(P-192) failed: %v", err)
	}

	msg := []byte("2.0\u2063com.example\u206342\u2063525463029\u20636aafb7a5-0170-41b5-bbe4-fe71dedf1e28\u2063true\u20631234567891")
	sig := signP192ASN1(t, d, msg)

	if !parsed.VerifyASN1(msg, sig) {
		t.Fatal("expected valid P-192 signature to verify")
	}

	// Mutated message must fail.
	tampered := append([]byte(nil), msg...)
	tampered[0] = '3'
	if parsed.VerifyASN1(tampered, sig) {
		t.Fatal("expected tampered message to fail P-192 verification")
	}

	// Signature with trailing bytes must fail.
	if parsed.VerifyASN1(msg, append(sig, 0x00)) {
		t.Fatal("expected ASN.1 signature with trailing bytes to fail")
	}

	// Out-of-range r=0 or s=n must fail.
	zeroSig, _ := asn1.Marshal(ecdsaASN1Signature{R: big.NewInt(0), S: big.NewInt(1)})
	if parsed.VerifyASN1(msg, zeroSig) {
		t.Fatal("expected r=0 signature to fail")
	}
	highSSig, _ := asn1.Marshal(ecdsaASN1Signature{R: big.NewInt(1), S: new(big.Int).Set(p192N)})
	if parsed.VerifyASN1(msg, highSSig) {
		t.Fatal("expected s=n signature to fail")
	}
}

func TestP192RejectsOffCurvePoint(t *testing.T) {
	_, pub := generateP192KeyPair(t)
	badPub := &p192PublicKey{
		x: new(big.Int).Set(pub.x),
		y: new(big.Int).Add(pub.y, big.NewInt(1)),
	}
	der := marshalP192SPKI(t, badPub)
	if _, err := ParsePKIXPublicKey(der); err == nil {
		t.Fatal("expected off-curve P-192 point to be rejected")
	}
}

package skadnetwork

import (
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
)

// NIST P-192 (secp192r1 / prime192v1) domain parameters per FIPS 186-4 / SEC 2.
// Go's crypto/x509 and crypto/elliptic intentionally omit P-192 (golang/go#41035),
// so we implement public-key-only ECDSA verification using math/big to support
// SKAdNetwork 2.0 postbacks with zero external dependencies.
var (
	p192P  = mustHexBigInt("fffffffffffffffffffffffffffffffeffffffffffffffff")
	p192N  = mustHexBigInt("ffffffffffffffffffffffff99def836146bc9b1b4d22831")
	p192B  = mustHexBigInt("64210519e59c80e70fa7e9ab72243049feb8deecc146b9b1")
	p192Gx = mustHexBigInt("188da80eb03090f67cbf20eb43a18800f4ff0afd82ff1012")
	p192Gy = mustHexBigInt("07192b95ffc8da78631011ed6b24cdd573f977a11e794811")
	p192A  = new(big.Int).Sub(p192P, big.NewInt(3))

	oidPublicKeyECDSA = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidNamedCurveP192 = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 1}
)

const p192ByteLen = 24 // 192 bits

type p192PublicKey struct {
	x *big.Int
	y *big.Int
}

type spkiAlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.ObjectIdentifier
}

type spkiPublicKeyInfo struct {
	Algorithm spkiAlgorithmIdentifier
	PublicKey asn1.BitString
}

type ecdsaASN1Signature struct {
	R *big.Int
	S *big.Int
}

func parseP192PKIXPublicKey(der []byte) (*p192PublicKey, error) {
	var spki spkiPublicKeyInfo
	rest, err := asn1.Unmarshal(der, &spki)
	if err != nil {
		return nil, fmt.Errorf("failed to parse ASN.1 SPKI: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("trailing bytes after ASN.1 SPKI")
	}
	if !spki.Algorithm.Algorithm.Equal(oidPublicKeyECDSA) {
		return nil, fmt.Errorf("unsupported public key algorithm OID %s", spki.Algorithm.Algorithm)
	}
	if !spki.Algorithm.Parameters.Equal(oidNamedCurveP192) {
		return nil, fmt.Errorf("unsupported elliptic curve OID %s", spki.Algorithm.Parameters)
	}

	raw := spki.PublicKey.RightAlign()
	// Uncompressed SEC 1 point encoding: 0x04 || X (24 bytes) || Y (24 bytes)
	if spki.PublicKey.BitLength != (1+2*p192ByteLen)*8 || len(raw) != 1+2*p192ByteLen || raw[0] != 0x04 {
		return nil, errors.New("invalid uncompressed P-192 public key point")
	}

	x := new(big.Int).SetBytes(raw[1 : 1+p192ByteLen])
	y := new(big.Int).SetBytes(raw[1+p192ByteLen:])
	if !p192IsOnCurve(x, y) {
		return nil, errors.New("P-192 public key point is not on curve")
	}
	return &p192PublicKey{x: x, y: y}, nil
}

// verifyASN1 verifies an ASN.1 DER-encoded ECDSA signature over sha256(msg).
func (k *p192PublicKey) verifyASN1(msg, sig []byte) bool {
	if k == nil || k.x == nil || k.y == nil {
		return false
	}

	var parsed ecdsaASN1Signature
	rest, err := asn1.Unmarshal(sig, &parsed)
	if err != nil || len(rest) != 0 {
		return false
	}
	if parsed.R == nil || parsed.S == nil {
		return false
	}
	if parsed.R.Sign() <= 0 || parsed.R.Cmp(p192N) >= 0 {
		return false
	}
	if parsed.S.Sign() <= 0 || parsed.S.Cmp(p192N) >= 0 {
		return false
	}

	digest := sha256.Sum256(msg)
	// Per FIPS 186-4 / X9.62: truncate hash to leftmost orderBits (192 bits = 24 bytes).
	e := new(big.Int).SetBytes(digest[:p192ByteLen])

	w := new(big.Int).ModInverse(parsed.S, p192N)
	if w == nil {
		return false
	}

	u1 := new(big.Int).Mul(e, w)
	u1.Mod(u1, p192N)

	u2 := new(big.Int).Mul(parsed.R, w)
	u2.Mod(u2, p192N)

	x1, y1 := p192ScalarMult(p192Gx, p192Gy, u1)
	x2, y2 := p192ScalarMult(k.x, k.y, u2)
	rx, ry := p192Add(x1, y1, x2, y2)
	if rx == nil || ry == nil {
		return false
	}

	rx.Mod(rx, p192N)
	return rx.Cmp(parsed.R) == 0
}

func p192IsOnCurve(x, y *big.Int) bool {
	if x == nil || y == nil {
		return false
	}
	if x.Sign() < 0 || x.Cmp(p192P) >= 0 || y.Sign() < 0 || y.Cmp(p192P) >= 0 {
		return false
	}

	// y^2 mod p
	lhs := new(big.Int).Mul(y, y)
	lhs.Mod(lhs, p192P)

	// x^3 - 3x + b mod p
	x3 := new(big.Int).Mul(x, x)
	x3.Mod(x3, p192P)
	x3.Mul(x3, x)
	x3.Mod(x3, p192P)

	threeX := new(big.Int).Mul(big.NewInt(3), x)
	rhs := new(big.Int).Sub(x3, threeX)
	rhs.Add(rhs, p192B)
	rhs.Mod(rhs, p192P)

	return lhs.Cmp(rhs) == 0
}

// p192Add adds two affine points on P-192. Point at infinity is represented as (nil, nil).
func p192Add(x1, y1, x2, y2 *big.Int) (*big.Int, *big.Int) {
	if x1 == nil || y1 == nil {
		if x2 == nil || y2 == nil {
			return nil, nil
		}
		return new(big.Int).Set(x2), new(big.Int).Set(y2)
	}
	if x2 == nil || y2 == nil {
		return new(big.Int).Set(x1), new(big.Int).Set(y1)
	}

	if x1.Cmp(x2) == 0 {
		if y1.Cmp(y2) == 0 && y1.Sign() != 0 {
			return p192Double(x1, y1)
		}
		// P + (-P) = infinity
		return nil, nil
	}

	// lambda = (y2 - y1) * (x2 - x1)^(-1) mod p
	num := new(big.Int).Sub(y2, y1)
	num.Mod(num, p192P)
	den := new(big.Int).Sub(x2, x1)
	den.Mod(den, p192P)
	denInv := new(big.Int).ModInverse(den, p192P)
	if denInv == nil {
		return nil, nil
	}

	lambda := new(big.Int).Mul(num, denInv)
	lambda.Mod(lambda, p192P)

	// x3 = lambda^2 - x1 - x2 mod p
	x3 := new(big.Int).Mul(lambda, lambda)
	x3.Sub(x3, x1)
	x3.Sub(x3, x2)
	x3.Mod(x3, p192P)

	// y3 = lambda*(x1 - x3) - y1 mod p
	y3 := new(big.Int).Sub(x1, x3)
	y3.Mul(y3, lambda)
	y3.Sub(y3, y1)
	y3.Mod(y3, p192P)

	return x3, y3
}

// p192Double doubles an affine point on P-192.
func p192Double(x1, y1 *big.Int) (*big.Int, *big.Int) {
	if x1 == nil || y1 == nil || y1.Sign() == 0 {
		return nil, nil
	}

	// lambda = (3*x1^2 + a) * (2*y1)^(-1) mod p
	num := new(big.Int).Mul(x1, x1)
	num.Mod(num, p192P)
	num.Mul(num, big.NewInt(3))
	num.Add(num, p192A)
	num.Mod(num, p192P)

	den := new(big.Int).Lsh(y1, 1)
	den.Mod(den, p192P)
	denInv := new(big.Int).ModInverse(den, p192P)
	if denInv == nil {
		return nil, nil
	}

	lambda := new(big.Int).Mul(num, denInv)
	lambda.Mod(lambda, p192P)

	// x3 = lambda^2 - 2*x1 mod p
	x3 := new(big.Int).Mul(lambda, lambda)
	x3.Sub(x3, x1)
	x3.Sub(x3, x1)
	x3.Mod(x3, p192P)

	// y3 = lambda*(x1 - x3) - y1 mod p
	y3 := new(big.Int).Sub(x1, x3)
	y3.Mul(y3, lambda)
	y3.Sub(y3, y1)
	y3.Mod(y3, p192P)

	return x3, y3
}

// p192ScalarMult computes k*P via double-and-add (used strictly for public-key verification).
func p192ScalarMult(px, py, k *big.Int) (*big.Int, *big.Int) {
	if px == nil || py == nil || k == nil || k.Sign() <= 0 {
		return nil, nil
	}
	var rx, ry *big.Int
	qx, qy := new(big.Int).Set(px), new(big.Int).Set(py)

	for i := 0; i < k.BitLen(); i++ {
		if k.Bit(i) == 1 {
			rx, ry = p192Add(rx, ry, qx, qy)
		}
		qx, qy = p192Double(qx, qy)
	}
	return rx, ry
}

func mustHexBigInt(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("skadnetwork: invalid hex constant: " + s)
	}
	return v
}

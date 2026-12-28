package security

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
)

func marshalRSAJWKForTest(t *testing.T, nStr, eStr string) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(map[string]string{
		"kty": "RSA",
		"kid": "rsa-bounds-test",
		"alg": "RS256",
		"n":   nStr,
		"e":   eStr,
	})
	if err != nil {
		t.Fatalf("marshal jwk: %v", err)
	}
	return b
}

func TestParseRSAPublicKeyBoundsR29(t *testing.T) {
	// Valid 2048-bit key with e=65537.
	validKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	nValid := base64.RawURLEncoding.EncodeToString(validKey.N.Bytes())
	eValid := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(validKey.E)).Bytes())
	if _, _, err := parseJWKPublicKey(marshalRSAJWKForTest(t, nValid, eValid)); err != nil {
		t.Fatalf("expected valid 2048-bit key to pass, got: %v", err)
	}

	// Reject weak 1024-bit odd modulus.
	weakInt := new(big.Int).Lsh(big.NewInt(1), 1023)
	weakInt.SetBit(weakInt, 0, 1)
	weakN := base64.RawURLEncoding.EncodeToString(weakInt.Bytes())
	if _, _, err := parseJWKPublicKey(marshalRSAJWKForTest(t, weakN, eValid)); err == nil {
		t.Fatalf("expected 1024-bit RSA modulus to be rejected")
	}

	// Reject even 2048-bit modulus.
	evenN := base64.RawURLEncoding.EncodeToString(new(big.Int).Lsh(big.NewInt(1), 2047).Bytes())
	if _, _, err := parseJWKPublicKey(marshalRSAJWKForTest(t, evenN, eValid)); err == nil {
		t.Fatalf("expected even RSA modulus to be rejected")
	}

	// Reject oversized >4096-bit modulus (enforced by go-jose/v4 MaxRSAModulusBits).
	hugeInt := new(big.Int).Lsh(big.NewInt(1), 4096)
	hugeInt.SetBit(hugeInt, 0, 1)
	hugeN := base64.RawURLEncoding.EncodeToString(hugeInt.Bytes())
	if _, _, err := parseJWKPublicKey(marshalRSAJWKForTest(t, hugeN, eValid)); err == nil {
		t.Fatalf("expected >4096-bit RSA modulus to be rejected")
	}

	// Accept boundary 4096-bit odd modulus and odd exponent math.MaxInt32 (0x7FFFFFFF).
	maxInt := new(big.Int).Lsh(big.NewInt(1), 4095)
	maxInt.SetBit(maxInt, 0, 1)
	maxN := base64.RawURLEncoding.EncodeToString(maxInt.Bytes())
	maxE := base64.RawURLEncoding.EncodeToString([]byte{0x7f, 0xff, 0xff, 0xff})
	if _, _, err := parseJWKPublicKey(marshalRSAJWKForTest(t, maxN, maxE)); err != nil {
		t.Fatalf("expected boundary 4096-bit odd modulus and MaxInt32 exponent to pass, got: %v", err)
	}

	// Accept 4096-bit odd modulus encoded with a single leading zero byte.
	if _, _, err := parseJWKPublicKey(marshalRSAJWKForTest(t, base64.RawURLEncoding.EncodeToString(append([]byte{0}, maxInt.Bytes()...)), maxE)); err != nil {
		t.Fatalf("expected 1-byte zero-padded 4096-bit modulus to pass, got: %v", err)
	}

	// Reject even / tiny / >MaxInt32 / >4-byte / empty exponents.
	for _, badE := range [][]byte{{2}, {1}, {0x80, 0, 0, 1}, {1, 0, 0, 0, 1}, {}} {
		eStr := base64.RawURLEncoding.EncodeToString(badE)
		if _, _, err := parseJWKPublicKey(marshalRSAJWKForTest(t, nValid, eStr)); err == nil {
			t.Fatalf("expected exponent %x to be rejected", badE)
		}
	}
}

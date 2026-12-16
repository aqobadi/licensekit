package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"strings"
	"testing"
)

// Both halves of a hybrid signature must verify (design P1, SR-1, SR-4).
func TestHybridSignatureNeedsBothHalves(t *testing.T) {
	k, other := testKey("hybrid test a"), testKey("hybrid test b")
	msg := []byte("ZURVAN/TEST/1\x00message")
	sig, err := k.sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.Public()
	if len(pub) != PublicKeySize || len(sig) != SignatureSize || !pub.verify(msg, sig) {
		t.Fatal("valid signature rejected")
	}
	otherSig, _ := other.sign(msg)
	otherMsgSig, _ := k.sign([]byte("ZURVAN/TEST/1\x00another"))
	wrongCtx, _ := k.ml.SignDeterministic(msg, &mldsa.Options{Context: "ZURVAN/OTHER/1"})
	noCtx, _ := k.ml.SignDeterministic(msg, nil)
	edHalf, mlHalf := sig[:ed25519.SignatureSize], sig[ed25519.SignatureSize:]
	flip := func(b []byte, i int) []byte { b = bytes.Clone(b); b[i] ^= 1; return b }
	cases := map[string][]byte{
		"Ed25519 half flipped":            append(flip(edHalf, 3), mlHalf...),
		"ML-DSA half flipped":             append(bytes.Clone(edHalf), flip(mlHalf, 100)...),
		"ML-DSA half from another key":    append(bytes.Clone(edHalf), otherSig[ed25519.SignatureSize:]...),
		"Ed25519 half from another key":   append(bytes.Clone(otherSig[:ed25519.SignatureSize]), mlHalf...),
		"ML-DSA half of another message":  append(bytes.Clone(edHalf), otherMsgSig[ed25519.SignatureSize:]...),
		"Ed25519 half of another message": append(bytes.Clone(otherMsgSig[:ed25519.SignatureSize]), mlHalf...),
		"ML-DSA with another context":     append(bytes.Clone(edHalf), wrongCtx...),
		"ML-DSA without context":          append(bytes.Clone(edHalf), noCtx...),
		"Ed25519 half only":               bytes.Clone(edHalf),
		"ML-DSA half only":                bytes.Clone(mlHalf),
		"truncated":                       sig[:len(sig)-1],
		"trailing byte":                   append(bytes.Clone(sig), 0),
	}
	for name, bad := range cases {
		if pub.verify(msg, bad) {
			t.Errorf("%s: accepted", name)
		}
	}
	if pub.verify(append(bytes.Clone(msg), 'x'), sig) {
		t.Error("signature accepted for another message")
	}
	if PublicKey(pub[:ed25519.PublicKeySize]).verify(msg, sig) || PublicKey(append(bytes.Clone(pub), 0)).verify(msg, sig) {
		t.Error("wrong-length public key accepted")
	}
	// A public key with one half swapped for another key's half.
	mixed := PublicKey(append(bytes.Clone(pub[:ed25519.PublicKeySize]), other.Public()[ed25519.PublicKeySize:]...))
	if mixed.verify(msg, sig) {
		t.Error("public key with another ML-DSA half accepted")
	}
}

func TestHybridKeys(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	again, err := NewPrivateKey(k.Seed())
	if err != nil || !again.Public().Equal(k.Public()) || len(k.Seed()) != SeedSize {
		t.Fatalf("seed round trip: %v", err)
	}
	k2, _ := GenerateKey()
	if k2.Public().Equal(k.Public()) {
		t.Fatal("two generated keys are equal")
	}
	for _, n := range []int{0, 32, SeedSize - 1, SeedSize + 1} {
		if _, err := NewPrivateKey(make([]byte, n)); err == nil {
			t.Errorf("seed of %d bytes accepted", n)
		}
	}
	// Real keys sign with hedged (randomized) ML-DSA; both signatures verify.
	msg := []byte("m")
	s1, _ := k.sign(msg)
	s2, _ := k.sign(msg)
	if bytes.Equal(s1, s2) || !k.Public().verify(msg, s1) || !k.Public().verify(msg, s2) {
		t.Fatal("hedged signing")
	}
	var nilKey *PrivateKey
	if _, err := nilKey.sign(msg); err == nil {
		t.Fatal("nil key signed")
	}
}

// Formats of protocols v2 and v3 are refused (design Q §4).
func TestOldFormatsRejected(t *testing.T) {
	pid, fp := vecIDs(t)
	for _, format := range []byte{0x31, 0x32, 0x41, 0x42, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56} {
		data := append([]byte{format}, make([]byte, 400)...)
		if _, err := Verify(vecTrustT(t), data, pid, fp); kindOf(err) != UnsupportedFormat {
			t.Errorf("license %#x: %v", format, err)
		}
		if _, err := ParseRequest(data); kindOf(err) != UnsupportedFormat {
			t.Errorf("request %#x: %v", format, err)
		}
		if _, err := ParseRelease(data); kindOf(err) != UnsupportedFormat {
			t.Errorf("release %#x: %v", format, err)
		}
		if _, err := ParseCheckIn(data); kindOf(err) != UnsupportedFormat {
			t.Errorf("check-in %#x: %v", format, err)
		}
		if err := (&SeatMessage{Format: FormatRelease}).CheckReceipt(vecTrustT(t), data); kindOf(err) != UnsupportedFormat {
			t.Errorf("receipt %#x: %v", format, err)
		}
	}
	for _, old := range []string{"h1:6f35550ae5964d0ac1466a957f524e7de3d7fc86bfa3a8c1e132d6c7b5ced893,product=example-app",
		"r1:951a9e4c7e3defb28c5ee9033f60866b8ab55e7a7656917b626db610551e2ff5"} {
		if _, err := ParseTrust(old); err == nil {
			t.Fatalf("old build setting accepted: %s", old)
		}
	}
}

// The largest valid license fits every limit it passes through.
func TestLargestLicenseFitsLimits(t *testing.T) {
	pid, fp := vecIDs(t)
	l := vecLicenseT(t)
	l.Entitlements = nil
	for i := range MaxEntitlements {
		l.Entitlements = append(l.Entitlements, string(rune('a'+i))+strings.Repeat("x", 31))
	}
	b, err := l.Sign(255, vecKey1)
	if err != nil {
		t.Fatal(err)
	}
	armored := Armor(LabelLicense, []string{"Example App license for a customer with a long name"}, b)
	if len(armored) > 8<<10 {
		t.Fatalf("largest license is %d bytes armored", len(armored))
	}
	data, err := Unarmor(string(armored), LabelLicense)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(&Trust{Keys: map[uint8]PublicKey{255: vecKey1.Public()}}, data, pid, fp); err != nil {
		t.Fatal(err)
	}
	// A setup request with Base64 and JSON overhead fits the API body limit,
	// and a license response fits what clients read.
	q := &Request{ProductID: pid, Fingerprint: fp, Source: SourceOS, DeviceKey: vecDevicePub()}
	qb, _ := q.Sign(vecDevice)
	if json := 4*(len(qb)+2)/3 + 300; json > MaxAPIBody {
		t.Fatalf("setup request needs about %d bytes, limit %d", json, MaxAPIBody)
	}
	if json := 4*(len(b)+2)/3 + 100; json > MaxAPIBody {
		t.Fatalf("license response needs about %d bytes, limit %d", json, MaxAPIBody)
	}
}

// Without ML-DSA (FIPS module v1.0.0) key creation fails with ErrNoMLDSA
// (SR-8). LicenseKit's Open checks the same.
func TestNoMLDSA(t *testing.T) {
	probe, check := mldsaProbe, cryptoCheck
	t.Cleanup(func() { mldsaProbe, cryptoCheck = probe, check })
	mldsaProbe = func() error { return errors.New("unavailable") }
	cryptoCheck = newCryptoCheck()
	if err := CryptoAvailable(); !errors.Is(err, ErrNoMLDSA) {
		t.Fatalf("CryptoAvailable: %v", err)
	}
	if _, err := GenerateKey(); !errors.Is(err, ErrNoMLDSA) {
		t.Fatalf("GenerateKey: %v", err)
	}
}

func BenchmarkHybrid(b *testing.B) {
	k := testKey("bench")
	msg := bytes.Repeat([]byte{7}, 2100)
	sig, _ := k.sign(msg)
	pub := k.Public()
	b.Run("sign", func(b *testing.B) {
		for b.Loop() {
			k.sign(msg)
		}
	})
	b.Run("verify", func(b *testing.B) {
		for b.Loop() {
			pub.verify(msg, sig)
		}
	})
}

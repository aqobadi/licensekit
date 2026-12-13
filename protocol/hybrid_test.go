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

// A root signature counts only when the root key it carries hashes to the
// build setting's entry for that number (design P5, SR-3).
func TestCertRootMustMatchBuildSetting(t *testing.T) {
	pid, fp := vecIDs(t)
	tr := vecTrustT(t)
	rogue := testKey("rogue root")
	sign := func(c *Cert) []byte {
		b, err := vecLicenseT(t).Sign(c, vecSigning)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// Signed by a valid hybrid root that the build does not trust, under number 1.
	c := &Cert{KeyNumber: 1, PublicKey: vecSigning.Public(), CreatedDay: 2520}
	c.Sign(1, rogue)
	if _, err := Verify(tr, sign(c), pid, fp); kindOf(err) != Untrusted {
		t.Errorf("rogue root: %v", err)
	}
	// Carries the trusted root's public key, but the rogue root signed it.
	c = &Cert{KeyNumber: 1, PublicKey: vecSigning.Public(), CreatedDay: 2520}
	c.Sign(1, rogue)
	c.Sigs[0].PublicKey = vecRoot.Public()
	if _, err := Verify(tr, sign(c), pid, fp); kindOf(err) != Untrusted {
		t.Errorf("trusted key with rogue signature: %v", err)
	}
	// One trusted and one untrusted root: trusted.
	c = vecCertT()
	c.Sign(2, rogue)
	if _, err := Verify(tr, sign(c), pid, fp); err != nil {
		t.Errorf("one trusted root of two: %v", err)
	}
}

// Formats of protocol v2 (Ed25519 only) are refused (design P4, P6, SR-2).
func TestOldFormatsRejected(t *testing.T) {
	pid, fp := vecIDs(t)
	for _, format := range []byte{0x31, 0x41, 0x51, 0x52, 0x53} {
		data := append([]byte{format}, make([]byte, 400)...)
		if _, err := Verify(vecTrustT(t), data, pid, fp); format == 0x31 && kindOf(err) != UnsupportedFormat {
			t.Errorf("license %#x: %v", format, err)
		}
		if _, err := ParseCert(data); kindOf(err) != UnsupportedFormat {
			t.Errorf("cert %#x: %v", format, err)
		}
		if _, err := ParseRequest(data); kindOf(err) != UnsupportedFormat {
			t.Errorf("request %#x: %v", format, err)
		}
		if _, err := ParseRelease(data); kindOf(err) != UnsupportedFormat {
			t.Errorf("release %#x: %v", format, err)
		}
		if err := (&Release{}).CheckReceipt(vecTrustT(t), data); kindOf(err) != UnsupportedFormat {
			t.Errorf("receipt %#x: %v", format, err)
		}
	}
	_, err := ParseTrust("r1:951a9e4c7e3defb28c5ee9033f60866b8ab55e7a7656917b626db610551e2ff5,product=example-app")
	if err == nil || !strings.Contains(err.Error(), "older Manager") {
		t.Fatalf("old build setting: %v", err)
	}
}

// The largest valid license fits every limit it passes through (SR-6).
func TestLargestLicenseFitsLimits(t *testing.T) {
	pid, fp := vecIDs(t)
	c := &Cert{KeyNumber: 65535, PublicKey: vecSigning.Public(), CreatedDay: 65535}
	trust := &Trust{Roots: map[uint8][32]byte{}, Distrusted: map[uint16]bool{}}
	for n := uint8(1); n <= MaxRoots; n++ {
		root := testKey("max root " + string(rune('0'+n)))
		if err := c.Sign(n, root); err != nil {
			t.Fatal(err)
		}
		trust.Roots[n] = RootHash(root.Public())
	}
	l := vecLicenseT(t)
	l.Entitlements = nil
	for i := range MaxEntitlements {
		l.Entitlements = append(l.Entitlements, string(rune('a'+i))+strings.Repeat("x", 31))
	}
	b, err := l.Sign(c, vecSigning)
	if err != nil {
		t.Fatal(err)
	}
	armored := Armor(LabelLicense, []string{"Example App license for a customer with a long name"}, b)
	if len(armored) > MaxInputBytes || len(c.Marshal()) > 0xffff {
		t.Fatalf("largest license is %d bytes armored (limit %d), cert %d", len(armored), MaxInputBytes, len(c.Marshal()))
	}
	data, err := Unarmor(string(armored), LabelLicense)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(trust, data, pid, fp); err != nil {
		t.Fatal(err)
	}
	// A setup request with Base64 and JSON overhead fits the API body limit.
	q := &Request{ProductID: pid, Fingerprint: fp, Source: SourceOS, DeviceKey: vecDevice.Public()}
	qb, _ := q.Sign(vecDevice)
	if json := 4*(len(qb)+2)/3 + 200; json > MaxAPIBody {
		t.Fatalf("setup request needs about %d bytes, limit %d", json, MaxAPIBody)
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

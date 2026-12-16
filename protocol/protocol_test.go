package protocol

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite ../spec/vectors.txt from the spec vectors")

// Spec §13 test vectors: development keys that never sign real licenses.
func seed(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

// testKey returns the hybrid key whose seed is SHA-512(label), signing
// deterministically so the vectors are reproducible.
func testKey(label string) *PrivateKey {
	h := sha512.Sum512([]byte(label))
	k, err := NewPrivateKey(h[:])
	if err != nil {
		panic(err)
	}
	k.deterministic = true
	return k
}

var (
	vecKey1    = testKey("zurvan test publisher key 1")
	vecDevice  = ed25519.NewKeyFromSeed(seed("zurvan test device"))
	vecMachine = []byte("0123456789abcdef0123456789abcdef")
	vecChain   = func() (s [32]byte) { copy(s[:], seed("zurvan test chain seed")); return }()
	vecKey     = func() (k LicenseKey) { copy(k[:], seed("zurvan test license key")); return }()
)

const (
	vecProduct  = "b0c28bfd19208068fca6a422351a8327"
	vecFP       = "908ec2f8d6b1c098cd88f3b3b9b4ae"
	vecKeyText  = "47E6-R5Q1-6VC8-KBJT-3YHP-XCK0"
	vecKeyHash  = "0fae3a48032b7f19f2e275ab31a25197fc123af7c4363efed66e5ed8b8f41f4c"
	vecLock     = "a65587dd3e3cadc7b1a4"
	vecRenewal  = "481D-H145-4JQW-E5FZ-Z5RC-YSQJ"
	vecRenewDay = 2883 + 365

	// SHA-256 of the objects; the full bytes are in ../spec/vectors.txt.
	vecKey1FP     = "d799e0d6af30cc96"
	vecLicenseSum = "124c23f6ff4eab38ded3f3cf7eef33ac5c15a26b931f7b495bf8ea6ca35f387a"
	vecRequestSum = "a985778ea0e97296039e1c13aa3089ba7c50ecf252a3e2e3c91f581bc404ba2d"
	vecCheckInSum = "212a5dda650f4be7046fce1568dda726583215fd6b5c70ef8be554830ab704a4"
	vecReceiptSum = "c2a88fee74fbf5204a7ae9258bbe0d8173839695dd76f25ebae4273a37a9de3f"
)

// vectors reads ../spec/vectors.txt: "name hex" lines.
func vectors(t testing.TB) map[string][]byte {
	t.Helper()
	f, err := os.Open("../spec/vectors.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string][]byte{}
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, val, _ := strings.Cut(line, " ")
		b, err := hex.DecodeString(val)
		if err != nil {
			t.Fatalf("vectors.txt %s: %v", name, err)
		}
		out[name] = b
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func vecLicenseBytes(t testing.TB) []byte { t.Helper(); return vectors(t)["license"] }

func kindOf(err error) Kind {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Kind
	}
	return 0
}

func vecTrustT(t testing.TB) *Trust {
	t.Helper()
	return &Trust{Keys: map[uint8]PublicKey{1: vecKey1.Public()}}
}

func vecIDs(t testing.TB) ([16]byte, [15]byte) {
	t.Helper()
	pid, err := ProductID("example-app")
	if err != nil {
		t.Fatal(err)
	}
	fp, err := Fingerprint(pid, SourceOS, vecMachine)
	if err != nil {
		t.Fatal(err)
	}
	return pid, fp
}

func vecDevicePub() ed25519.PublicKey { return vecDevice.Public().(ed25519.PublicKey) }

func vecLicenseT(t testing.TB) *License {
	pid, fp := vecIDs(t)
	l := &License{ProductID: pid, Fingerprint: fp, Source: SourceOS, DeviceKey: vecDevicePub(), ID: 0x5a3c91,
		IssuedDay: 2520, ExpiryDay: 2883, ChainBase: 2520, ChainLength: ChainLength(2520), Entitlements: []string{"sync", "export"}}
	l.Lock = l.Chain().Lock(vecChain, l.ChainLength)
	return l
}

func vecCheckInT(t testing.TB) *SeatMessage {
	pid, fp := vecIDs(t)
	m := &SeatMessage{Format: FormatCheckIn, ProductID: pid, Fingerprint: fp, LicenseID: 0x5a3c91, DeviceKey: vecDevicePub()}
	copy(m.Nonce[:], seed("zurvan test nonce"))
	return m
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func TestSpecVectors(t *testing.T) {
	pid, fp := vecIDs(t)
	check := func(name, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, want)
		}
	}
	check("product", hex.EncodeToString(pid[:]), vecProduct)
	check("fingerprint", hex.EncodeToString(fp[:]), vecFP)
	check("license key", vecKey.String(), vecKeyText)
	h := vecKey.Hash()
	check("key hash", hex.EncodeToString(h[:]), vecKeyHash)
	check("key 1 fingerprint", KeyFingerprint(vecKey1.Public()), vecKey1FP)
	l := vecLicenseT(t)
	check("lock", hex.EncodeToString(l.Lock[:]), vecLock)
	lb, err := l.Sign(1, vecKey1)
	if err != nil {
		t.Fatal(err)
	}
	check("license", sum(lb), vecLicenseSum)
	step := uint16(vecRenewDay - 2520)
	r := Renewal{Step: step, Value: l.Chain().Value(vecChain, l.ChainLength, step)}
	check("renewal", r.String(), vecRenewal)
	q := &Request{ProductID: pid, Fingerprint: fp, Source: SourceOS, DeviceKey: vecDevicePub(), KeyHash: vecKey.Hash(), Created: 1795000000}
	qb, err := q.Sign(vecDevice)
	if err != nil {
		t.Fatal(err)
	}
	check("request", sum(qb), vecRequestSum)
	cb, err := vecCheckInT(t).Sign(vecDevice)
	if err != nil {
		t.Fatal(err)
	}
	check("checkin", sum(cb), vecCheckInSum)
	rel := vecCheckInT(t)
	rel.Format = FormatRelease
	rb, err := rel.Sign(vecDevice)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := rel.Receipt(1, vecKey1)
	if err != nil {
		t.Fatal(err)
	}
	check("receipt", sum(receipt), vecReceiptSum)
	if len(lb) != 3473 || len(qb) != 201 || len(cb) != 163 || len(rb) != 163 || len(receipt) != 3375 {
		t.Errorf("sizes: license %d, request %d, check-in %d, release %d, receipt %d", len(lb), len(qb), len(cb), len(rb), len(receipt))
	}

	// The full bytes live in spec/vectors.txt for the Python verifier.
	want := []struct {
		name string
		b    []byte
	}{
		{"key1_public", vecKey1.Public()}, {"license", lb}, {"request", qb}, {"checkin", cb}, {"release", rb}, {"receipt", receipt},
	}
	if *update {
		var b strings.Builder
		b.WriteString("# LicenseKit protocol v4 test vectors (PROTOCOL.md §13). Development keys: never use them for real licenses.\n")
		b.WriteString("# Generated by `go test ./protocol -run TestSpecVectors -update`. One \"name hex\" pair per line.\n")
		for _, w := range want {
			fmt.Fprintf(&b, "%s %x\n", w.name, w.b)
		}
		if err := os.WriteFile("../spec/vectors.txt", []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	file := vectors(t)
	for _, w := range want {
		if !bytes.Equal(file[w.name], w.b) {
			t.Errorf("spec/vectors.txt %s differs from the generated value", w.name)
		}
	}

	// The device side of the vectors.
	got, err := Verify(vecTrustT(t), file["license"], pid, fp)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got.Entitlements, ",") != "export,sync" || got.Expiry(0) != 2883 || got.Key != 1 {
		t.Fatalf("%+v", got)
	}
	c, err := ParseCode(strings.ToLower(strings.ReplaceAll(vecRenewal, "-", " ")))
	if err != nil || c.Renewal == nil || !got.CheckRenewal(*c.Renewal) || got.Expiry(c.Renewal.Step) != vecRenewDay {
		t.Fatalf("renewal: %v %+v", err, c)
	}
	k, err := ParseLicenseKey(vecKeyText)
	if err != nil || k != vecKey {
		t.Fatalf("key: %v", err)
	}
	if err := rel.CheckReceipt(vecTrustT(t), file["receipt"]); err != nil {
		t.Fatal(err)
	}
}

func TestCodeErrors(t *testing.T) {
	cases := []struct {
		in    string
		kind  Kind
		group int
	}{
		{"", Empty, 0},
		{"  -  ", Empty, 0},
		{"47E6-R5Q1-6VC8", Incomplete, 0},
		{vecKeyText + "-0000", TooLong, 0},
		{"47E6-R5Q1-6VU8-KBJT-3YHP-XCK0", BadCharacter, 3},
		{"47E6-R5Q1-6VC8-KBJT-3YHP-XCK1", Typo, 6},
		{"47E6-R5Q1-6VC8-KBJT-4YHP-XCK0", Typo, 5},
	}
	for _, c := range cases {
		_, err := ParseCode(c.in)
		var e *Error
		if !errors.As(err, &e) || e.Kind != c.kind || e.Group != c.group {
			t.Errorf("%q: got %+v, want %v group %d", c.in, err, c.kind, c.group)
		}
	}
	// Every single-character typo is detected, and its group named.
	norm, _ := Normalize(vecRenewal)
	located := 0
	for i := range norm {
		for _, r := range Alphabet {
			if byte(r) == norm[i] {
				continue
			}
			bad := norm[:i] + string(r) + norm[i+1:]
			_, err := ParseCode(bad)
			var e *Error
			if !errors.As(err, &e) || e.Kind != Typo {
				t.Fatalf("typo at %d not detected: %v", i, err)
			}
			if e.Group == i/4+1 {
				located++
			} else if e.Group != 0 {
				t.Fatalf("typo at %d located in group %d", i, e.Group)
			}
		}
	}
	if located < 24*31*9/10 {
		t.Fatalf("only %d of %d typos located", located, 24*31)
	}
	// Separators, case, O/I/L and comment lines are accepted.
	if _, err := ParseCode("# from the vendor\n\u2003" + strings.ToLower(vecKeyText) + "\u2011\n"); err != nil {
		t.Fatal(err)
	}
	// An unknown format byte with a valid CRC.
	b := appendCRC(append([]byte{0x23}, make([]byte, 12)...))
	if _, err := ParseCode(encode(b)); kindOf(err) != UnsupportedFormat {
		t.Fatalf("got %v", err)
	}
	// A renewal code is not a license key.
	if _, err := ParseLicenseKey(vecRenewal); kindOf(err) != UnsupportedFormat {
		t.Fatalf("got %v", err)
	}
}

func TestLicenseRejections(t *testing.T) {
	pid, fp := vecIDs(t)
	tr := vecTrustT(t)
	data := vecLicenseBytes(t)
	other, _ := ProductID("other-app")
	if _, err := Verify(tr, data, other, fp); kindOf(err) != WrongProduct {
		t.Errorf("wrong product: %v", err)
	}
	fp2 := fp
	fp2[0] ^= 1
	if _, err := Verify(tr, data, pid, fp2); kindOf(err) != WrongDevice {
		t.Errorf("wrong device: %v", err)
	}
	// Every bit of the license is covered: a flipped bit anywhere is rejected.
	for i := range data {
		for bit := range 8 {
			bad := bytes.Clone(data)
			bad[i] ^= 1 << bit
			if _, err := Verify(tr, bad, pid, fp); err == nil {
				t.Fatalf("byte %d bit %d accepted", i, bit)
			}
		}
	}
	if _, err := Verify(tr, data[:len(data)-1], pid, fp); err == nil {
		t.Fatal("truncated license accepted")
	}
	if _, err := Verify(tr, append(bytes.Clone(data), 0), pid, fp); err == nil {
		t.Fatal("trailing byte accepted")
	}
	// A key the build does not trust, under its own or a trusted number.
	if _, err := Verify(&Trust{Keys: map[uint8]PublicKey{2: vecKey1.Public()}}, data, pid, fp); kindOf(err) != Untrusted {
		t.Errorf("other key number: %v", err)
	}
	if _, err := Verify(&Trust{}, data, pid, fp); kindOf(err) != Untrusted {
		t.Errorf("empty trust: %v", err)
	}
	rogue, _ := GenerateKey()
	rb, err := vecLicenseT(t).Sign(1, rogue)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(tr, rb, pid, fp); kindOf(err) != BadSignature {
		t.Errorf("rogue key claiming number 1: %v", err)
	}
	if _, err := vecLicenseT(t).Sign(0, vecKey1); err == nil {
		t.Error("key number 0 signed")
	}
}

func TestRenewalChain(t *testing.T) {
	l := vecLicenseT(t)
	ch := l.Chain()
	for _, k := range []uint16{1, 2, 363, 18261, 18262} {
		v := ch.Value(vecChain, l.ChainLength, k)
		if !l.CheckRenewal(Renewal{Step: k, Value: v}) {
			t.Fatalf("step %d rejected", k)
		}
		v[0] ^= 1
		if l.CheckRenewal(Renewal{Step: k, Value: v}) {
			t.Fatalf("altered step %d accepted", k)
		}
	}
	v := ch.Value(vecChain, l.ChainLength, 100)
	if l.CheckRenewal(Renewal{Step: 101, Value: v}) || l.CheckRenewal(Renewal{Step: 99, Value: v}) {
		t.Fatal("value accepted at another step")
	}
	if l.CheckRenewal(Renewal{Step: l.ChainLength + 1, Value: v}) {
		t.Fatal("step beyond the chain accepted")
	}
	other := l.Chain()
	other.LicenseID++
	if other.Check(l.Lock, l.ChainLength, 100, v) {
		t.Fatal("value accepted for another license")
	}
	if l.Expiry(10) != 2883 || l.Expiry(400) != 2920 {
		t.Fatalf("expiry %d %d", l.Expiry(10), l.Expiry(400))
	}
	if ChainLength(60000) != 5535 || ChainLength(100) != ChainDays {
		t.Fatal("chain length")
	}
}

func TestPerpetualLicense(t *testing.T) {
	pid, fp := vecIDs(t)
	l := &License{ProductID: pid, Fingerprint: fp, Source: SourceApp, DeviceKey: vecDevicePub(), ID: 7, IssuedDay: 2520}
	b, err := l.Sign(1, vecKey1)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(vecTrustT(t), b, pid, fp)
	if err != nil || got.Expiry(0) != 0 || got.CheckRenewal(Renewal{Step: 1}) {
		t.Fatalf("%v %+v", err, got)
	}
	// A perpetual license cannot carry a chain, and a dated one needs one.
	l.ChainLength = 5
	if _, err := l.Sign(1, vecKey1); err == nil {
		t.Fatal("perpetual license with a chain signed")
	}
}

func TestRequestAndSeatMessages(t *testing.T) {
	v := vectors(t)
	data := v["request"]
	q, err := ParseRequest(data)
	if err != nil || q.KeyHash != vecKey.Hash() || q.Created != 1795000000 {
		t.Fatalf("%v %+v", err, q)
	}
	for i := range data {
		for bit := range 8 {
			bad := bytes.Clone(data)
			bad[i] ^= 1 << bit
			if _, err := ParseRequest(bad); err == nil {
				t.Fatalf("request byte %d bit %d accepted", i, bit)
			}
		}
	}
	// A check-in is not a release, and neither verifies after any change.
	if _, err := ParseRelease(v["checkin"]); kindOf(err) != UnsupportedFormat {
		t.Fatalf("check-in parsed as release: %v", err)
	}
	if _, err := ParseCheckIn(v["release"]); kindOf(err) != UnsupportedFormat {
		t.Fatalf("release parsed as check-in: %v", err)
	}
	for name, parse := range map[string]func([]byte) (*SeatMessage, error){"checkin": ParseCheckIn, "release": ParseRelease} {
		m, err := parse(v[name])
		if err != nil || m.LicenseID != 0x5a3c91 || m.Nonce != vecCheckInT(t).Nonce {
			t.Fatalf("%s: %v %+v", name, err, m)
		}
		for i := range v[name] {
			bad := bytes.Clone(v[name])
			bad[i] ^= 1 << (i % 8)
			if _, err := parse(bad); err == nil {
				t.Fatalf("%s byte %d accepted", name, i)
			}
		}
	}
	rel, _ := ParseRelease(v["release"])
	receipt := v["receipt"]
	if err := rel.CheckReceipt(vecTrustT(t), receipt); err != nil {
		t.Fatal(err)
	}
	other := *rel
	other.Nonce[0] ^= 1
	if err := other.CheckReceipt(vecTrustT(t), receipt); kindOf(err) != BadSignature {
		t.Fatalf("receipt for another nonce: %v", err)
	}
	if err := rel.CheckReceipt(&Trust{}, receipt); kindOf(err) != Untrusted {
		t.Fatalf("receipt from an untrusted key: %v", err)
	}
	ci, _ := ParseCheckIn(v["checkin"])
	if _, err := ci.Receipt(1, vecKey1); err == nil {
		t.Fatal("receipt for a check-in")
	}
	// Device keys must match the message.
	otherDevice := ed25519.NewKeyFromSeed(seed("another device"))
	if _, err := (&Request{DeviceKey: vecDevicePub()}).Sign(otherDevice); err == nil {
		t.Fatal("request signed with a key it does not name")
	}
	if _, err := (&SeatMessage{Format: FormatLicense, LicenseID: 1, DeviceKey: vecDevicePub()}).Sign(vecDevice); err == nil {
		t.Fatal("seat message with a license format signed")
	}
}

func TestTrustParsing(t *testing.T) {
	k1 := hex.EncodeToString(vecKey1.Public())
	other, _ := GenerateKey()
	k2 := hex.EncodeToString(other.Public())
	tr, err := ParseTrust(" k2:" + k2 + " , k1:" + k1 + " ")
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Keys) != 2 || !tr.Keys[1].Equal(vecKey1.Public()) || tr.String() != "k1:"+k1+",k2:"+k2 {
		t.Fatalf("%v", tr.Numbers())
	}
	if again, _ := ParseTrust(tr.String()); again.String() != tr.String() {
		t.Fatal("canonical form does not round-trip")
	}
	var many []string
	for n := 1; n <= MaxKeys+1; n++ {
		many = append(many, fmt.Sprintf("k%d:%s", n, k1))
	}
	for _, bad := range []string{"", "k1:abcd", "k0:" + k1, "k1:" + strings.ToUpper(k1), "h1:" + strings.Repeat("ab", 32),
		"k1:" + k1 + ",k1:" + k2, "1:" + k1, "k256:" + k1, "k1:" + k1[2:], strings.Join(many, ",")} {
		if _, err := ParseTrust(bad); err == nil {
			t.Errorf("accepted %q", clip(bad))
		}
	}
	for _, ok := range []string{"https://a.example.com", "https://a.example.com:8443/base", "http://localhost:47820", "http://127.0.0.1", "http://[::1]:80"} {
		if err := CheckServerURL(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "ftp://a", "http://example.com", "https://", "https://a?b", "https://u@a", "https://a b", "http://localhost.evil.com"} {
		if err := CheckServerURL(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestArmorAndWork(t *testing.T) {
	data := bytes.Repeat([]byte{1, 2, 3}, 100)
	text := string(Armor(LabelLicense, []string{"Example  App\nlicense"}, data))
	if !strings.HasPrefix(text, "# Example App license\n") || !IsArmored(text, LabelLicense) || IsArmored(text, LabelRequest) {
		t.Fatal(text)
	}
	got, err := Unarmor("pasted:\r\n"+strings.ReplaceAll(text, "\n", "\r\n  "), LabelLicense)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("%v", err)
	}
	if _, err := Unarmor(text, LabelRequest); err == nil {
		t.Fatal("wrong label accepted")
	}
	if _, err := Unarmor(strings.Replace(text, "AQID", "AQI*", 1), LabelLicense); err == nil {
		t.Fatal("bad base64 accepted")
	}
	var nonce [32]byte
	n := uint64(0)
	for WorkBits(nonce, n) < 8 {
		n++
	}
	if WorkBits(nonce, n) < 8 {
		t.Fatal("work")
	}
}

func TestSlugsAndDays(t *testing.T) {
	for _, s := range []string{"gozar", "moro-ai", "app2"} {
		if !ValidSlug(s) {
			t.Errorf("%s rejected", s)
		}
	}
	for _, s := range []string{"", "ab", "Gozar", "2app", "moro-", "moro_ai", strings.Repeat("a", 41)} {
		if ValidSlug(s) {
			t.Errorf("%q accepted", s)
		}
	}
	d := func(s string) int64 { tm, _ := time.Parse("2006-01-02", s); return DayOf(tm) }
	for _, c := range [][3]string{{"2026-01-31", "1", "2026-02-28"}, {"2026-01-15", "12", "2027-01-14"}, {"2024-02-29", "12", "2025-02-28"}} {
		m := map[string]int{"1": 1, "12": 12}[c[1]]
		if got := Date(ExpiryDay(d(c[0]), m)).Format("2006-01-02"); got != c[2] {
			t.Errorf("%v: %s", c, got)
		}
	}
	if _, ok := Today(EpochUnix - 1); ok {
		t.Fatal("before epoch")
	}
}

func FuzzParse(f *testing.F) {
	v := vectors(f)
	lic, req := v["license"], v["request"]
	f.Add(lic)
	f.Add(req)
	f.Add(v["checkin"])
	f.Add(v["receipt"])
	f.Add([]byte(vecRenewal))
	f.Add(Armor(LabelLicense, nil, lic))
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseCode(string(b))
		vecTrustT(t).VerifyLicense(b)
		ParseRequest(b)
		ParseRelease(b)
		ParseCheckIn(b)
		(&SeatMessage{Format: FormatRelease}).CheckReceipt(vecTrustT(t), b)
		Unarmor(string(b), LabelLicense)
		ParseTrust(string(b))
	})
}

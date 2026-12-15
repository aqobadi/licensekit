package protocol

import (
	"bufio"
	"bytes"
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
	vecRoot    = testKey("zurvan test root 1")
	vecSigning = testKey("zurvan test signing key 1")
	vecDevice  = testKey("zurvan test device")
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
	vecCertSum    = "25d2e60a283baff77ab6c662d6a4ec5c6a38413f2c7b4a287a55f187b0f36655"
	vecLicenseSum = "e4193575f1f9e9465276a9fda37503757e2dac9ba80b557870b7b9080d06b7e7"
	vecRequestSum = "4499a913f13947756cdf2fe8baeb6a12c43540ca949931e3540286f84b17fe5e"
	vecTrust      = "h1:6f35550ae5964d0ac1466a957f524e7de3d7fc86bfa3a8c1e132d6c7b5ced893"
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
	tr, err := ParseTrust(vecTrust)
	if err != nil {
		t.Fatal(err)
	}
	return tr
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

func vecCertT() *Cert {
	c := &Cert{KeyNumber: 1, PublicKey: vecSigning.Public(), CreatedDay: 2520}
	if err := c.Sign(1, vecRoot); err != nil {
		panic(err)
	}
	return c
}

func vecLicenseT(t testing.TB) *License {
	pid, fp := vecIDs(t)
	l := &License{ProductID: pid, Fingerprint: fp, Source: SourceOS, DeviceKey: vecDevice.Public(), ID: 0x5a3c91,
		IssuedDay: 2520, ExpiryDay: 2883, ChainBase: 2520, ChainLength: ChainLength(2520), Entitlements: []string{"sync", "export"}}
	l.Lock = l.Chain().Lock(vecChain, l.ChainLength)
	return l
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
	rh := RootHash(vecRoot.Public())
	check("trust", "h1:"+hex.EncodeToString(rh[:]), vecTrust)
	cert := vecCertT().Marshal()
	check("cert", sum(cert), vecCertSum)
	l := vecLicenseT(t)
	check("lock", hex.EncodeToString(l.Lock[:]), vecLock)
	lb, err := l.Sign(vecCertT(), vecSigning)
	if err != nil {
		t.Fatal(err)
	}
	check("license", sum(lb), vecLicenseSum)
	step := uint16(vecRenewDay - 2520)
	r := Renewal{Step: step, Value: l.Chain().Value(vecChain, l.ChainLength, step)}
	check("renewal", r.String(), vecRenewal)
	q := &Request{ProductID: pid, Fingerprint: fp, Source: SourceOS, DeviceKey: vecDevice.Public(), KeyHash: vecKey.Hash(), Created: 1795000000}
	qb, err := q.Sign(vecDevice)
	if err != nil {
		t.Fatal(err)
	}
	check("request", sum(qb), vecRequestSum)
	check("trust", vecTrustT(t).String(), vecTrust)

	// The full bytes live in spec/vectors.txt for the Python verifier.
	mlPub := func(k *PrivateKey) []byte { return k.Public()[32:] }
	want := []struct {
		name string
		b    []byte
	}{
		{"root_mldsa_public", mlPub(vecRoot)}, {"signing_mldsa_public", mlPub(vecSigning)},
		{"device_mldsa_public", mlPub(vecDevice)}, {"cert", cert}, {"license", lb}, {"request", qb},
	}
	if *update {
		var b strings.Builder
		b.WriteString("# LicenseKit protocol v3 test vectors (PROTOCOL.md §13). Development keys: never use them for real licenses.\n")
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
	if strings.Join(got.Entitlements, ",") != "export,sync" || got.Expiry(0) != 2883 {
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
	// A flipped bit anywhere in the signed part, the signature or the
	// certificate is rejected. Every byte is tested, with a different bit
	// each time (every bit of all 18 KB takes too long with ML-DSA).
	for i := range data {
		bad := bytes.Clone(data)
		bad[i] ^= 1 << (i % 8)
		if _, err := Verify(tr, bad, pid, fp); err == nil {
			t.Fatalf("byte %d bit %d accepted", i, i%8)
		}
	}
	if _, err := Verify(tr, data[:len(data)-1], pid, fp); err == nil {
		t.Fatal("truncated license accepted")
	}
	if _, err := Verify(tr, append(bytes.Clone(data), 0), pid, fp); err == nil {
		t.Fatal("trailing byte accepted")
	}
	// An untrusted root, a distrusted signing key, and a key signed by nobody trusted.
	other1, _ := ParseTrust("h2:" + vecTrust[3:])
	if _, err := Verify(other1, data, pid, fp); kindOf(err) != Untrusted {
		t.Errorf("other root number: %v", err)
	}
	dis, _ := ParseTrust(vecTrust + ",-s1")
	if _, err := Verify(dis, data, pid, fp); kindOf(err) != Untrusted {
		t.Errorf("distrusted key: %v", err)
	}
	rogue, _ := GenerateKey()
	c := &Cert{KeyNumber: 1, PublicKey: rogue.Public(), CreatedDay: 1}
	c.Sign(1, rogue)
	l := vecLicenseT(t)
	rb, err := l.Sign(c, rogue)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(tr, rb, pid, fp); kindOf(err) != Untrusted {
		t.Errorf("self-signed cert: %v", err)
	}
	// Signing refuses a key that does not match its certificate.
	if _, err := vecLicenseT(t).Sign(vecCertT(), rogue); err == nil {
		t.Error("mismatched key signed")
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
	l := &License{ProductID: pid, Fingerprint: fp, Source: SourceApp, DeviceKey: vecDevice.Public(), ID: 7, IssuedDay: 2520}
	b, err := l.Sign(vecCertT(), vecSigning)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(vecTrustT(t), b, pid, fp)
	if err != nil || got.Expiry(0) != 0 || got.CheckRenewal(Renewal{Step: 1}) {
		t.Fatalf("%v %+v", err, got)
	}
	// A perpetual license cannot carry a chain, and a dated one needs one.
	l.ChainLength = 5
	if _, err := l.Sign(vecCertT(), vecSigning); err == nil {
		t.Fatal("perpetual license with a chain signed")
	}
}

func TestRequestAndRelease(t *testing.T) {
	data := vectors(t)["request"]
	q, err := ParseRequest(data)
	if err != nil || q.KeyHash != vecKey.Hash() || q.Created != 1795000000 {
		t.Fatalf("%v %+v", err, q)
	}
	for i := range data {
		bad := bytes.Clone(data)
		bad[i] ^= 0x40
		if _, err := ParseRequest(bad); err == nil {
			t.Fatalf("byte %d accepted", i)
		}
	}
	pid, fp := vecIDs(t)
	rel := &Release{ProductID: pid, Fingerprint: fp, LicenseID: 0x5a3c91, DeviceKey: vecDevice.Public()}
	rel.Nonce[0] = 9
	rb, err := rel.Sign(vecDevice)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseRelease(rb)
	if err != nil || got.LicenseID != rel.LicenseID || got.Nonce != rel.Nonce {
		t.Fatalf("%v %+v", err, got)
	}
	receipt, err := got.Receipt(vecCertT(), vecSigning)
	if err != nil {
		t.Fatal(err)
	}
	if err := rel.CheckReceipt(vecTrustT(t), receipt); err != nil {
		t.Fatal(err)
	}
	rel.Nonce[0] = 8
	if err := rel.CheckReceipt(vecTrustT(t), receipt); err == nil {
		t.Fatal("receipt for another nonce accepted")
	}
	if _, err := got.Receipt(vecCertT(), vecDevice); err == nil {
		t.Fatal("receipt signed with a key its certificate does not name")
	}
	if _, err := (&Request{DeviceKey: vecDevice.Public()}).Sign(vecSigning); err == nil {
		t.Fatal("request signed with a key it does not name")
	}
}

func TestTrustParsing(t *testing.T) {
	good := vecTrust + ",h2:" + strings.Repeat("ab", 32) + ",-s3,-s1,url=https://activate.example.com/,product=example-app"
	tr, err := ParseTrust(" " + strings.ReplaceAll(good, ",", " , ") + " ")
	if err != nil {
		t.Fatal(err)
	}
	if tr.ServerURL != "https://activate.example.com" || tr.Product != "example-app" || !tr.Distrusted[3] || len(tr.Roots) != 2 {
		t.Fatalf("%+v", tr)
	}
	if again, _ := ParseTrust(tr.String()); again.String() != tr.String() {
		t.Fatal("canonical form does not round-trip")
	}
	for _, bad := range []string{"", "-s1", "h1:abcd", "h0:" + strings.Repeat("ab", 32), "h1:" + strings.Repeat("AB", 32),
		"r1:" + strings.Repeat("ab", 32), "h1:" + strings.Repeat("ab", 1984),
		vecTrust + "," + vecTrust, "x1", vecTrust + ",url=http://example.com", vecTrust + ",-s0",
		vecTrust + ",product=", vecTrust + ",product=Example App", vecTrust + ",product=example-app,product=other-app",
		vecTrust + ",h2:" + strings.Repeat("ab", 32) + ",h3:" + strings.Repeat("ac", 32) + ",h4:" + strings.Repeat("ad", 32) + ",h5:" + strings.Repeat("ae", 32)} {
		if _, err := ParseTrust(bad); err == nil {
			t.Errorf("accepted %q", bad)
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
	f.Add(v["cert"])
	f.Add(req)
	f.Add([]byte(vecRenewal))
	f.Add(Armor(LabelLicense, nil, lic))
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseCode(string(b))
		ParseLicense(b)
		ParseRequest(b)
		ParseRelease(b)
		ParseCert(b)
		Unarmor(string(b), LabelLicense)
		ParseTrust(string(b))
	})
}

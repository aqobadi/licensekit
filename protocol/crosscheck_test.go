package protocol

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	mrand "math/rand/v2"
	"os/exec"
	"sort"
	"strings"
	"testing"
)

// TestIndependentCrossCheck signs random licenses and verifies them with the
// independent Python verifier, written only from the spec.
func TestIndependentCrossCheck(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	const n = 100
	var in strings.Builder
	enc := json.NewEncoder(&in)
	features := []string{"export", "sync", "reports", "api", "a", "z9_-"}
	for i := range n {
		signing, _ := GenerateKey()
		device := make([]byte, 32)
		rand.Read(device)
		slug := fmt.Sprintf("app-%d", i)
		pid, _ := ProductID(slug)
		var fp [15]byte
		rand.Read(fp[:])
		issued := uint16(mrand.IntN(30000))
		expiry := uint16(0)
		if i%5 != 0 {
			expiry = issued + uint16(mrand.IntN(400))
		}
		l := &License{ProductID: pid, Fingerprint: fp, Source: SourceApp, DeviceKey: device,
			ID: uint32(mrand.IntN(MaxLicenseID) + 1), IssuedDay: issued, ExpiryDay: expiry}
		for _, f := range features {
			if mrand.IntN(2) == 0 {
				l.Entitlements = append(l.Entitlements, f)
			}
		}
		data, err := l.Sign(signing)
		if err != nil {
			t.Fatal(err)
		}
		ents := append([]string{}, l.Entitlements...)
		sort.Strings(ents)
		enc.Encode(map[string]any{"key": KeyOf(signing.Public()).String(), "product": slug, "fingerprint": hex.EncodeToString(fp[:]),
			"license": hex.EncodeToString(data), "expiry": expiry, "entitlements": ents})
	}
	cmd := exec.Command(py, "-I", "../spec/verify.py", "check")
	cmd.Stdin = strings.NewReader(in.String())
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), fmt.Sprintf("%d licenses ok", n)) {
		t.Fatalf("independent verifier: %v\n%s", err, out)
	}
}

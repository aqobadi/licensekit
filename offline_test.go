package licensekit

import (
	"os/exec"
	"strings"
	"testing"
)

// The protocol package must never be able to make network requests or do
// I/O beyond the standard library's cryptography: no package in its
// dependency graph may be net or net/*, on any supported OS. (The SDK's
// network code is in online.go and runs only with a ServerURL.)
func TestNoNetworkDependencies(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go tool not available")
	}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		cmd := exec.Command("go", "list", "-deps", "./protocol")
		cmd.Env = append(cmd.Environ(), "GOOS="+goos)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v", goos, err)
		}
		for pkg := range strings.FieldsSeq(string(out)) {
			if pkg == "net" || strings.HasPrefix(pkg, "net/") || pkg == "crypto/tls" {
				t.Errorf("%s: protocol depends on %s", goos, pkg)
			}
		}
	}
}

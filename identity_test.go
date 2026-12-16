package licensekit

import (
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/aqobadi/licensekit/protocol"
)

func TestParsers(t *testing.T) {
	if id, err := parseMachineID([]byte(" 0123456789ABCDEF0123456789abcdef\n")); err != nil || id != "0123456789abcdef0123456789abcdef" {
		t.Fatal(id, err)
	}
	for _, bad := range []string{"uninitialized", strings.Repeat("0", 32), "abc", strings.Repeat("g", 32)} {
		if _, err := parseMachineID([]byte(bad)); err == nil {
			t.Error(bad)
		}
	}
	if id, err := parseIOReg(`  "IOPlatformUUID" = "A1B2C3D4-0000-1111-2222-333344445555"`); err != nil || id != "a1b2c3d4-0000-1111-2222-333344445555" {
		t.Fatal(id, err)
	}
	if _, err := parseUUID("00000000-0000-0000-0000-000000000000"); err == nil {
		t.Fatal("zero GUID accepted")
	}
}

func TestNativeIdentity(t *testing.T) {
	id, err := systemIdentity()
	if errors.Is(err, errContainer) {
		t.Skip("running in a container")
	}
	if err != nil {
		t.Fatalf("supported OS without a native identity: %v", err)
	}
	again, _ := systemIdentity()
	if id == "" || id != again {
		t.Fatal("native identity unstable")
	}
}

func TestOpenWithoutPublisherKeys(t *testing.T) {
	_, err := Open("unconfigured-app", Options{DeviceID: "device-0001", StateDir: t.TempDir()})
	var e *Error
	if !errors.As(err, &e) || e.Kind != NotConfigured || e.Message == "" || !strings.Contains(err.Error(), "publisher.go") {
		t.Fatalf("got %v", err)
	}
	for _, bad := range []string{"", "Bad Name", "ab"} {
		if _, err := Open(bad, Options{}); !errors.As(err, &e) || e.Kind != BadProduct {
			t.Fatalf("%q: got %v", bad, err)
		}
	}
}

// The publisher keys compiled into the package (or set with -ldflags) are
// the only trust outside licensekittest.
func TestCompiledPublisherKeys(t *testing.T) {
	previous, parsed := publisher, compiledTrust
	t.Cleanup(func() { publisher, compiledTrust = previous, parsed })
	reparse := func(v string) {
		publisher = v
		compiledTrust = sync.OnceValues(func() (*protocol.Trust, error) { return parseCompiled() })
	}
	opts := Options{DeviceID: "device-0001", StateDir: t.TempDir()}
	// A v3 build setting is refused.
	reparse("h1:6f35550ae5964d0ac1466a957f524e7de3d7fc86bfa3a8c1e132d6c7b5ced893,product=example-app")
	var e *Error
	if _, err := Open("example-app", opts); !errors.As(err, &e) || e.Kind != NotConfigured {
		t.Fatalf("v3 build setting: %v", err)
	}
	k, _ := protocol.GenerateKey()
	reparse(" k3:" + hex.EncodeToString(k.Public()) + " ")
	l, err := Open("example-app", opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.trust.Keys) != 1 || !l.trust.Keys[3].Equal(k.Public()) {
		t.Fatalf("trusted %v", l.trust.Numbers())
	}
}

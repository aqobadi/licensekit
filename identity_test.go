package licensekit

import (
	"errors"
	"strings"
	"testing"
	"time"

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

// Open refuses a configuration it can't use, and names the field.
func TestOpenConfig(t *testing.T) {
	k, _ := protocol.GenerateKey()
	good := Config{Product: "example-app", Key: protocol.KeyOf(k.Public()).String(), ServerURL: "https://activate.example.com",
		DeviceID: "device-0001", StateDir: t.TempDir()}
	l, err := open(good, func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) })
	if err != nil {
		t.Fatal(err)
	}
	if l.server != "https://activate.example.com" || l.key != protocol.KeyOf(k.Public()) {
		t.Fatalf("%+v", l)
	}
	for field, change := range map[string]func(*Config){
		"Config.Product":    func(c *Config) { c.Product = "" },
		"Config.Product ":   func(c *Config) { c.Product = "Bad Name" },
		"Config.Key":        func(c *Config) { c.Key = "" },
		"Config.Key ":       func(c *Config) { c.Key = c.Key[:20] },
		"Config.Key  ":      func(c *Config) { c.Key = "k1:" + strings.Repeat("ab", 1984) },
		"Config.ServerURL":  func(c *Config) { c.ServerURL = "" },
		"Config.ServerURL ": func(c *Config) { c.ServerURL = "http://activate.example.com" },
	} {
		c := good
		change(&c)
		_, err := open(c, time.Now)
		var e *Error
		if !errors.As(err, &e) || e.Kind != NotConfigured || e.Message == "" || !strings.Contains(err.Error(), strings.TrimSpace(field)) {
			t.Errorf("%s: got %v", field, err)
		}
	}
}

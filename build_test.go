package licensekit

import (
	"errors"
	"strings"
	"testing"
)

const testRoots = "h1:6f35550ae5964d0ac1466a957f524e7de3d7fc86bfa3a8c1e132d6c7b5ced893"

// resetBuild clears the build configuration for one test.
func resetBuild(t *testing.T) {
	t.Helper()
	save := func() (string, string, error, bool) { return build, codeBuild, buildErr, opened }
	b, c, e, o := save()
	t.Cleanup(func() { build, codeBuild, buildErr, opened = b, c, e, o })
	build, codeBuild, buildErr, opened = "", "", nil, false
}

func TestIsInitFunc(t *testing.T) {
	for name, want := range map[string]bool{
		"main.init":                          true,
		"main.init.0":                        true,
		"example.com/app/cmd/app.init.12":    true,
		"gopkg.in/yaml.v3.init.0":            true,
		"main.main":                          false,
		"main.init.0.func1":                  false,
		"main.initialize":                    false,
		"main.init.":                         false,
		"example.com/init.Open":              false,
		"github.com/aqobadi/licensekit.Open": false,
		"":                                   false,
	} {
		if got := isInitFunc(name); got != want {
			t.Errorf("isInitFunc(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestSetBuild(t *testing.T) {
	product := testRoots + ",product=example-app"
	opts := func() Options { return Options{DeviceID: "device-0001", StateDir: t.TempDir()} }
	notConfigured := func(t *testing.T, reason string) {
		t.Helper()
		_, err := Open("", opts())
		var e *Error
		if !errors.As(err, &e) || e.Kind != NotConfigured || !strings.Contains(err.Error(), reason) {
			t.Fatalf("want NotConfigured (%s), got %v", reason, err)
		}
	}

	t.Run("from init", func(t *testing.T) {
		resetBuild(t)
		setBuild(" "+product+"\n", true)
		setBuild(product, true) // the same value again is harmless
		l, err := Open("", opts())
		if err != nil || l.product != "example-app" {
			t.Fatalf("got %v, %v", l, err)
		}
	})
	t.Run("ldflags win", func(t *testing.T) {
		resetBuild(t)
		setBuild(testRoots+",product=other-app", true)
		build = product
		if l, err := Open("", opts()); err != nil || l.product != "example-app" {
			t.Fatalf("got %v, %v", l, err)
		}
	})
	t.Run("not from init", func(t *testing.T) {
		resetBuild(t)
		SetBuild(product) // called from a test function
		notConfigured(t, "func init")
		build = product // even a valid -ldflags value doesn't hide the misuse
		notConfigured(t, "func init")
	})
	t.Run("after open", func(t *testing.T) {
		resetBuild(t)
		notConfigured(t, "no trusted keys")
		setBuild(product, true)
		notConfigured(t, "after Open")
	})
	t.Run("two values", func(t *testing.T) {
		resetBuild(t)
		setBuild(product, true)
		setBuild(testRoots+",product=other-app", true)
		notConfigured(t, "two different values")
	})
	t.Run("empty", func(t *testing.T) {
		resetBuild(t)
		setBuild("  ", true)
		notConfigured(t, "no trusted keys")
	})
}

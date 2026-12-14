package licensekit_test

import (
	"testing"

	"github.com/aqobadi/licensekit"
)

// Package initializers, as SetBuild sees them.
var fromVarInit = licensekit.InitCheck()

var fromFuncInit bool

func init() { fromFuncInit = licensekit.InitCheck() }

func TestCalledFromInit(t *testing.T) {
	if !fromVarInit || !fromFuncInit {
		t.Fatalf("package initializers not recognized: var %v, func %v", fromVarInit, fromFuncInit)
	}
	if licensekit.InitCheck() {
		t.Fatal("a test function counted as a package initializer")
	}
	if func() bool { return licensekit.InitCheck() }() {
		t.Fatal("a closure counted as a package initializer")
	}
}

package licensekit

import (
	"errors"
	"runtime"
	"strings"
	"sync"

	"github.com/aqobadi/licensekit/internal/bridge"
	"github.com/aqobadi/licensekit/protocol"
)

// build is the licensing configuration set when the app is linked:
//
//	-ldflags "-X github.com/aqobadi/licensekit.build=<value>"
//
// It is unexported, so nothing at run time can change it. A value set this
// way takes precedence over SetBuild.
var build string

// The configuration from SetBuild, frozen by the first Open.
var (
	buildMu   sync.Mutex
	codeBuild string // value given to SetBuild
	buildErr  error  // misuse of SetBuild; Open reports it as NotConfigured
	opened    bool   // Open has read the configuration
)

const setBuildFunc = "github.com/aqobadi/licensekit.SetBuild"

// SetBuild compiles this app's licensing configuration into it. Call it only
// from a package initializer, as the zurvan_license.go file that Zurvan App
// Manager offers on each product page does:
//
//	func init() {
//		licensekit.SetBuild("h1:…,h2:…,url=…,product=…")
//	}
//
// The value holds the publisher's public root keys, the activation address
// and the product. It contains no secret, so commit the file with the app.
//
// Like the trusted keys it carries, the value is fixed when the app is
// compiled. SetBuild refuses a call from anywhere but a package initializer,
// a call after Open, and a second, different value; Open then reports
// NotConfigured with the reason. Never pass it anything read at run time
// (environment, files, flags, network): whoever chooses the trusted keys
// chooses who can make licenses.
//
// A value set with -ldflags "-X github.com/aqobadi/licensekit.build=…"
// takes precedence, so one build can trust another Manager (for example a
// development one) without changing the file.
func SetBuild(value string) { setBuild(value, calledFromInit(setBuildFunc)) }

func setBuild(value string, fromInit bool) {
	value = strings.TrimSpace(value)
	buildMu.Lock()
	defer buildMu.Unlock()
	switch {
	case !fromInit:
		buildErr = errors.New("licensekit.SetBuild must be called from func init, as in zurvan_license.go from the product page")
	case opened:
		buildErr = errors.New("licensekit.SetBuild ran after Open: put zurvan_license.go in package main")
	case codeBuild != "" && codeBuild != value:
		buildErr = errors.New("licensekit.SetBuild got two different values: keep one zurvan_license.go")
	default:
		codeBuild = value
	}
}

// calledFromInit reports whether the function that called fn (a function
// on the current stack) is a package initializer: a func init ("pkg.init.N")
// or a package-level variable initializer ("pkg.init").
func calledFromInit(fn string) bool {
	pcs := make([]uintptr, 16)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	for found := false; ; {
		f, more := frames.Next()
		if found {
			return isInitFunc(f.Function)
		}
		found = f.Function == fn
		if !more {
			return false
		}
	}
}

// isInitFunc reports whether a runtime function name names a package
// initializer.
func isInitFunc(name string) bool {
	if strings.HasSuffix(name, ".init") {
		return true
	}
	i := strings.LastIndex(name, ".init.")
	if i < 0 {
		return false
	}
	n := name[i+len(".init."):]
	return n != "" && strings.Trim(n, "0123456789") == ""
}

// buildValue returns the configuration compiled into this app and freezes
// SetBuild.
func buildValue() (string, error) {
	buildMu.Lock()
	defer buildMu.Unlock()
	opened = true
	if buildErr != nil {
		return "", buildErr
	}
	if v := strings.TrimSpace(build); v != "" {
		return v, nil
	}
	return codeBuild, nil
}

// buildTrust returns the trust compiled into this build, or the throwaway
// trust a licensekittest test registered for the product.
func buildTrust(product string) (*protocol.Trust, error) {
	if bridge.TestTrust != nil {
		if t := bridge.TestTrust(product); t != nil {
			return t, nil
		}
	}
	value, err := buildValue()
	if err != nil {
		return nil, err
	}
	if value == "" {
		return nil, errors.New("this build has no trusted keys: add zurvan_license.go from the product page in Zurvan App Manager (see INTEGRATION.md)")
	}
	return protocol.ParseTrust(value)
}

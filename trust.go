package licensekit

import (
	"errors"
	"strings"
	"sync"

	"github.com/aqobadi/licensekit/internal/bridge"
	"github.com/aqobadi/licensekit/protocol"
)

// compiledTrust parses the publisher keys compiled into this package once.
var compiledTrust = sync.OnceValues(parseCompiled)

func parseCompiled() (*protocol.Trust, error) {
	if strings.TrimSpace(publisher) == "" {
		return nil, errors.New("this LicenseKit has no publisher keys: add publisher.go from Settings → Signing in Zurvan App Manager")
	}
	return protocol.ParseTrust(publisher)
}

// buildTrust returns the publisher keys this build trusts, or the throwaway
// key a licensekittest test registered for the product.
func buildTrust(product string) (*protocol.Trust, error) {
	if bridge.TestTrust != nil {
		if t := bridge.TestTrust(product); t != nil {
			return t, nil
		}
	}
	return compiledTrust()
}

// Package bridge lets licensekittest make licensekit trust a throwaway key
// without widening licensekit's public API. Application code cannot import
// it.
package bridge

import "github.com/aqobadi/licensekit/protocol"

// TestTrust lets licensekittest make test builds trust a throwaway key for
// one product. Production code never sets it.
var TestTrust func(product string) *protocol.Trust

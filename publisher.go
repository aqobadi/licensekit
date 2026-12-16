package licensekit

// publisher lists the public keys of the publisher whose licenses this
// LicenseKit accepts (PROTOCOL.md §2). Replace this file with the
// publisher.go that Zurvan App Manager offers in Settings → Signing, then
// release LicenseKit. A development build can point at a development Manager
// with -ldflags "-X github.com/aqobadi/licensekit.publisher=<value>", which
// replaces these keys.
var publisher = ""

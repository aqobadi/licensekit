package protocol

import (
	"crypto/ed25519"
	"errors"
	"regexp"
	"slices"
)

// FormatLicense is the format byte of a license (spec §6).
const FormatLicense byte = 0x34

// MaxLicenseID is the largest 24-bit license ID.
const MaxLicenseID = 1<<24 - 1

// MaxEntitlements is the most feature keys a license names.
const MaxEntitlements = 16

const domainLicense = "ZURVAN/LICENSE/5\x00"

var entitlementRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// ValidEntitlement reports whether s is a feature key such as "export".
func ValidEntitlement(s string) bool { return entitlementRe.MatchString(s) }

// License is a signed license for one product on one computer (spec §6).
type License struct {
	ProductID    [16]byte
	Fingerprint  [15]byte
	Source       byte              // SourceOS or SourceApp
	DeviceKey    ed25519.PublicKey // the installation's key; it signs check-ins
	ID           uint32            // 1..MaxLicenseID
	IssuedDay    uint16
	ExpiryDay    uint16   // last valid day; 0 = perpetual
	Entitlements []string // sorted, unique
	SignedBy     PublicKey
}

// IDString formats a license ID as 5 Crockford characters, e.g. "B8Y92".
func IDString(id uint32) string { return encode([]byte{byte(id >> 16), byte(id >> 8), byte(id)}) }

func (l *License) check() error {
	if l.ID == 0 || l.ID > MaxLicenseID || len(l.DeviceKey) != ed25519.PublicKeySize ||
		(l.Source != SourceOS && l.Source != SourceApp) || len(l.Entitlements) > MaxEntitlements {
		return malformed()
	}
	if l.ExpiryDay != 0 && l.ExpiryDay < l.IssuedDay {
		return malformed()
	}
	for i, e := range l.Entitlements {
		if !ValidEntitlement(e) || i > 0 && l.Entitlements[i-1] >= e {
			return malformed()
		}
	}
	return nil
}

// body is everything the signature covers: the fields, then the public key.
func (l *License) body(pub PublicKey) []byte {
	b := append([]byte{FormatLicense}, l.ProductID[:]...)
	b = append(b, l.Fingerprint[:]...)
	b = append(append(b, l.Source), l.DeviceKey...)
	b = put24(b, l.ID)
	b = put16(put16(b, l.IssuedDay), l.ExpiryDay)
	b = append(b, byte(len(l.Entitlements)))
	for _, e := range l.Entitlements {
		b = append(append(b, byte(len(e))), e...)
	}
	return append(b, pub...)
}

// Sign signs the license with the product's key and returns its bytes. It
// sorts the entitlements.
func (l *License) Sign(priv *PrivateKey) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("protocol: no product key")
	}
	l.Entitlements = slices.Clone(l.Entitlements)
	slices.Sort(l.Entitlements)
	if err := l.check(); err != nil {
		return nil, errors.New("protocol: invalid license fields")
	}
	l.SignedBy = priv.Public()
	body := l.body(l.SignedBy)
	sig, err := priv.sign(signedMessage(domainLicense, body))
	if err != nil {
		return nil, err
	}
	return append(body, sig...), nil
}

// decodeLicense parses a license without checking its signature, and returns
// the signed part and the signature.
func decodeLicense(data []byte) (*License, []byte, []byte, error) {
	r := newReader(data)
	if r.u8() != FormatLicense {
		return nil, nil, nil, &Error{Kind: UnsupportedFormat}
	}
	l := &License{}
	copy(l.ProductID[:], r.take(16))
	copy(l.Fingerprint[:], r.take(15))
	l.Source = r.u8()
	l.DeviceKey = ed25519.PublicKey(clone(r.take(ed25519.PublicKeySize)))
	l.ID = r.u24()
	l.IssuedDay, l.ExpiryDay = r.u16(), r.u16()
	n := int(r.u8())
	for i := 0; i < n && r.ok; i++ {
		l.Entitlements = append(l.Entitlements, string(r.take(int(r.u8()))))
	}
	l.SignedBy = PublicKey(clone(r.take(PublicKeySize)))
	bodyLen := len(data) - len(r.b)
	sig := r.take(SignatureSize)
	if !r.done() || l.check() != nil {
		return nil, nil, nil, malformed()
	}
	return l, data[:bodyLen], sig, nil
}

// LicenseClaims returns the product a license names and the public key it
// says signed it, without checking the signature. The Manager uses them to
// find the product key to check with VerifyLicense.
func LicenseClaims(data []byte) (product [16]byte, signedBy PublicKey, err error) {
	l, _, _, err := decodeLicense(data)
	if err != nil {
		return product, nil, err
	}
	return l.ProductID, l.SignedBy, nil
}

// VerifyLicense decodes a license and checks that the product key k signed
// it (spec §6.2). It does not check the product or computer; see Verify.
func VerifyLicense(k ProductKey, data []byte) (*License, error) {
	l, body, sig, err := decodeLicense(data)
	if err != nil {
		return nil, err
	}
	if !k.Matches(l.SignedBy) {
		return nil, &Error{Kind: Untrusted}
	}
	if !l.SignedBy.verify(signedMessage(domainLicense, body), sig) {
		return nil, &Error{Kind: BadSignature}
	}
	return l, nil
}

// Verify checks everything about a license except time: its signature by
// the product key, the product and this computer's fingerprint (spec §6.2).
func Verify(k ProductKey, data []byte, productID [16]byte, fp [15]byte) (*License, error) {
	l, err := VerifyLicense(k, data)
	if err != nil {
		return nil, err
	}
	if l.ProductID != productID {
		return nil, &Error{Kind: WrongProduct}
	}
	if l.Fingerprint != fp {
		return nil, &Error{Kind: WrongDevice}
	}
	return l, nil
}

func clone(b []byte) []byte { return append([]byte(nil), b...) }

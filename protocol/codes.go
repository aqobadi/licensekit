package protocol

import (
	"crypto/sha256"
	"crypto/subtle"
)

// LicenseKey is the 96-bit secret of a license key (spec §5).
type LicenseKey [12]byte

// String returns the grouped 24-character license key.
func (k LicenseKey) String() string {
	b := appendCRC(append([]byte{FormatLicenseKey}, k[:]...))
	return Group(encode(b))
}

// Hash is the value the Manager stores and requests carry instead of the
// key itself.
func (k LicenseKey) Hash() [32]byte {
	return sha256.Sum256(append([]byte("ZURVAN/LICENSE-KEY/1\x00"), k[:]...))
}

// HashEqual compares two key hashes in constant time.
func HashEqual(a, b [32]byte) bool { return subtle.ConstantTimeCompare(a[:], b[:]) == 1 }

// ParseLicenseKey decodes a license key typed by a customer (spec §4–5).
// Anything else with a valid typo check, such as a renewal code from an
// older version, is UnsupportedFormat.
func ParseLicenseKey(input string) (LicenseKey, error) {
	b, err := decodeCode(input)
	if err != nil {
		return LicenseKey{}, err
	}
	if b[0] != FormatLicenseKey {
		return LicenseKey{}, &Error{Kind: UnsupportedFormat}
	}
	var k LicenseKey
	copy(k[:], b[1:13])
	return k, nil
}

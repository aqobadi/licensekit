package protocol

import (
	"crypto/ed25519"
	"errors"
)

// Format bytes of the messages apps send the Manager (spec §8).
const (
	FormatRequest byte = 0x5B
	FormatCheckIn byte = 0x5C
)

const (
	domainRequest = "ZURVAN/REQUEST/5\x00"
	domainCheckIn = "ZURVAN/CHECKIN/5\x00"
)

// DeviceSeedSize is the size of a device key seed (Ed25519).
const DeviceSeedSize = ed25519.SeedSize

// Device signatures are Ed25519 only (spec §8): they prove that a message
// comes from this installation now, and a later forgery gains nothing.

// Request asks the Manager for a license for this computer (spec §8.1). The
// app signs it with its device key and the server's challenge nonce.
type Request struct {
	ProductID   [16]byte
	Fingerprint [15]byte
	Source      byte
	DeviceKey   ed25519.PublicKey
	KeyHash     [32]byte // LicenseKey.Hash of the key the customer entered
	Nonce       [32]byte
	Created     int64 // Unix seconds on the device; informational only
}

func (q *Request) body() []byte {
	b := append([]byte{FormatRequest}, q.ProductID[:]...)
	b = append(append(append(b, q.Fingerprint[:]...), q.Source), q.DeviceKey...)
	b = append(append(b, q.KeyHash[:]...), q.Nonce[:]...)
	return put64(b, uint64(q.Created))
}

// Sign returns the signed request bytes.
func (q *Request) Sign(device ed25519.PrivateKey) ([]byte, error) {
	return deviceSign(device, q.DeviceKey, domainRequest, q.body())
}

// ParseRequest decodes a request and verifies the device signature.
func ParseRequest(data []byte) (*Request, error) {
	r := newReader(data)
	if r.u8() != FormatRequest {
		return nil, &Error{Kind: UnsupportedFormat}
	}
	q := &Request{}
	copy(q.ProductID[:], r.take(16))
	copy(q.Fingerprint[:], r.take(15))
	q.Source = r.u8()
	q.DeviceKey = ed25519.PublicKey(clone(r.take(ed25519.PublicKeySize)))
	copy(q.KeyHash[:], r.take(32))
	copy(q.Nonce[:], r.take(32))
	q.Created = int64(r.u64())
	n := len(data) - len(r.b)
	sig := r.take(ed25519.SignatureSize)
	if !r.done() || q.Source != SourceOS && q.Source != SourceApp {
		return nil, malformed()
	}
	if !ed25519.Verify(q.DeviceKey, signedMessage(domainRequest, data[:n]), sig) {
		return nil, &Error{Kind: BadSignature}
	}
	return q, nil
}

// CheckIn asks the Manager for this computer's current license (spec §8.2).
// Only the installation holding the license's device key can make one.
type CheckIn struct {
	ProductID   [16]byte
	Fingerprint [15]byte
	LicenseID   uint32
	DeviceKey   ed25519.PublicKey
	Nonce       [32]byte
}

func (m *CheckIn) body() []byte {
	b := append([]byte{FormatCheckIn}, m.ProductID[:]...)
	b = put24(append(b, m.Fingerprint[:]...), m.LicenseID)
	return append(append(b, m.DeviceKey...), m.Nonce[:]...)
}

// Sign returns the signed check-in bytes.
func (m *CheckIn) Sign(device ed25519.PrivateKey) ([]byte, error) {
	if m.LicenseID == 0 || m.LicenseID > MaxLicenseID {
		return nil, errors.New("protocol: invalid check-in")
	}
	return deviceSign(device, m.DeviceKey, domainCheckIn, m.body())
}

// ParseCheckIn decodes a check-in and verifies the device signature.
func ParseCheckIn(data []byte) (*CheckIn, error) {
	r := newReader(data)
	if r.u8() != FormatCheckIn {
		return nil, &Error{Kind: UnsupportedFormat}
	}
	m := &CheckIn{}
	copy(m.ProductID[:], r.take(16))
	copy(m.Fingerprint[:], r.take(15))
	m.LicenseID = r.u24()
	m.DeviceKey = ed25519.PublicKey(clone(r.take(ed25519.PublicKeySize)))
	copy(m.Nonce[:], r.take(32))
	n := len(data) - len(r.b)
	sig := r.take(ed25519.SignatureSize)
	if !r.done() || m.LicenseID == 0 {
		return nil, malformed()
	}
	if !ed25519.Verify(m.DeviceKey, signedMessage(domainCheckIn, data[:n]), sig) {
		return nil, &Error{Kind: BadSignature}
	}
	return m, nil
}

// deviceSign signs body with the device key after checking it matches pub.
func deviceSign(device ed25519.PrivateKey, pub ed25519.PublicKey, domain string, body []byte) ([]byte, error) {
	if len(device) != ed25519.PrivateKeySize || len(pub) != ed25519.PublicKeySize || !pub.Equal(device.Public()) {
		return nil, errors.New("protocol: device key mismatch")
	}
	return append(body, ed25519.Sign(device, signedMessage(domain, body))...), nil
}

// NewDeviceKey returns the device key with this seed (DeviceSeedSize bytes).
func NewDeviceKey(seed []byte) (ed25519.PrivateKey, error) {
	if len(seed) != DeviceSeedSize {
		return nil, errors.New("protocol: a device key seed is 32 bytes")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

package protocol

import (
	"crypto/ed25519"
	"errors"
)

// Format bytes of the messages between apps and the Manager (spec §8).
const (
	FormatRequest byte = 0x57
	FormatRelease byte = 0x58
	FormatReceipt byte = 0x59
	FormatCheckIn byte = 0x5A
)

const (
	domainRequest  = "ZURVAN/REQUEST/4\x00"
	domainRelease  = "ZURVAN/RELEASE/4\x00"
	domainCheckIn  = "ZURVAN/CHECKIN/4\x00"
	domainReleased = "ZURVAN/RELEASED/4\x00"
)

// DeviceSeedSize is the size of a device key seed (Ed25519).
const DeviceSeedSize = ed25519.SeedSize

// Device signatures are Ed25519 only (spec §8): they prove that a message
// comes from this installation now, and a later forgery gains nothing.

// Request asks the Manager for a license for this computer (spec §8.1). The
// app signs it with its device key. Online setup carries the server's
// challenge nonce; a request file carries a zero nonce.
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

// SeatMessage is a device-signed message about an installed license: a
// check-in (spec §8.2) or a release (§8.3). Only the installation holding
// the license's device key can make one.
type SeatMessage struct {
	Format      byte // FormatCheckIn or FormatRelease
	ProductID   [16]byte
	Fingerprint [15]byte
	LicenseID   uint32
	DeviceKey   ed25519.PublicKey
	Nonce       [32]byte
}

func seatDomain(format byte) (string, bool) {
	switch format {
	case FormatCheckIn:
		return domainCheckIn, true
	case FormatRelease:
		return domainRelease, true
	}
	return "", false
}

func (m *SeatMessage) body() []byte {
	b := append([]byte{m.Format}, m.ProductID[:]...)
	b = put24(append(b, m.Fingerprint[:]...), m.LicenseID)
	return append(append(b, m.DeviceKey...), m.Nonce[:]...)
}

// Sign returns the signed message bytes.
func (m *SeatMessage) Sign(device ed25519.PrivateKey) ([]byte, error) {
	domain, ok := seatDomain(m.Format)
	if !ok || m.LicenseID == 0 || m.LicenseID > MaxLicenseID {
		return nil, errors.New("protocol: invalid seat message")
	}
	return deviceSign(device, m.DeviceKey, domain, m.body())
}

// ParseCheckIn decodes a check-in and verifies the device signature.
func ParseCheckIn(data []byte) (*SeatMessage, error) { return parseSeatMessage(FormatCheckIn, data) }

// ParseRelease decodes a release and verifies the device signature.
func ParseRelease(data []byte) (*SeatMessage, error) { return parseSeatMessage(FormatRelease, data) }

func parseSeatMessage(format byte, data []byte) (*SeatMessage, error) {
	r := newReader(data)
	if r.u8() != format {
		return nil, &Error{Kind: UnsupportedFormat}
	}
	m := &SeatMessage{Format: format}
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
	domain, _ := seatDomain(format)
	if !ed25519.Verify(m.DeviceKey, signedMessage(domain, data[:n]), sig) {
		return nil, &Error{Kind: BadSignature}
	}
	return m, nil
}

func (m *SeatMessage) receiptMessage() []byte {
	b := append([]byte(domainReleased), m.ProductID[:]...)
	b = put24(append(b, m.Fingerprint[:]...), m.LicenseID)
	return append(b, m.Nonce[:]...)
}

// Receipt is the Manager's signed confirmation that it freed the seat of
// this release (spec §8.4).
func (m *SeatMessage) Receipt(key uint8, priv *PrivateKey) ([]byte, error) {
	if m.Format != FormatRelease || key == 0 || priv == nil {
		return nil, errors.New("protocol: a receipt answers a release")
	}
	sig, err := priv.sign(m.receiptMessage())
	if err != nil {
		return nil, err
	}
	return append([]byte{FormatReceipt, key}, sig...), nil
}

// CheckReceipt verifies a receipt for this release against the build's trust.
func (m *SeatMessage) CheckReceipt(t *Trust, receipt []byte) error {
	r := newReader(receipt)
	if r.u8() != FormatReceipt {
		return &Error{Kind: UnsupportedFormat}
	}
	key := r.u8()
	sig := r.take(SignatureSize)
	if !r.done() || m.Format != FormatRelease {
		return malformed()
	}
	pub, err := t.Key(key)
	if err != nil {
		return err
	}
	if !pub.verify(m.receiptMessage(), sig) {
		return &Error{Kind: BadSignature}
	}
	return nil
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

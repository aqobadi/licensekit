package protocol

import (
	"errors"
)

// FormatCert is the format byte of a signing-key certificate.
const FormatCert byte = 0x42

// MaxRoots is the most root keys a build trusts and a certificate carries.
const MaxRoots = 4

const domainCert = "ZURVAN/CERT/2\x00"

// Cert certifies a signing key: each root key in Sigs signed it (spec §6.1).
type Cert struct {
	KeyNumber  uint16 // 1..65535
	PublicKey  PublicKey
	CreatedDay uint16
	Sigs       []RootSig
}

// RootSig is one root's signature over a certificate. It carries the root's
// public key; a build trusts it only when the key's RootHash is in the build
// setting.
type RootSig struct {
	Root      uint8 // 1..255
	PublicKey PublicKey
	Sig       []byte
}

func (c *Cert) body() []byte {
	b := put16([]byte{FormatCert}, c.KeyNumber)
	b = append(b, c.PublicKey...)
	return put16(b, c.CreatedDay)
}

// Sign adds root's signature. Call it once per root.
func (c *Cert) Sign(root uint8, priv *PrivateKey) error {
	if root == 0 || priv == nil || len(c.PublicKey) != PublicKeySize || c.KeyNumber == 0 {
		return errors.New("protocol: invalid certificate or root key")
	}
	if len(c.Sigs) >= MaxRoots {
		return errors.New("protocol: too many certificate signatures")
	}
	for _, s := range c.Sigs {
		if s.Root == root {
			return errors.New("protocol: root already signed this certificate")
		}
	}
	sig, err := priv.sign(signedMessage(domainCert, c.body()))
	if err != nil {
		return err
	}
	c.Sigs = append(c.Sigs, RootSig{Root: root, PublicKey: priv.Public(), Sig: sig})
	return nil
}

// Marshal returns the certificate bytes.
func (c *Cert) Marshal() []byte {
	b := append(c.body(), byte(len(c.Sigs)))
	for _, s := range c.Sigs {
		b = append(append(append(b, s.Root), s.PublicKey...), s.Sig...)
	}
	return b
}

// ParseCert decodes a certificate. It does not check the signatures; see
// Trust.CheckCert.
func ParseCert(data []byte) (*Cert, error) {
	r := newReader(data)
	if r.u8() != FormatCert {
		return nil, &Error{Kind: UnsupportedFormat}
	}
	c := &Cert{KeyNumber: r.u16(), PublicKey: PublicKey(clone(r.take(PublicKeySize))), CreatedDay: r.u16()}
	n := int(r.u8())
	if n < 1 || n > MaxRoots {
		return nil, malformed()
	}
	seen := map[uint8]bool{}
	for range n {
		s := RootSig{Root: r.u8(), PublicKey: PublicKey(clone(r.take(PublicKeySize))), Sig: clone(r.take(SignatureSize))}
		if s.Root == 0 || seen[s.Root] {
			return nil, malformed()
		}
		seen[s.Root] = true
		c.Sigs = append(c.Sigs, s)
	}
	if !r.done() || c.KeyNumber == 0 {
		return nil, malformed()
	}
	return c, nil
}

func clone(b []byte) []byte { return append([]byte(nil), b...) }

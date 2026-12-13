package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
)

// Every key in the protocol is a hybrid of an Ed25519 key and an ML-DSA-65
// key (FIPS 204), and every signature is made with both (spec §1.1). A
// signature verifies only when both halves verify, so forging one needs a
// quantum computer to break Ed25519 and a break of ML-DSA.
const (
	// PublicKeySize is the size of a hybrid public key: Ed25519 ‖ ML-DSA-65.
	PublicKeySize = ed25519.PublicKeySize + mldsa.MLDSA65PublicKeySize
	// SeedSize is the size of a hybrid private key seed: Ed25519 seed ‖ ML-DSA-65 seed.
	SeedSize = ed25519.SeedSize + mldsa.PrivateKeySize
	// SignatureSize is the size of a hybrid signature: Ed25519 ‖ ML-DSA-65.
	SignatureSize = ed25519.SignatureSize + mldsa.MLDSA65SignatureSize
)

// mldsaContext is the ML-DSA context string of every hybrid signature. It
// binds the ML-DSA half to this protocol.
const mldsaContext = "ZURVAN/HYBRID/1"

var mldsaOpts = &mldsa.Options{Context: mldsaContext}

// PublicKey is an encoded hybrid public key of PublicKeySize bytes.
type PublicKey []byte

// Equal reports whether p and q are the same key.
func (p PublicKey) Equal(q PublicKey) bool { return bytes.Equal(p, q) }

// verify reports whether sig is a valid hybrid signature of msg by p: the
// Ed25519 half and the ML-DSA-65 half must both verify.
func (p PublicKey) verify(msg, sig []byte) bool {
	if len(p) != PublicKeySize || len(sig) != SignatureSize {
		return false
	}
	ml, err := mldsa.NewPublicKey(mldsa.MLDSA65(), p[ed25519.PublicKeySize:])
	if err != nil {
		return false
	}
	edOK := ed25519.Verify(ed25519.PublicKey(p[:ed25519.PublicKeySize]), msg, sig[:ed25519.SignatureSize])
	mlOK := mldsa.Verify(ml, msg, sig[ed25519.SignatureSize:], mldsaOpts) == nil
	return edOK && mlOK
}

// PrivateKey is a hybrid private key.
type PrivateKey struct {
	ed  ed25519.PrivateKey
	ml  *mldsa.PrivateKey
	pub PublicKey
	// deterministic makes ML-DSA signatures reproducible; only the spec
	// test vectors set it. Real keys use FIPS 204 hedged signing.
	deterministic bool
}

// GenerateKey returns a new random hybrid private key.
func GenerateKey() (*PrivateKey, error) {
	seed := make([]byte, SeedSize)
	rand.Read(seed)
	return NewPrivateKey(seed)
}

// NewPrivateKey returns the hybrid private key with this seed (SeedSize
// bytes: the Ed25519 seed, then the ML-DSA-65 seed).
func NewPrivateKey(seed []byte) (*PrivateKey, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("protocol: a private key seed is %d bytes", SeedSize)
	}
	if err := CryptoAvailable(); err != nil {
		return nil, err
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[ed25519.SeedSize:])
	if err != nil {
		return nil, fmt.Errorf("protocol: ML-DSA key: %w", err)
	}
	ed := ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize])
	pub := append(append(PublicKey{}, ed.Public().(ed25519.PublicKey)...), ml.PublicKey().Bytes()...)
	return &PrivateKey{ed: ed, ml: ml, pub: pub}, nil
}

// Seed returns the key's seed. Keep it secret.
func (k *PrivateKey) Seed() []byte {
	return append(append([]byte{}, k.ed.Seed()...), k.ml.Bytes()...)
}

// Public returns the key's public half.
func (k *PrivateKey) Public() PublicKey { return append(PublicKey{}, k.pub...) }

// sign returns the hybrid signature of msg.
func (k *PrivateKey) sign(msg []byte) ([]byte, error) {
	if k == nil || k.ml == nil {
		return nil, errors.New("protocol: no private key")
	}
	var ml []byte
	var err error
	if k.deterministic {
		ml, err = k.ml.SignDeterministic(msg, mldsaOpts)
	} else {
		ml, err = k.ml.Sign(nil, msg, mldsaOpts)
	}
	if err != nil {
		return nil, fmt.Errorf("protocol: ML-DSA signature: %w", err)
	}
	return append(ed25519.Sign(k.ed, msg), ml...), nil
}

// ErrNoMLDSA reports a Go build whose cryptography has no ML-DSA, such as
// the frozen FIPS 140-3 module v1.0.0 (GOFIPS140=v1.0.0). Nothing can be
// verified in such a build.
var ErrNoMLDSA = errors.New("this build's Go cryptography has no ML-DSA (FIPS 140-3 module v1.0.0?); " +
	"build with Go's default cryptography or FIPS module v1.26.0 or later")

// mldsaProbe reports whether ML-DSA works in this build; tests replace it.
var mldsaProbe = func() error {
	_, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, mldsa.PrivateKeySize))
	return err
}

var cryptoCheck = newCryptoCheck()

func newCryptoCheck() func() error {
	return sync.OnceValue(func() error {
		if mldsaProbe() != nil {
			return ErrNoMLDSA
		}
		return nil
	})
}

// CryptoAvailable returns ErrNoMLDSA when this build cannot use ML-DSA.
func CryptoAvailable() error { return cryptoCheck() }

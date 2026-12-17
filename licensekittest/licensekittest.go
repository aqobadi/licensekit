// Package licensekittest is a throwaway Zurvan App Manager for an
// application's tests: a product key, license keys and an activation server
// (activation, moves, check-in), so tests need no real keys and no network.
//
//	iss := licensekittest.New(t, "moro-ai")
//	lic := iss.Open(t, licensekit.Config{})   // a new installation
//	err := lic.Activate(t.Context(), iss.NewKey(licensekittest.Terms{}))
//
// It works only inside `go test`.
package licensekittest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/aqobadi/licensekit"
	"github.com/aqobadi/licensekit/protocol"
)

// Terms describe a license the Issuer sells.
type Terms struct {
	Expires  time.Time // last valid day; zero means perpetual
	Features []string
}

// Issuer issues licenses for one product, like a Zurvan App Manager.
type Issuer struct {
	Product   string
	Key       string           // the product key, as on a product page
	ServerURL string           // the activation server, running until the test ends
	Now       func() time.Time // defaults to time.Now

	productID [16]byte
	signing   *protocol.PrivateKey

	mu       sync.Mutex
	keys     map[[32]byte]*sold
	nonces   map[[32]byte]bool
	nextID   uint32
	installs int
}

type sold struct {
	id       uint32
	terms    Terms
	seat     *seat
	ended    []*seat // computers the license moved away from
	moved    bool    // licensekittest allows one move per license
	canceled bool
}

type seat struct {
	fingerprint [15]byte
	source      byte
	devices     []ed25519.PublicKey // every installation on this computer (OS users, reinstalls)
}

func (st *seat) has(device ed25519.PublicKey) bool {
	return slices.ContainsFunc(st.devices, func(d ed25519.PublicKey) bool { return d.Equal(device) })
}

// New returns an Issuer for a product slug (such as "moro-ai") with a fresh
// product key, and starts its activation server until the test ends.
func New(t testing.TB, product string) *Issuer {
	t.Helper()
	if !testing.Testing() {
		panic("licensekittest is only for tests")
	}
	pid, err := protocol.ProductID(product)
	if err != nil {
		t.Fatal(err)
	}
	signing, err := protocol.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	i := &Issuer{Product: product, Key: protocol.KeyOf(signing.Public()).String(), Now: time.Now, productID: pid,
		signing: signing, keys: map[[32]byte]*sold{}, nonces: map[[32]byte]bool{}, nextID: 0x10000}
	srv := httptest.NewServer(i.handler())
	t.Cleanup(srv.Close)
	i.ServerURL = srv.URL
	return i
}

// Config returns the configuration of a new installation: this product, its
// key and server, a temporary state directory and a device ID of its own.
func (i *Issuer) Config(t testing.TB) licensekit.Config {
	t.Helper()
	i.mu.Lock()
	i.installs++
	n := i.installs
	i.mu.Unlock()
	return licensekit.Config{Product: i.Product, Key: i.Key, ServerURL: i.ServerURL, StateDir: t.TempDir(),
		DeviceID: fmt.Sprintf("licensekittest-device-%d", n)}
}

// Open opens an installation and closes it when the test ends. Fields of c
// that are empty come from Config.
func (i *Issuer) Open(t testing.TB, c licensekit.Config) *licensekit.License {
	t.Helper()
	d := i.Config(t)
	if c.Product == "" {
		c.Product = d.Product
	}
	if c.Key == "" {
		c.Key = d.Key
	}
	if c.ServerURL == "" {
		c.ServerURL = d.ServerURL
	}
	if c.StateDir == "" {
		c.StateDir = d.StateDir
	}
	if c.DeviceID == "" {
		c.DeviceID = d.DeviceID
	}
	l, err := licensekit.Open(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	return l
}

// Renew changes when the license of key expires, as staff renewing it
// would. Computers pick it up at their next check-in.
func (i *Issuer) Renew(licenseKey string, expires time.Time) error {
	s, err := i.sold(licenseKey)
	if err == nil {
		i.mu.Lock()
		s.terms.Expires = expires
		i.mu.Unlock()
	}
	return err
}

// Cancel cancels the license of key: it can't be set up or renewed again,
// and computers learn it at their next check-in.
func (i *Issuer) Cancel(licenseKey string) error {
	s, err := i.sold(licenseKey)
	if err == nil {
		i.mu.Lock()
		s.canceled = true
		i.mu.Unlock()
	}
	return err
}

func (i *Issuer) sold(licenseKey string) (*sold, error) {
	k, err := protocol.ParseLicenseKey(licenseKey)
	if err != nil {
		return nil, err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	s := i.keys[k.Hash()]
	if s == nil {
		return nil, errors.New("licensekittest: unknown license key")
	}
	return s, nil
}

// NewKey sells a license and returns its license key.
func (i *Issuer) NewKey(terms Terms) string {
	i.mu.Lock()
	defer i.mu.Unlock()
	var k protocol.LicenseKey
	rand.Read(k[:])
	i.nextID++
	i.keys[k.Hash()] = &sold{id: i.nextID, terms: terms}
	return k.String()
}

// setup assigns the key's seat to the requesting computer and signs its
// license. It returns an API error code on failure.
func (i *Issuer) setup(q *protocol.Request, move bool) ([]byte, string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	s := i.keys[q.KeyHash]
	if s == nil || q.ProductID != i.productID {
		return nil, protocol.ErrInvalidKey
	}
	if s.canceled {
		return nil, protocol.ErrCanceled
	}
	if !s.terms.Expires.IsZero() && protocol.DayOf(s.terms.Expires) < protocol.DayOf(i.Now()) {
		return nil, protocol.ErrExpired
	}
	if s.seat != nil && s.seat.fingerprint != q.Fingerprint {
		switch {
		case !move:
			return nil, protocol.ErrInUse
		case s.moved:
			return nil, protocol.ErrMovesExhausted
		}
		s.moved = true
		s.ended = append(s.ended, s.seat)
		s.seat = nil
	}
	if s.seat == nil {
		s.seat = &seat{fingerprint: q.Fingerprint}
	}
	s.seat.source = q.Source
	if !s.seat.has(q.DeviceKey) {
		s.seat.devices = append(s.seat.devices, q.DeviceKey)
	}
	return i.sign(s, q.DeviceKey)
}

// sign signs the license of a sold key for its current seat. Callers hold i.mu.
func (i *Issuer) sign(s *sold, device ed25519.PublicKey) ([]byte, string) {
	features := append([]string(nil), s.terms.Features...)
	sort.Strings(features)
	l := &protocol.License{ProductID: i.productID, Fingerprint: s.seat.fingerprint, Source: s.seat.source, DeviceKey: device,
		ID: s.id, IssuedDay: uint16(protocol.DayOf(i.Now())), Entitlements: features}
	if !s.terms.Expires.IsZero() {
		l.ExpiryDay = uint16(protocol.DayOf(s.terms.Expires))
		l.IssuedDay = min(l.IssuedDay, l.ExpiryDay) // an expired license stays expired
	}
	data, err := l.Sign(i.signing)
	if err != nil {
		return nil, protocol.ErrUnavailable
	}
	return data, ""
}

// checkIn answers a check-in with the seat's current license.
func (i *Issuer) checkIn(m *protocol.CheckIn) ([]byte, string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	for _, s := range i.keys {
		if s.id != m.LicenseID || m.ProductID != i.productID {
			continue
		}
		if s.seat != nil && s.seat.fingerprint == m.Fingerprint && s.seat.has(m.DeviceKey) {
			if s.canceled {
				return nil, protocol.ErrCanceled
			}
			return i.sign(s, m.DeviceKey)
		}
		for _, e := range s.ended {
			if e.fingerprint == m.Fingerprint && e.has(m.DeviceKey) {
				return nil, protocol.ErrMoved
			}
		}
	}
	return nil, protocol.ErrNotSetUp
}

// handler serves the activation API.
func (i *Issuer) handler() http.Handler {
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}
	fail := func(w http.ResponseWriter, code string) {
		reply(w, http.StatusBadRequest, protocol.APIError{Code: code, Message: code})
	}
	useNonce := func(n [32]byte) bool {
		i.mu.Lock()
		defer i.mu.Unlock()
		ok := i.nonces[n]
		delete(i.nonces, n)
		return ok
	}
	mux.HandleFunc("POST "+protocol.PathChallenge, func(w http.ResponseWriter, r *http.Request) {
		var n [32]byte
		rand.Read(n[:])
		i.mu.Lock()
		i.nonces[n] = true
		i.mu.Unlock()
		reply(w, http.StatusOK, protocol.ChallengeResponse{Nonce: n[:]})
	})
	mux.HandleFunc("POST "+protocol.PathSetup, func(w http.ResponseWriter, r *http.Request) {
		var in protocol.SetupRequest
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			fail(w, protocol.ErrBadRequest)
			return
		}
		q, err := protocol.ParseRequest(in.Request)
		key, kerr := protocol.ParseLicenseKey(in.LicenseKey)
		switch {
		case err != nil || kerr != nil || key.Hash() != q.KeyHash:
			fail(w, protocol.ErrInvalidKey)
			return
		case !useNonce(q.Nonce):
			fail(w, protocol.ErrChallenge)
			return
		}
		lic, code := i.setup(q, in.Move)
		if code != "" {
			fail(w, code)
			return
		}
		reply(w, http.StatusOK, protocol.SetupResponse{License: lic})
	})
	mux.HandleFunc("POST "+protocol.PathCheckIn, func(w http.ResponseWriter, r *http.Request) {
		var in protocol.CheckInRequest
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			fail(w, protocol.ErrBadRequest)
			return
		}
		m, err := protocol.ParseCheckIn(in.CheckIn)
		if err != nil || !useNonce(m.Nonce) {
			fail(w, protocol.ErrChallenge)
			return
		}
		lic, code := i.checkIn(m)
		if code != "" {
			fail(w, code)
			return
		}
		reply(w, http.StatusOK, protocol.CheckInResponse{License: lic})
	})
	return mux
}

// SeatHolder reports the fingerprint hash of the computer a key is set up
// on, or "" if none (for assertions in tests).
func (i *Issuer) SeatHolder(licenseKey string) string {
	k, err := protocol.ParseLicenseKey(licenseKey)
	if err != nil {
		return ""
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if s := i.keys[k.Hash()]; s != nil && s.seat != nil {
		h := sha256.Sum256(s.seat.fingerprint[:])
		return protocol.Base32(h[:5])
	}
	return ""
}

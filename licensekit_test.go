package licensekit_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aqobadi/licensekit"
	"github.com/aqobadi/licensekit/licensekittest"
	"github.com/aqobadi/licensekit/protocol"
)

const product = "example-app"

// clock is a controllable time source shared by the issuer and the app.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) set(t time.Time)     { c.mu.Lock(); defer c.mu.Unlock(); c.t = t }
func (c *clock) add(d time.Duration) { c.set(c.now().Add(d)) }
func day(s string) time.Time         { t, _ := time.Parse("2006-01-02", s); return t }
func newClock() *clock               { return &clock{t: time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)} }
func kind(err error) licensekit.Kind {
	if e, ok := errors.AsType[*licensekit.Error](err); ok {
		return e.Kind
	}
	return 0
}

type harness struct {
	t   *testing.T
	iss *licensekittest.Issuer
	clk *clock
	ctx context.Context
}

func newHarness(t *testing.T) *harness {
	h := &harness{t: t, iss: licensekittest.New(t, product), clk: newClock(), ctx: t.Context()}
	h.iss.Now = h.clk.now
	return h
}

// open opens an installation with the harness clock and no background
// check-in: the state in dir on the computer named device.
func (h *harness) open(dir, device string) *licensekit.License {
	h.t.Helper()
	c := h.iss.Config(h.t)
	c.StateDir, c.DeviceID = dir, device
	l, err := licensekit.OpenAt(c, h.clk.now)
	if err != nil {
		h.t.Fatal(err)
	}
	return l
}

// activate sells a license and activates l with it.
func (h *harness) activate(l *licensekit.License, terms licensekittest.Terms) string {
	h.t.Helper()
	key := h.iss.NewKey(terms)
	if err := l.Activate(h.ctx, key); err != nil {
		h.t.Fatal(err)
	}
	return key
}

func TestActivateExpireRenewRestart(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	l := h.open(dir, "device-one-0001")
	if s := l.Status(); s.State != licensekit.NotActivated || s.Message == "" || s.LicenseID != "" {
		t.Fatalf("%+v", s)
	}
	key := h.iss.NewKey(licensekittest.Terms{Expires: day("2027-11-24"), Features: []string{"sync", "export"}})
	if err := l.Activate(h.ctx, " "+strings.ToLower(key)+"\n"); err != nil {
		t.Fatal(err)
	}
	s := l.Status()
	if s.State != licensekit.Active || s.Expires != day("2027-11-24") || s.DaysLeft != 364 ||
		strings.Join(s.Entitlements, ",") != "export,sync" || len(s.LicenseID) != 5 || s.CheckedIn.IsZero() {
		t.Fatalf("%+v", s)
	}
	if !l.Has("export") || l.Has("reports") {
		t.Fatal("Has")
	}
	// Activating the same computer again is harmless.
	if err := l.Activate(h.ctx, key); err != nil {
		t.Fatal(err)
	}
	// It survives a restart, offline.
	if r := h.open(dir, "device-one-0001"); r.Status().State != licensekit.Active {
		t.Fatal("not active after restart")
	}
	// It expires after its last day.
	h.clk.set(day("2027-11-25").Add(time.Hour))
	if s := l.Status(); s.State != licensekit.Expired || l.Has("export") || len(s.Entitlements) != 0 || !strings.Contains(s.Message, "renew") {
		t.Fatalf("%+v", s)
	}
	// Staff renew; the next check-in brings it back, and it survives a restart.
	h.iss.Renew(key, day("2028-11-24"))
	if err := l.CheckIn(h.ctx); err != nil {
		t.Fatal(err)
	}
	if s := h.open(dir, "device-one-0001").Status(); s.State != licensekit.Active || s.Expires != day("2028-11-24") {
		t.Fatalf("%+v", s)
	}
}

func TestKeyErrors(t *testing.T) {
	h := newHarness(t)
	l := h.open(t.TempDir(), "device-one-0001")
	cases := map[string]licensekit.Kind{
		"":                              licensekit.Empty,
		"7K2P-QX9D":                     licensekit.Incomplete,
		"7K2P-QX9D-4HTM-B8YC-2NFA-R3WU": licensekit.BadCharacter,
		"481D-H145-4JQW-E5FZ-Z5RC-YSQJ": licensekit.UnsupportedFormat, // a v4 renewal code
		"-----BEGIN ZURVAN LICENSE-----\n!!\n-----END ZURVAN LICENSE-----": licensekit.BadCharacter,
	}
	for in, want := range cases {
		if err := l.Activate(h.ctx, in); kind(err) != want {
			t.Errorf("%q: got %v, want %v", in, err, want)
		}
	}
	// A typo is located.
	key := h.iss.NewKey(licensekittest.Terms{Expires: day("2027-01-01")})
	bad := []byte(key)
	bad[1] = map[bool]byte{true: 'A', false: 'B'}[bad[1] != 'A']
	var e *licensekit.Error
	if err := l.Activate(h.ctx, string(bad)); !errors.As(err, &e) || e.Kind != licensekit.Typo || !strings.Contains(e.Message, "group 1") || e.Group != 1 {
		t.Fatalf("typo: %v", err)
	}
	// Server answers.
	other := licensekittest.New(t, "other-app")
	if err := l.Activate(h.ctx, other.NewKey(licensekittest.Terms{})); kind(err) != licensekit.KeyNotValid {
		t.Fatalf("key of another product: %v", err)
	}
	canceled := h.iss.NewKey(licensekittest.Terms{})
	h.iss.Cancel(canceled)
	if err := l.Activate(h.ctx, canceled); kind(err) != licensekit.LicenseCanceled {
		t.Fatalf("canceled: %v", err)
	}
	if err := l.Activate(h.ctx, h.iss.NewKey(licensekittest.Terms{Expires: day("2026-01-01")})); kind(err) != licensekit.LicenseExpired {
		t.Fatalf("expired: %v", err)
	}
	if l.Status().State != licensekit.NotActivated {
		t.Fatal("a failed activation changed the state")
	}
}

// The product key in Config is the only trust: a license signed by any
// other key is refused, from the server or from disk.
func TestProductKeyIsTheTrust(t *testing.T) {
	h := newHarness(t)
	rogue := licensekittest.New(t, product) // same product, another key
	rogue.Now = h.clk.now
	// An app that names the real key, pointed at the rogue server.
	c := h.iss.Config(t)
	c.ServerURL = rogue.ServerURL
	l, err := licensekit.OpenAt(c, h.clk.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Activate(h.ctx, rogue.NewKey(licensekittest.Terms{})); kind(err) != licensekit.InvalidLicense {
		t.Fatalf("rogue server: %v", err)
	}
	if l.Status().State != licensekit.NotActivated {
		t.Fatal("rogue license saved")
	}
	// A rogue license file copied into the state directory.
	rogueApp := rogue.Open(t, licensekit.Config{StateDir: c.StateDir, DeviceID: c.DeviceID})
	if err := rogueApp.Activate(h.ctx, rogue.NewKey(licensekittest.Terms{})); err != nil {
		t.Fatal(err)
	}
	if s := l.Status(); s.State != licensekit.Invalid || l.Has("export") {
		t.Fatalf("rogue license on disk: %+v", s)
	}
}

func TestCopiedStateAndClock(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	l := h.open(dir, "device-one-0001")
	h.activate(l, licensekittest.Terms{Expires: day("2027-11-24")})
	// The same files on another computer.
	if s := h.open(dir, "device-two-0002").Status(); s.State != licensekit.WrongDevice {
		t.Fatalf("%+v", s)
	}
	// A clock set back more than 48 hours, or before the license was issued.
	h.clk.add(10 * 24 * time.Hour)
	l.Status()
	h.clk.add(-3 * 24 * time.Hour)
	if s := l.Status(); s.State != licensekit.ClockProblem {
		t.Fatalf("%+v", s)
	}
	h.clk.add(2 * 24 * time.Hour)
	if s := l.Status(); s.State != licensekit.Active {
		t.Fatalf("%+v", s)
	}
	fresh := t.TempDir()
	h.activate(h.open(fresh, "device-three-03"), licensekittest.Terms{Expires: day("2027-11-24")})
	os.Remove(filepath.Join(fresh, licensekit.ClockFile))
	h.clk.set(day("2026-01-01"))
	if s := h.open(fresh, "device-three-03").Status(); s.State != licensekit.ClockProblem {
		t.Fatalf("clock before issue: %+v", s)
	}
}

func TestUnreachableServer(t *testing.T) {
	h := newHarness(t)
	c := h.iss.Config(t)
	c.ServerURL = "http://127.0.0.1:1"
	l, err := licensekit.OpenAt(c, h.clk.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Activate(h.ctx, h.iss.NewKey(licensekittest.Terms{})); kind(err) != licensekit.Offline {
		t.Fatalf("unreachable: %v", err)
	}
	// Check-in with nothing activated does nothing.
	if err := l.CheckIn(h.ctx); err != nil {
		t.Fatalf("check-in before activation: %v", err)
	}
}

func TestReadOnlyStateDir(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("POSIX permissions as non-root only")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	h := newHarness(t)
	dir := t.TempDir()
	h.activate(h.open(dir, "device-one-0001"), licensekittest.Terms{Expires: day("2026-12-24")})
	os.Chmod(dir, 0o500)
	defer os.Chmod(dir, 0o700)
	r := h.open(dir, "device-one-0001")
	if r.Status().State != licensekit.Active {
		t.Fatal("read-only state not honored")
	}
	if err := r.Activate(h.ctx, h.iss.NewKey(licensekittest.Terms{})); kind(err) != licensekit.StorageFailed {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o500 {
		t.Fatal("SDK changed an existing directory's mode")
	}
	// The clock high-water persists per user even though the directory is read-only.
	h.clk.add(60 * 24 * time.Hour)
	if s := h.open(dir, "device-one-0001").Status(); s.State != licensekit.Expired {
		t.Fatalf("%+v", s)
	}
	h.clk.add(-55 * 24 * time.Hour)
	if s := h.open(dir, "device-one-0001").Status(); s.State != licensekit.ClockProblem {
		t.Fatalf("rollback after restart not detected: %+v", s)
	}
}

func TestConcurrencyAndOtherProcesses(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	a := h.open(dir, "device-one-0001")
	b := h.open(dir, "device-one-0001") // a second process on the same files
	os.WriteFile(filepath.Join(dir, ".license.tmp-123"), []byte("garbage"), 0o600)
	key := h.activate(a, licensekittest.Terms{Expires: day("2027-01-01"), Features: []string{"export"}})
	if !b.Has("export") {
		t.Fatal("a license installed by another process was not picked up")
	}
	h.iss.Renew(key, day("2028-01-01"))
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := a.CheckIn(h.ctx); err != nil {
				t.Error(err)
			}
			a.Status()
			b.Has("export")
		})
	}
	wg.Wait()
	if s := b.Status(); s.Expires != day("2028-01-01") {
		t.Fatalf("%+v", s)
	}
}

func TestSpecialStateFilesRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no FIFOs")
	}
	h := newHarness(t)
	dir := t.TempDir()
	if err := licensekit.Mkfifo(filepath.Join(dir, licensekit.LicenseFile)); err != nil {
		t.Skip(err)
	}
	os.Symlink("/dev/zero", filepath.Join(dir, licensekit.ClockFile))
	done := make(chan licensekit.State, 1)
	go func() { done <- h.open(dir, "device-one-0001").Status().State }()
	select {
	case st := <-done:
		if st != licensekit.NotActivated {
			t.Fatal(st)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Open blocked on a FIFO")
	}
}

// Nothing a customer types activates without a key the server sold.
func FuzzActivate(f *testing.F) {
	f.Add("7K2P-QX9D-4HTM-B8YC-2NFA-R3WD")
	f.Add("-----BEGIN ZURVAN LICENSE-----\nMQ==\n-----END ZURVAN LICENSE-----")
	iss := licensekittest.New(f, product)
	l := iss.Open(f, licensekit.Config{})
	f.Fuzz(func(t *testing.T, in string) {
		if err := l.Activate(t.Context(), in); err == nil {
			t.Fatalf("accepted %q", in)
		}
	})
}

// A device key file that holds no Ed25519 seed (such as LicenseKit v0.6's
// hybrid seed) is replaced at activation; a lost device key stops renewals
// but not the license.
func TestDeviceKeyFile(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	keyFile := filepath.Join(dir, licensekit.DeviceKeyFile)
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("ab", 64)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := h.open(dir, "device-one-0001")
	h.activate(l, licensekittest.Terms{Expires: day("2027-11-25")})
	seed, _ := os.ReadFile(keyFile)
	if got := len(strings.TrimSpace(string(seed))); got != 64 {
		t.Fatalf("device key file holds %d hex digits, want 64", got)
	}
	if lf, _ := os.ReadFile(filepath.Join(dir, licensekit.LicenseFile)); len(lf) > 8<<10 || !strings.Contains(string(lf), "BEGIN ZURVAN LICENSE") {
		t.Fatalf("license file is %d bytes", len(lf))
	}
	os.Remove(keyFile)
	r := h.open(dir, "device-one-0001")
	if err := r.CheckIn(h.ctx); kind(err) != licensekit.StorageFailed {
		t.Fatalf("check-in without the device key: %v", err)
	}
	if r.Status().State != licensekit.Active {
		t.Fatal("license lost with the device key")
	}
}

// Move here: a key in use elsewhere moves once; the old computer learns it
// at check-in and keeps working until its end date.
func TestMoveHere(t *testing.T) {
	h := newHarness(t)
	dirA := t.TempDir()
	a := h.open(dirA, "computer-a-0001")
	b := h.open(t.TempDir(), "computer-b-0002")
	c := h.open(t.TempDir(), "computer-c-0003")
	key := h.activate(a, licensekittest.Terms{Expires: day("2027-11-24")})
	if err := b.Activate(h.ctx, key); kind(err) != licensekit.KeyInUse {
		t.Fatalf("in use: %v", err)
	}
	if err := b.MoveHere(h.ctx, key); err != nil {
		t.Fatal(err)
	}
	if s := b.Status(); s.State != licensekit.Active || s.Moved || s.CheckedIn.IsZero() {
		t.Fatalf("B: %+v", s)
	}
	if err := a.CheckIn(h.ctx); err != nil {
		t.Fatal(err)
	}
	if s := a.Status(); s.State != licensekit.Active || !s.Moved {
		t.Fatalf("A after the move: %+v", s)
	}
	// The result survives a restart.
	if s := h.open(dirA, "computer-a-0001").Status(); !s.Moved {
		t.Fatalf("A reopened: %+v", s)
	}
	if err := c.MoveHere(h.ctx, key); kind(err) != licensekit.MovesExhausted {
		t.Fatalf("second move: %v", err)
	}
	// Renewals reach only the computer that holds the license.
	h.iss.Renew(key, day("2028-11-24"))
	if err := a.CheckIn(h.ctx); err != nil || a.Status().Expires.Equal(day("2028-11-24")) {
		t.Fatalf("A renewed after moving: %v %+v", err, a.Status())
	}
	if err := b.CheckIn(h.ctx); err != nil || !b.Status().Expires.Equal(day("2028-11-24")) {
		t.Fatalf("B not renewed: %v %+v", err, b.Status())
	}
}

// Check-in brings renewals, never shortens a license, and reports
// cancellation.
func TestCheckIn(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	l := h.open(dir, "computer-a-0001")
	key := h.activate(l, licensekittest.Terms{Expires: day("2027-11-24"), Features: []string{"export"}})
	// Nothing changed: the same license, recorded as checked in.
	h.clk.add(time.Hour)
	if err := l.CheckIn(h.ctx); err != nil {
		t.Fatal(err)
	}
	if s := l.Status(); !s.CheckedIn.Equal(h.clk.now()) || !s.Expires.Equal(day("2027-11-24")) {
		t.Fatalf("%+v", s)
	}
	// Staff renew: the next check-in brings the new end date.
	h.iss.Renew(key, day("2028-11-24"))
	if err := l.CheckIn(h.ctx); err != nil || !l.Status().Expires.Equal(day("2028-11-24")) {
		t.Fatalf("renewal: %v %+v", err, l.Status())
	}
	// Staff shorten it by mistake: the computer keeps the later date.
	h.iss.Renew(key, day("2027-12-31"))
	if err := l.CheckIn(h.ctx); err != nil || !l.Status().Expires.Equal(day("2028-11-24")) {
		t.Fatalf("check-in shortened the license: %v %+v", err, l.Status())
	}
	// Canceled: reported, still working until its end, and remembered after a restart.
	h.iss.Cancel(key)
	if err := l.CheckIn(h.ctx); err != nil {
		t.Fatal(err)
	}
	if s := h.open(dir, "computer-a-0001").Status(); s.State != licensekit.Active || !s.Canceled || !l.Has("export") {
		t.Fatalf("canceled: %+v", s)
	}
}

// Open checks in by itself shortly after start, unless the last check-in
// is recent.
func TestBackgroundCheckIn(t *testing.T) {
	defer licensekit.SetCheckInTiming(10*time.Millisecond, time.Hour, time.Hour)()
	iss := licensekittest.New(t, product)
	c := iss.Config(t)
	key := iss.NewKey(licensekittest.Terms{Expires: time.Now().AddDate(1, 0, 0)})
	// Activate without a background check-in of its own, so only the
	// instances below can check in.
	first, err := licensekit.OpenAt(c, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Activate(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	iss.Renew(key, time.Now().AddDate(2, 0, 0))
	waitDays := func(l *licensekit.License, want func(int) bool) bool {
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if want(l.Status().DaysLeft) {
				return true
			}
		}
		return false
	}
	// Activation counts as a check-in: a restart within the day doesn't call.
	if l := iss.Open(t, c); waitDays(l, func(d int) bool { return d > 400 }) {
		t.Fatal("checked in again right after activation")
	}
	// Without a recent check-in, Open picks up the renewal by itself.
	os.Remove(filepath.Join(c.StateDir, licensekit.CheckInFile))
	if l := iss.Open(t, c); !waitDays(l, func(d int) bool { return d > 400 }) {
		t.Fatalf("no background check-in: %+v", l.Status())
	}
}

// gate forwards the activation API to backend, holding each check-in until
// release is closed. With moved set, the held check-in answers "moved".
type gate struct {
	backend  string
	held     chan struct{} // closed when a check-in is waiting
	release  chan struct{}
	moved    bool
	heldOnce sync.Once
}

func (g *gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == protocol.PathCheckIn {
		g.heldOnce.Do(func() { close(g.held) })
		<-g.release
		if g.moved {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(protocol.APIError{Code: protocol.ErrMoved})
			return
		}
	}
	resp, err := http.Post(g.backend+r.URL.Path, "application/json", r.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

// A check-in answer for the license that was installed when it left never
// replaces, or marks as moved, a license activated while it was on its way.
func TestCheckInDuringActivation(t *testing.T) {
	for _, moved := range []bool{false, true} {
		h := newHarness(t)
		g := &gate{backend: h.iss.ServerURL, held: make(chan struct{}), release: make(chan struct{}), moved: moved}
		srv := httptest.NewServer(g)
		defer srv.Close()
		c := h.iss.Config(t)
		c.ServerURL = srv.URL
		l, err := licensekit.OpenAt(c, h.clk.now)
		if err != nil {
			t.Fatal(err)
		}
		a := h.iss.NewKey(licensekittest.Terms{Expires: day("2027-11-24")})
		if err := l.Activate(h.ctx, a); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- l.CheckIn(h.ctx) }() // a check-in for license A, held at the server
		<-g.held
		b := h.iss.NewKey(licensekittest.Terms{Expires: day("2028-11-24"), Features: []string{"export"}})
		if err := l.Activate(h.ctx, b); err != nil {
			t.Fatal(err)
		}
		want := l.Status().LicenseID
		close(g.release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if s := l.Status(); s.LicenseID != want || !l.Has("export") || s.Moved {
			t.Fatalf("moved=%v: the answer for A changed B: %+v", moved, s)
		}
	}
}

// The SDK talks only to its ServerURL: it never follows a redirect, which
// could resend the license key elsewhere.
func TestNoRedirects(t *testing.T) {
	h := newHarness(t)
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusPermanentRedirect)
	}))
	defer redirect.Close()
	c := h.iss.Config(t)
	c.ServerURL = redirect.URL
	l, err := licensekit.OpenAt(c, h.clk.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Activate(h.ctx, h.iss.NewKey(licensekittest.Terms{})); kind(err) != licensekit.ServerUnavailable {
		t.Fatalf("redirected activation: %v", err)
	}
	if n := elsewhere.Load(); n != 0 {
		t.Fatalf("%d requests followed the redirect", n)
	}
}

// Two OS users on one computer, each with their own state, share the
// computer's seat; both keep getting renewals.
func TestTwoUsersOnOneComputer(t *testing.T) {
	h := newHarness(t)
	user1, user2 := h.open(t.TempDir(), "shared-pc-0001"), h.open(t.TempDir(), "shared-pc-0001")
	key := h.activate(user1, licensekittest.Terms{Expires: day("2027-11-24")})
	if err := user2.Activate(h.ctx, key); err != nil {
		t.Fatal(err)
	}
	h.iss.Renew(key, day("2028-11-24"))
	for name, l := range map[string]*licensekit.License{"user 1": user1, "user 2": user2} {
		if err := l.CheckIn(h.ctx); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if s := l.Status(); s.Moved || !s.Expires.Equal(day("2028-11-24")) {
			t.Fatalf("%s: %+v", name, s)
		}
	}
}

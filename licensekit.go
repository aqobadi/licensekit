// Package licensekit checks Zurvan App Manager licenses inside an application.
//
// Paste the block from the product's page in Zurvan App Manager:
//
//	lic, err := licensekit.Open(licensekit.Config{
//		Product:   "moro-ai",
//		Key:       "zk1-…",
//		ServerURL: "https://activate.example.com",
//	})
//
// The customer enters a license key once (Activate, or the ready-made
// License page from Handler); the app works offline afterwards and checks
// in once a day when it is online to pick up renewals. Status and Has
// enforce the license. The product key in the block is the only trust: it
// is written in the app's source, never read from files, the environment or
// the network.
package licensekit

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aqobadi/licensekit/protocol"
)

// Config configures Open. Product, Key and ServerURL come from the
// product's page in Zurvan App Manager; the rest is optional.
type Config struct {
	// Product is the product's slug, for example "moro-ai".
	Product string

	// Key is the product's key, "zk1-" and 52 characters. Licenses are
	// accepted only if this product key signed them.
	Key string

	// ServerURL is the Manager's activation address, for example
	// "https://activate.example.com". A wrong server can only fail, never
	// grant a license.
	ServerURL string

	// StateDir overrides where the license is saved. The default is the
	// per-user application data directory:
	//   Linux   $XDG_DATA_HOME or ~/.local/share  /licensekit/<product>
	//   macOS   ~/Library/Application Support    /licensekit/<product>
	//   Windows %LOCALAPPDATA%                    \licensekit\<product>
	// Servers and containers pass a directory on persistent storage.
	StateDir string

	// DeviceID replaces the OS machine identifier (8–256 bytes). Use it in
	// containers or environments without a stable OS identifier. It must be
	// stable and unique per installation; anyone who copies it can reuse the
	// license.
	DeviceID string

	// ComputerName is how this installation appears to staff in Zurvan App
	// Manager, for example the name an administrator gave it. Empty sends
	// the host name. It is not verified and only helps staff tell
	// installations apart.
	ComputerName string

	// Logf, if set, receives background check-in failures. They are never
	// fatal: the app keeps its license and tries again later.
	Logf func(format string, args ...any)
}

// State is the licensing state reported by Status.
type State int

const (
	NotActivated State = iota // nothing installed, or saved data unreadable
	Active                    // valid; grant access
	Expired                   // the license's last day has passed
	WrongDevice               // the saved license belongs to another computer
	ClockProblem              // the clock is >48h behind the latest time seen, or before the license was issued
	Invalid                   // the saved license is not signed by Config.Key (the product key was replaced)
)

func (s State) String() string {
	names := [...]string{"NotActivated", "Active", "Expired", "WrongDevice", "ClockProblem", "Invalid"}
	if s < 0 || int(s) >= len(names) {
		return "Unknown"
	}
	return names[s]
}

// Status describes the current license. It is safe to show Message to
// customers.
type Status struct {
	State        State
	LicenseID    string    // e.g. "B8Y92"; empty when nothing is installed
	DeviceSource string    // "os" or "app" (Config.DeviceID)
	Expires      time.Time // last valid day (UTC midnight); zero if perpetual or none
	Perpetual    bool
	DaysLeft     int       // 0 on the last day; negative when expired; 0 when the clock is wrong
	Entitlements []string  // granted feature keys, sorted; empty unless Active
	CheckedIn    time.Time // last successful check-in; zero if none
	// Moved reports that the server says this license now belongs to
	// another computer. It keeps working here until Expires and isn't
	// renewed.
	Moved bool
	// Canceled reports that the vendor canceled the license. It keeps
	// working until Expires and isn't renewed.
	Canceled bool
	Message  string
}

// License is an opened product license. It is safe for concurrent use.
type License struct {
	mu        sync.Mutex
	product   string
	productID [16]byte
	key       protocol.ProductKey
	server    string
	name      string // computer name sent at activation, may be empty
	fp        [15]byte
	source    byte
	dir       string
	clockAt   string // clock file path (per-user fallback when dir is read-only)
	now       func() time.Time

	lic     *protocol.License // verified saved license, if any
	licErr  error             // why the saved license was rejected, if it was
	licText string            // file content that lic/licErr were computed from
	device  ed25519.PrivateKey
	high    int64 // clock high-water (Unix seconds)
	saved   int64 // high-water last persisted (or attempted)

	logf    func(string, ...any)
	checkMu sync.Mutex // one check-in at a time
	checked checkResult
	stop    chan struct{}
	closed  sync.Once
}

const tolerance = 48 * 3600

// Open prepares licensing and re-verifies any saved license. It starts a
// background check-in; call Close to stop it. It fails only for build or
// environment problems (NotConfigured, DeviceUnavailable, StorageFailed);
// a computer that isn't activated yet is Status().State == NotActivated.
func Open(c Config) (*License, error) {
	l, err := open(c, time.Now)
	if err != nil {
		return nil, err
	}
	go l.checkInLoop(checkTiming{checkInDelay, checkInInterval, checkInRetry})
	return l, nil
}

func notConfigured(err error) *Error { return newError(NotConfigured, err) }

func open(c Config, now func() time.Time) (*License, error) {
	if err := protocol.CryptoAvailable(); err != nil {
		return nil, notConfigured(err)
	}
	pid, err := protocol.ProductID(c.Product)
	if err != nil {
		return nil, notConfigured(fmt.Errorf("Config.Product: %w", err))
	}
	key, err := protocol.ParseProductKey(c.Key)
	if err != nil {
		return nil, notConfigured(fmt.Errorf("Config.Key: %w", err))
	}
	if err := protocol.CheckServerURL(c.ServerURL); err != nil {
		return nil, notConfigured(fmt.Errorf("Config.ServerURL: %w", err))
	}
	l := &License{product: c.Product, productID: pid, key: key, server: strings.TrimRight(c.ServerURL, "/"), now: now,
		source: protocol.SourceOS, logf: c.Logf, stop: make(chan struct{})}
	l.name = computerName(c.ComputerName)
	var identity []byte
	if c.DeviceID != "" {
		l.source, identity = protocol.SourceApp, []byte(c.DeviceID)
	} else {
		id, err := systemIdentity()
		if err != nil {
			e := newError(DeviceUnavailable, err)
			if errors.Is(err, errContainer) {
				e.Message = "This app is running in a container. It needs a configured device ID before it can be activated."
			}
			return nil, e
		}
		identity = []byte(id)
	}
	if l.fp, err = protocol.Fingerprint(l.productID, l.source, identity); err != nil {
		return nil, &Error{Kind: DeviceUnavailable, Message: "The configured device ID is invalid. Contact the vendor.", err: err}
	}
	l.dir = c.StateDir
	if l.dir == "" {
		if l.dir, err = defaultStateDir(c.Product); err != nil {
			return nil, newError(StorageFailed, err)
		}
	}
	fi, err := os.Stat(l.dir)
	if os.IsNotExist(err) {
		err = os.MkdirAll(l.dir, 0o700)
		fi, _ = os.Stat(l.dir)
	}
	if err != nil || fi == nil || !fi.IsDir() {
		return nil, newError(StorageFailed, fmt.Errorf("state directory %s is unusable: %v", l.dir, err))
	}
	l.clockAt = l.path(clockFile)
	if !writable(l.dir) && c.StateDir != "" {
		// A per-machine license the user cannot write: keep the clock per
		// user so rollback detection still persists (spec §7).
		if d, err := defaultStateDir(c.Product); err == nil && os.MkdirAll(d, 0o700) == nil && writable(d) {
			l.clockAt = filepath.Join(d, clockFile)
		}
	}
	l.high = max(readClock(l.path(clockFile)), readClock(l.clockAt))
	l.saved = l.high
	l.checked = readCheckIn(l.path(checkInFile))
	l.reload()
	return l, nil
}

// computerName is the name activation reports: the configured name, else
// the host name, cleaned; empty when unknown.
func computerName(configured string) string {
	if name := protocol.CleanComputerName(configured); name != "" {
		return name
	}
	host, _ := os.Hostname()
	return protocol.CleanComputerName(host)
}

// writable reports whether files can be created in dir.
func writable(dir string) bool {
	f, err := os.CreateTemp(dir, ".probe-*")
	if err != nil {
		return false
	}
	f.Close()
	os.Remove(f.Name())
	return true
}

func (l *License) path(name string) string { return filepath.Join(l.dir, name) }

// reload re-reads the saved license and re-verifies it when its content
// changed, so a license saved by another process takes effect immediately.
func (l *License) reload() {
	text, err := readSmall(l.path(licenseFile))
	if err != nil {
		text = ""
	}
	if text == l.licText && (l.lic != nil || l.licErr != nil || text == "") {
		return
	}
	l.licText, l.lic, l.licErr = text, nil, nil
	switch {
	case text == "":
		if err != nil && !os.IsNotExist(err) {
			l.licErr = err
		}
	default:
		data, err := protocol.Unarmor(text, protocol.LabelLicense)
		if err != nil {
			l.licErr = err
		} else if l.lic, l.licErr = protocol.Verify(l.key, data, l.productID, l.fp); l.licErr == nil {
			l.raiseClock(l.lic.IssuedDay)
		}
	}
}

// raiseClock moves the high-water mark to the start of a signed day: a
// clock set before a license was issued is a clock problem.
func (l *License) raiseClock(day uint16) {
	if t := protocol.EpochUnix + int64(day)*86400; t > l.high {
		l.high = t
	}
}

// clock checks the current time against the high-water mark and advances
// it. It returns the current Unix time and whether the clock is acceptable.
func (l *License) clock() (int64, bool) {
	now := l.now().Unix()
	if now < protocol.EpochUnix || now < l.high-tolerance {
		return now, false
	}
	if now > l.high {
		l.high = now
	}
	if l.high > l.saved+3600 || l.saved == 0 {
		if disk := readClock(l.clockAt); disk > l.high {
			l.high = disk
		}
		writeAtomic(l.clockAt, []byte(fmt.Sprintf("%d\n", l.high)))
		l.saved = l.high // on failure, retry only after another hour of advance
		if now < l.high-tolerance {
			return now, false
		}
	}
	return now, true
}

// installLicense verifies and saves a license from the server and records
// the answer as a check-in, under one lock, so the background check-in never
// sees a fresh license without its check-in. checkInFor is 0 for an
// activation; for a check-in it is the license checked in for, and the
// answer is dropped unless that is still the installed license and the
// answer is for it. A check-in's license replaces the saved one only when it
// ends no earlier.
func (l *License) installLicense(data []byte, checkInFor uint32) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	lic, err := protocol.Verify(l.key, data, l.productID, l.fp)
	if err != nil {
		return newError(InvalidLicense, err)
	}
	l.raiseClock(lic.IssuedDay)
	now, ok := l.clock()
	if !ok {
		return newError(ClockWrong, nil)
	}
	l.reload()
	if checkInFor != 0 {
		if l.lic == nil || l.lic.ID != checkInFor || lic.ID != checkInFor {
			return nil // another license was activated meanwhile
		}
		if endsBefore(lic.ExpiryDay, l.lic.ExpiryDay) {
			l.noteCheckIn(resultOK) // never shorten a license
			return nil
		}
	}
	if today, _ := protocol.Today(now); !protocol.Valid(lic.ExpiryDay, today) {
		return newError(LicenseExpired, nil)
	}
	text := string(protocol.Armor(protocol.LabelLicense, []string{"License " + protocol.IDString(lic.ID) + " for " + l.product}, data))
	if err := writeAtomic(l.path(licenseFile), []byte(text)); err != nil {
		return newError(StorageFailed, err)
	}
	l.licText, l.lic, l.licErr = text, lic, nil
	l.noteCheckIn(resultOK)
	return nil
}

// endsBefore reports whether expiry a is earlier than b (0 is perpetual,
// the latest of all).
func endsBefore(a, b uint16) bool { return a != 0 && (b == 0 || a < b) }

// Status reports the current state. It never fails; storage problems only
// affect Message.
func (l *License) Status() Status {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.status()
}

func (l *License) status() Status {
	l.reload()
	s := Status{DeviceSource: "os"}
	if l.source == protocol.SourceApp {
		s.DeviceSource = "app"
	}
	now, clockOK := l.clock()
	if l.lic == nil {
		pe, _ := errors.AsType[*protocol.Error](l.licErr)
		switch {
		case pe != nil && pe.Kind == protocol.WrongDevice:
			s.State = WrongDevice
		case l.licErr != nil && l.licText != "":
			s.State = Invalid
		default:
			s.State = NotActivated
		}
		s.Message = stateMessage(s)
		return s
	}
	v := l.lic
	s.LicenseID = protocol.IDString(v.ID)
	s.Perpetual = v.ExpiryDay == 0
	if c := l.checked; c.license == v.ID {
		s.CheckedIn, s.Moved, s.Canceled = c.at, c.result == resultMoved, c.result == resultCanceled
	}
	today, _ := protocol.Today(now)
	if !s.Perpetual {
		s.Expires = protocol.Date(int64(v.ExpiryDay))
		if clockOK {
			s.DaysLeft = int(int64(v.ExpiryDay) - today)
		}
	}
	switch {
	case !clockOK:
		s.State = ClockProblem
	case !protocol.Valid(v.ExpiryDay, today):
		s.State = Expired
	default:
		s.State = Active
		s.Entitlements = append([]string{}, v.Entitlements...)
	}
	s.Message = stateMessage(s)
	return s
}

// Has reports whether the license is Active and grants the named feature.
func (l *License) Has(entitlement string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.status().State != Active {
		return false
	}
	return slices.Contains(l.lic.Entitlements, entitlement)
}

// request returns a signed activation request for this computer. Callers
// hold l.mu.
func (l *License) request(key protocol.LicenseKey, nonce [32]byte) ([]byte, error) {
	dev, err := l.deviceKey(true)
	if err != nil {
		return nil, newError(StorageFailed, err)
	}
	q := &protocol.Request{ProductID: l.productID, Fingerprint: l.fp, Source: l.source, DeviceKey: dev.Public().(ed25519.PublicKey),
		KeyHash: key.Hash(), Nonce: nonce, Created: l.now().Unix()}
	return q.Sign(dev)
}

// deviceKey loads this installation's key, creating it when create is set.
// A file that holds no valid Ed25519 seed is replaced when create is set.
func (l *License) deviceKey(create bool) (ed25519.PrivateKey, error) {
	if l.device != nil {
		return l.device, nil
	}
	if s, err := readSmall(l.path(deviceKeyFile)); err == nil {
		if seed, err := hex.DecodeString(strings.TrimSpace(s)); err == nil {
			if k, err := protocol.NewDeviceKey(seed); err == nil {
				l.device = k
				return k, nil
			}
		}
	}
	if !create {
		return nil, errors.New("no device key")
	}
	seed := make([]byte, protocol.DeviceSeedSize)
	rand.Read(seed)
	priv, _ := protocol.NewDeviceKey(seed)
	if err := writeAtomic(l.path(deviceKeyFile), []byte(hex.EncodeToString(seed)+"\n")); err != nil {
		return nil, err
	}
	l.device = priv
	return priv, nil
}

// checkInMessage returns a signed check-in for the saved license and that
// license's ID, or nil when there is nothing this installation can check in.
// Callers hold l.mu.
func (l *License) checkInMessage(nonce [32]byte) ([]byte, uint32, error) {
	l.reload()
	if l.lic == nil {
		return nil, 0, nil
	}
	dev, err := l.deviceKey(false)
	if err != nil || !l.lic.DeviceKey.Equal(dev.Public()) {
		return nil, 0, newError(StorageFailed, errors.New("this installation's device key is missing or doesn't match the license; activate again with the license key"))
	}
	m := &protocol.CheckIn{ProductID: l.productID, Fingerprint: l.fp, LicenseID: l.lic.ID, DeviceKey: l.lic.DeviceKey, Nonce: nonce}
	data, err := m.Sign(dev)
	return data, l.lic.ID, err
}

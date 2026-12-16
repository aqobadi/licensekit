// Package licensekit checks Zurvan App Manager licenses inside an application.
//
//	lic, err := licensekit.Open("moro-ai", licensekit.Options{ServerURL: "https://activate.example.com"})
//
// Status and Has enforce the license; Enter takes what a customer types or
// pastes (a license key, a renewal code or a license file); Handler is a
// ready-made License page for web apps. The publisher's public keys are
// compiled into this package (publisher.go), never read from files, the
// environment or the network.
//
// With a ServerURL the app activates online with a license key and checks in
// once a day in the background to pick up renewals. Without one it makes no
// network request and works with license files and renewal codes only.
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
	"unicode"

	"github.com/aqobadi/licensekit/protocol"
)

// Options configures Open. The zero value is the recommended default.
type Options struct {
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

	// ServerURL is the activation server: the Manager's activation address,
	// for example "https://activate.example.com". The LICENSEKIT_SERVER_URL
	// environment variable overrides it. It is safe to change: a wrong
	// server can only fail, never grant a license. Empty means offline only:
	// no network request is ever made.
	ServerURL string

	// ComputerName is how this computer or installation appears to staff in
	// Zurvan App Manager after online setup, for example the name an
	// administrator gave this installation. Empty sends the host name. It
	// is not verified and only helps staff tell installations apart.
	ComputerName string

	// HideComputerName sends no computer name at online setup.
	HideComputerName bool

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
	Invalid                   // the saved license is no longer accepted by this build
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
	State         State
	LicenseID     string    // e.g. "B8Y92"; empty when nothing is installed
	DeviceSource  string    // "os" or "app" (Options.DeviceID)
	Expires       time.Time // last valid day (UTC midnight); zero if perpetual or none
	Perpetual     bool
	DaysLeft      int       // 0 on the last day; negative when expired; 0 when the clock is wrong
	Entitlements  []string  // granted feature keys, sorted; empty unless Active
	CanDeactivate bool      // this installation can give the license back online
	CheckedIn     time.Time // last successful check-in with the activation server; zero if none
	// Moved reports that the activation server says this license now
	// belongs to another computer (or was released here). It keeps working
	// here until Expires and can't be renewed.
	Moved bool
	// Canceled reports that the vendor canceled the license. It keeps
	// working until Expires and can't be renewed.
	Canceled bool
	Message  string
}

// License is an opened product license. It is safe for concurrent use.
type License struct {
	mu        sync.Mutex
	product   string
	productID [16]byte
	trust     *protocol.Trust
	server    string
	name      string // computer name sent at online setup, may be empty
	fp        [15]byte
	source    byte
	dir       string
	clockAt   string // clock file path (per-user fallback when dir is read-only)
	now       func() time.Time

	lic     *protocol.License // verified saved license, if any
	licErr  error             // why the saved license was rejected, if it was
	licText string            // file content that lic/licErr were computed from
	step    uint16            // applied renewal step, 0 if none
	renText string
	device  ed25519.PrivateKey // loaded or created on first use
	high    int64              // clock high-water (Unix seconds)
	saved   int64              // high-water last persisted (or attempted)

	logf    func(string, ...any)
	checkMu sync.Mutex // one check-in at a time
	checked checkResult
	stop    chan struct{}
	closed  sync.Once
}

const tolerance = 48 * 3600

// Open prepares licensing for a product and re-verifies any saved license.
// product is the product's slug, shown on its page in Zurvan App Manager
// (for example "moro-ai"). With a ServerURL, Open starts a background
// check-in; call Close to stop it.
func Open(product string, opts Options) (*License, error) {
	l, err := open(product, opts, time.Now)
	if err != nil {
		return nil, err
	}
	if l.server != "" {
		go l.checkInLoop(checkTiming{checkInDelay, checkInInterval, checkInRetry})
	}
	return l, nil
}

func open(product string, opts Options, now func() time.Time) (*License, error) {
	if err := protocol.CryptoAvailable(); err != nil {
		return nil, &Error{Kind: NotConfigured, Message: messages[NotConfigured], err: err}
	}
	pid, err := protocol.ProductID(product)
	if err != nil {
		return nil, &Error{Kind: BadProduct, Message: messages[BadProduct], err: err}
	}
	trust, err := buildTrust(product)
	if err != nil {
		return nil, &Error{Kind: NotConfigured, Message: messages[NotConfigured], err: err}
	}
	l := &License{product: product, productID: pid, trust: trust, now: now, source: protocol.SourceOS,
		logf: opts.Logf, stop: make(chan struct{})}
	if l.server, err = serverURL(opts.ServerURL); err != nil {
		return nil, &Error{Kind: NotConfigured, Message: messages[NotConfigured], err: err}
	}
	l.name = computerName(opts)
	var identity []byte
	if opts.DeviceID != "" {
		l.source, identity = protocol.SourceApp, []byte(opts.DeviceID)
	} else {
		id, err := systemIdentity()
		if err != nil {
			e := &Error{Kind: DeviceUnavailable, Message: messages[DeviceUnavailable], err: err}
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
	l.dir = opts.StateDir
	if l.dir == "" {
		if l.dir, err = defaultStateDir(product); err != nil {
			return nil, &Error{Kind: StorageFailed, Message: messages[StorageFailed], err: err}
		}
	}
	fi, err := os.Stat(l.dir)
	if os.IsNotExist(err) {
		err = os.MkdirAll(l.dir, 0o700)
		fi, _ = os.Stat(l.dir)
	}
	if err != nil || fi == nil || !fi.IsDir() {
		return nil, &Error{Kind: StorageFailed, Message: messages[StorageFailed], err: fmt.Errorf("state directory %s is unusable: %v", l.dir, err)}
	}
	l.clockAt = l.path(clockFile)
	if !writable(l.dir) && opts.StateDir != "" {
		// A per-machine license the user cannot write: keep the clock per
		// user so rollback detection still persists (spec §11).
		if d, err := defaultStateDir(product); err == nil && os.MkdirAll(d, 0o700) == nil && writable(d) {
			l.clockAt = filepath.Join(d, clockFile)
		}
	}
	l.high = max(readClock(l.path(clockFile)), readClock(l.clockAt))
	l.saved = l.high
	l.checked = readCheckIn(l.path(checkInFile))
	l.reload()
	return l, nil
}

// serverURL resolves the activation API address: the environment, then
// Options. Empty means offline only. An invalid address is an error even
// when the environment overrides it.
func serverURL(option string) (string, error) {
	resolved := ""
	for _, u := range []string{option, os.Getenv("LICENSEKIT_SERVER_URL")} {
		if u = strings.TrimSpace(u); u != "" {
			if err := protocol.CheckServerURL(u); err != nil {
				return "", err
			}
			resolved = strings.TrimRight(u, "/")
		}
	}
	return resolved, nil
}

// computerName is the name online setup reports: Options.ComputerName, else
// the host name, cleaned; empty when hidden or unknown.
func computerName(opts Options) string {
	if opts.HideComputerName {
		return ""
	}
	if name := protocol.CleanComputerName(opts.ComputerName); name != "" {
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

// reload re-reads the saved license and renewal and re-verifies them when
// their content changed, so a license installed by another process takes
// effect immediately.
func (l *License) reload() {
	text, err := readSmall(l.path(licenseFile))
	if err != nil {
		text = ""
	}
	if text != l.licText || l.lic == nil && l.licErr == nil && text != "" {
		l.licText, l.lic, l.licErr, l.renText, l.step = text, nil, nil, "", 0
		if text == "" {
			if err != nil && !os.IsNotExist(err) {
				l.licErr = err
			}
		} else if data, err := protocol.Unarmor(text, protocol.LabelLicense); err != nil {
			l.licErr = err
		} else if l.lic, l.licErr = protocol.Verify(l.trust, data, l.productID, l.fp); l.licErr == nil {
			l.raiseClock(l.lic.IssuedDay)
		}
	}
	if l.lic == nil {
		return
	}
	ren, _ := readSmall(l.path(renewalFile))
	if ren != l.renText {
		l.renText, l.step = ren, 0
		if c, err := protocol.ParseCode(ren); err == nil && c.Renewal != nil && l.lic.CheckRenewal(*c.Renewal) {
			l.step = c.Renewal.Step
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

// Apply installs a renewal code or the contents of a .license file. It
// returns nil once the change is verified and saved, or an *Error. A license
// key returns NeedsOnline: Enter activates it online.
func (l *License) Apply(input string) error {
	switch {
	case protocol.IsArmored(input, protocol.LabelLicense):
		data, err := protocol.Unarmor(input, protocol.LabelLicense)
		if err != nil {
			return newError(InvalidLicense)
		}
		return l.install(data)
	case protocol.IsArmored(input, protocol.LabelRequest):
		return newError(WrongKind)
	}
	c, err := protocol.ParseCode(input)
	if err != nil {
		return fromProtocol(err)
	}
	if c.Key != nil {
		return newError(NeedsOnline)
	}
	return l.renew(*c.Renewal)
}

// install verifies and saves a license.
func (l *License) install(data []byte) error { return l.installLicense(data, false) }

// installLicense verifies and saves a license. A check-in's license replaces
// the saved one only when it ends no earlier.
func (l *License) installLicense(data []byte, checkIn bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	lic, err := protocol.Verify(l.trust, data, l.productID, l.fp)
	if err != nil {
		return fromProtocol(err)
	}
	l.raiseClock(lic.IssuedDay)
	now, ok := l.clock()
	if !ok {
		return newError(ClockWrong)
	}
	l.reload()
	step := uint16(0) // a saved renewal still counts if it belongs to the new license's chain
	if c, err := protocol.ParseCode(l.renText); err == nil && c.Renewal != nil && lic.CheckRenewal(*c.Renewal) {
		step = c.Renewal.Step
	}
	if checkIn && l.lic != nil && endsBefore(lic.Expiry(step), l.lic.Expiry(l.step)) {
		return newError(AlreadyApplied)
	}
	if today, _ := protocol.Today(now); !protocol.Valid(lic.Expiry(step), today) {
		return newError(AlreadyExpired)
	}
	text := string(protocol.Armor(protocol.LabelLicense, []string{"License " + protocol.IDString(lic.ID) + " for " + l.product}, data))
	if err := writeAtomic(l.path(licenseFile), []byte(text)); err != nil {
		return &Error{Kind: StorageFailed, Message: messages[StorageFailed], err: err}
	}
	if step == 0 && l.renText != "" {
		os.Remove(l.path(renewalFile))
	}
	l.licText, l.lic, l.licErr, l.step = text, lic, nil, step
	if step == 0 {
		l.renText = ""
	}
	return nil
}

// endsBefore reports whether effective expiry a is earlier than b (0 is
// perpetual, the latest of all).
func endsBefore(a, b uint16) bool { return a != 0 && (b == 0 || a < b) }

// renew applies a renewal code to the installed license.
func (l *License) renew(r protocol.Renewal) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reload()
	switch {
	case l.lic == nil:
		return newError(NeedsActivation)
	case l.lic.ExpiryDay == 0 || l.lic.Expiry(r.Step) <= l.lic.Expiry(l.step) && l.lic.CheckRenewal(r):
		return newError(AlreadyApplied)
	case !l.lic.CheckRenewal(r):
		return newError(WrongRenewal)
	}
	now, ok := l.clock()
	if !ok {
		return newError(ClockWrong)
	}
	if today, _ := protocol.Today(now); !protocol.Valid(l.lic.Expiry(r.Step), today) {
		return newError(AlreadyExpired)
	}
	text := r.String() + "\n"
	if err := writeAtomic(l.path(renewalFile), []byte(text)); err != nil {
		return &Error{Kind: StorageFailed, Message: messages[StorageFailed], err: err}
	}
	l.renText, l.step = text, r.Step
	return nil
}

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
		var pe *protocol.Error
		switch {
		case errors.As(l.licErr, &pe) && pe.Kind == protocol.WrongDevice:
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
	expiry := v.Expiry(l.step)
	s.LicenseID = protocol.IDString(v.ID)
	s.Perpetual = expiry == 0
	s.CanDeactivate = l.ownsLicense()
	if c := l.checked; c.license == v.ID {
		s.CheckedIn, s.Moved, s.Canceled = c.at, c.result == resultMoved, c.result == resultCanceled
		if s.Moved {
			s.CanDeactivate = false
		}
	}
	today, _ := protocol.Today(now)
	if !s.Perpetual {
		s.Expires = protocol.Date(int64(expiry))
		if clockOK {
			s.DaysLeft = int(int64(expiry) - today)
		}
	}
	switch {
	case !clockOK:
		s.State = ClockProblem
	case !protocol.Valid(expiry, today):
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

// RequestFile returns a suggested file name and the contents of a license
// request for a customer without internet access. It carries the license
// key's hash, never the key. The SDK does not save it.
func (l *License) RequestFile(licenseKey string) (name string, content []byte, err error) {
	key, err := protocol.ParseLicenseKey(licenseKey)
	if err != nil {
		return "", nil, fromProtocol(err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	data, err := l.request(key, [32]byte{})
	if err != nil {
		return "", nil, err
	}
	how := "Send this file to your vendor."
	if l.server != "" {
		how = "On any device with internet, open " + l.server + "/activate and enter your license key and this file."
	}
	content = protocol.Armor(protocol.LabelRequest, []string{
		"License request for " + l.product,
		how,
		"It contains no personal data and no license key.",
	}, data)
	return safeName(l.product) + " license request.txt", content, nil
}

// request returns a signed request for this computer. Callers hold l.mu.
func (l *License) request(key protocol.LicenseKey, nonce [32]byte) ([]byte, error) {
	dev, err := l.deviceKey(true)
	if err != nil {
		return nil, &Error{Kind: StorageFailed, Message: messages[StorageFailed], err: err}
	}
	q := &protocol.Request{ProductID: l.productID, Fingerprint: l.fp, Source: l.source, DeviceKey: dev.Public().(ed25519.PublicKey),
		KeyHash: key.Hash(), Nonce: nonce, Created: l.now().Unix()}
	return q.Sign(dev)
}

// deviceKey loads this installation's key, creating it when create is set.
// A file that holds no valid Ed25519 seed (such as the hybrid seed of
// LicenseKit v0.6 and earlier) is replaced when create is set.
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

// ownsLicense reports whether this installation's key is the license's
// device key, so it can sign a check-in or deactivation. Callers hold l.mu.
func (l *License) ownsLicense() bool {
	dev, err := l.deviceKey(false)
	return err == nil && l.lic != nil && l.lic.DeviceKey.Equal(dev.Public())
}

// seatMessage returns a signed check-in or release for the installed
// license. Callers hold l.mu.
func (l *License) seatMessage(format byte, nonce [32]byte) (*protocol.SeatMessage, []byte, error) {
	l.reload()
	if !l.ownsLicense() {
		return nil, nil, newError(NotDeactivatable)
	}
	m := &protocol.SeatMessage{Format: format, ProductID: l.productID, Fingerprint: l.fp, LicenseID: l.lic.ID,
		DeviceKey: l.lic.DeviceKey, Nonce: nonce}
	data, err := m.Sign(l.device)
	return m, data, err
}

// released checks the Manager's receipt and removes the local license.
func (l *License) released(m *protocol.SeatMessage, receipt []byte) error {
	if err := m.CheckReceipt(l.trust, receipt); err != nil {
		return NewError(ServerUnavailable, err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, f := range []string{licenseFile, renewalFile, checkInFile} {
		if err := os.Remove(l.path(f)); err != nil && !os.IsNotExist(err) {
			return &Error{Kind: StorageFailed, Message: messages[StorageFailed], err: err}
		}
	}
	l.licText, l.lic, l.licErr, l.renText, l.step, l.checked = "", nil, nil, "", 0, checkResult{}
	return nil
}

// safeName keeps letters, digits, spaces, '-', '_' and '.' (not leading).
func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == ' ' || r == '-' || r == '_' || r == '.' && b.Len() > 0 {
			b.WriteRune(r)
		}
	}
	if out := strings.TrimSpace(b.String()); out != "" {
		return out
	}
	return "app"
}

package licensekit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/aqobadi/licensekit/protocol"
)

// The network side of the SDK: activation, moves and the daily check-in
// (PROTOCOL.md §9).

// maxWork caps the proof-of-work a server may ask for (about a second).
const maxWork = 24

// Check-in timing. Variables so tests can shorten them.
var (
	checkInDelay    = 10 * time.Second // after Open, so short-lived processes never call
	checkInInterval = 24 * time.Hour
	checkInRetry    = time.Hour
)

// client never follows redirects: every request goes to the ServerURL and
// nowhere else, so a redirect can't send a license key to another host.
var client = &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}}

// userAgent names the LicenseKit release the app was built with, e.g.
// "licensekit/v0.7.0", from Go's build information.
var userAgent = func() string {
	v := "devel"
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == "github.com/aqobadi/licensekit" && d.Version != "" && d.Version != "(devel)" {
				v = d.Version
			}
		}
	}
	return "licensekit/" + v
}()

// Activate sets up this computer with a license key: it fetches a signed
// license from the activation server and saves it. It returns nil on
// success or an *Error. KeyInUse means the license is set up on another
// computer: ask the user, then call MoveHere.
func (l *License) Activate(ctx context.Context, licenseKey string) error {
	return l.setup(ctx, licenseKey, false)
}

// MoveHere activates this computer with a license key that is set up on
// another computer, moving the license here. The server allows one move
// per 12 months; the other computer keeps its license until its current
// end date and isn't renewed.
func (l *License) MoveHere(ctx context.Context, licenseKey string) error {
	return l.setup(ctx, licenseKey, true)
}

func (l *License) setup(ctx context.Context, licenseKey string, move bool) error {
	key, err := protocol.ParseLicenseKey(licenseKey)
	if err != nil {
		return keyError(err)
	}
	nonce, counter, err := l.challenge(ctx)
	if err != nil {
		return err
	}
	l.mu.Lock()
	req, err := l.request(key, nonce)
	l.mu.Unlock()
	if err != nil {
		return err
	}
	in := protocol.SetupRequest{LicenseKey: key.String(), Request: req, Counter: counter, ComputerName: l.name, Move: move}
	var out protocol.SetupResponse
	if err := l.post(ctx, protocol.PathSetup, in, &out); err != nil {
		return err
	}
	return l.installLicense(out.License, 0)
}

// CheckIn asks the activation server for this computer's current license
// and saves it when it ends no earlier than the saved one, so renewals
// arrive by themselves. Open runs it in the background once a day; call it
// directly only to check now, for example at the end of a short-lived
// command. It returns nil when the server answered (Status then reports
// Moved or Canceled if the server said so) and when nothing is activated.
func (l *License) CheckIn(ctx context.Context) error {
	l.checkMu.Lock()
	defer l.checkMu.Unlock()
	l.mu.Lock()
	l.reload()
	activated := l.lic != nil
	l.mu.Unlock()
	if !activated {
		return nil
	}
	nonce, counter, err := l.challenge(ctx)
	if err != nil {
		return err
	}
	l.mu.Lock()
	data, id, err := l.checkInMessage(nonce)
	l.mu.Unlock()
	if err != nil || data == nil {
		return err
	}
	// The answer is about license id. If another license was activated
	// while it was on its way, it is dropped (installLicense and
	// recordCheckIn check id).
	var out protocol.CheckInResponse
	err = l.post(ctx, protocol.PathCheckIn, protocol.CheckInRequest{CheckIn: data, Counter: counter}, &out)
	if ae, ok := errors.AsType[*apiError](err); ok {
		switch ae.code {
		case protocol.ErrMoved, protocol.ErrNotSetUp:
			l.recordCheckIn(resultMoved, id)
			return nil
		case protocol.ErrCanceled:
			l.recordCheckIn(resultCanceled, id)
			return nil
		}
	}
	if err != nil {
		return err
	}
	err = l.installLicense(out.License, id)
	if e, ok := errors.AsType[*Error](err); ok && e.Kind == LicenseExpired {
		l.recordCheckIn(resultOK, id) // the server answered: the license has ended
		return nil
	}
	return err
}

// Close stops the background check-in. The License stays usable.
func (l *License) Close() { l.closed.Do(func() { close(l.stop) }) }

// checkTiming is when the background check-in runs.
type checkTiming struct{ delay, interval, retry time.Duration }

// checkInLoop checks in shortly after Open and then once a day, skipping a
// check-in when the saved one is recent (an app restarted often doesn't call
// more than daily).
func (l *License) checkInLoop(tm checkTiming) {
	timer := time.NewTimer(tm.delay)
	defer timer.Stop()
	for {
		select {
		case <-l.stop:
			return
		case <-timer.C:
		}
		wait := l.checkInDue(tm.interval)
		if wait == 0 {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			err := l.CheckIn(ctx)
			cancel()
			wait = tm.interval
			if err != nil {
				wait = tm.retry
				if l.logf != nil {
					l.logf("licensekit: check-in failed, retrying in %s: %v", tm.retry, err)
				}
			}
		}
		timer.Reset(wait)
	}
}

// checkInDue returns how long until the next check-in is due: 0 now, or
// the rest of the interval since the last one for this license.
func (l *License) checkInDue(interval time.Duration) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reload()
	if l.lic == nil {
		return interval
	}
	if c := l.checked; c.license == l.lic.ID {
		if age := l.now().Sub(c.at); age >= 0 && age < interval {
			return interval - age
		}
	}
	return 0
}

// The last check-in, saved in the state directory.
type checkResult struct {
	at      time.Time
	license uint32
	result  string
}

const (
	resultOK       = "ok"
	resultMoved    = "moved"
	resultCanceled = "canceled"
)

func readCheckIn(path string) checkResult {
	s, err := readSmall(path)
	if err != nil {
		return checkResult{}
	}
	f := strings.Fields(s)
	if len(f) != 3 {
		return checkResult{}
	}
	at, err1 := strconv.ParseInt(f[0], 10, 64)
	id, err2 := strconv.ParseUint(f[1], 10, 32)
	if err1 != nil || err2 != nil || (f[2] != resultOK && f[2] != resultMoved && f[2] != resultCanceled) {
		return checkResult{}
	}
	return checkResult{at: time.Unix(at, 0), license: uint32(id), result: f[2]}
}

// recordCheckIn saves the outcome of a check-in for license id, if that is
// still the installed license.
func (l *License) recordCheckIn(result string, id uint32) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reload()
	if l.lic != nil && l.lic.ID == id {
		l.noteCheckIn(result)
	}
}

// noteCheckIn saves the outcome of a check-in for the loaded license.
// Callers hold l.mu.
func (l *License) noteCheckIn(result string) {
	if l.lic == nil {
		return
	}
	l.checked = checkResult{at: l.now(), license: l.lic.ID, result: result}
	writeAtomic(l.path(checkInFile), fmt.Appendf(nil, "%d %d %s\n", l.checked.at.Unix(), l.lic.ID, result))
}

// challenge fetches a 32-byte nonce and does the proof of work it asks for.
func (l *License) challenge(ctx context.Context) ([32]byte, uint64, error) {
	var ch protocol.ChallengeResponse
	if err := l.post(ctx, protocol.PathChallenge, struct{}{}, &ch); err != nil {
		return [32]byte{}, 0, err
	}
	if len(ch.Nonce) != 32 || ch.Work < 0 || ch.Work > maxWork {
		return [32]byte{}, 0, newError(ServerUnavailable, errors.New("malformed challenge"))
	}
	nonce := [32]byte(ch.Nonce)
	var counter uint64
	for ch.Work > 0 && protocol.WorkBits(nonce, counter) < ch.Work {
		if counter%4096 == 0 && ctx.Err() != nil {
			return nonce, 0, newError(Offline, ctx.Err())
		}
		counter++
	}
	return nonce, counter, nil
}

// apiError is the cause of an *Error returned for an API refusal.
type apiError struct{ code string }

func (e *apiError) Error() string { return e.code }

var errorKinds = map[string]Kind{
	protocol.ErrInvalidKey:     KeyNotValid,
	protocol.ErrInUse:          KeyInUse,
	protocol.ErrMovesExhausted: MovesExhausted,
	protocol.ErrExpired:        LicenseExpired,
	protocol.ErrCanceled:       LicenseCanceled,
	protocol.ErrRateLimited:    RateLimited,
}

func (l *License) post(ctx context.Context, path string, in, out any) error {
	body, _ := json.Marshal(in)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.server+path, bytes.NewReader(body))
	if err != nil {
		return newError(Offline, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent+" ("+l.product+")")
	resp, err := client.Do(req)
	if err != nil {
		return newError(Offline, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return newError(Offline, err)
	}
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(data, out); err != nil {
			return newError(ServerUnavailable, err)
		}
		return nil
	}
	var reply protocol.APIError
	json.Unmarshal(data, &reply)
	cause := &apiError{code: reply.Code}
	if k, ok := errorKinds[reply.Code]; ok {
		return newError(k, cause)
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return newError(RateLimited, cause)
	}
	return newError(ServerUnavailable, fmt.Errorf("%s %w", resp.Status, cause))
}

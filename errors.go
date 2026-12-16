package licensekit

import (
	"errors"
	"fmt"

	"github.com/aqobadi/licensekit/protocol"
)

// Kind is a stable error category. Switch on it to localize messages.
type Kind int

const (
	// A mistyped license key (Activate, MoveHere).
	Empty Kind = iota + 1
	BadCharacter
	Incomplete
	TooLong
	Typo
	UnsupportedFormat // a code from another version, such as an old renewal code

	// Activation, moves and check-in.
	Offline           // the activation server could not be reached
	KeyNotValid       // the license key is unknown or for another product
	KeyInUse          // the key is set up on another computer; MoveHere moves it
	MovesExhausted    // the license moved too recently; the vendor can allow more
	LicenseExpired    // the vendor must renew it first
	LicenseCanceled   // the vendor canceled the license
	RateLimited       // too many attempts; wait and try again
	ServerUnavailable // the server failed or answered something unexpected
	InvalidLicense    // the server's license doesn't match Config.Key
	ClockWrong        // the computer's clock is wrong
	StorageFailed     // the state directory can't be written

	// Open only: developer or environment errors.
	NotConfigured     // Config.Product, Key or ServerURL is missing or invalid
	DeviceUnavailable // no usable OS identity; set Config.DeviceID
)

var kindNames = [...]string{"", "Empty", "BadCharacter", "Incomplete", "TooLong", "Typo", "UnsupportedFormat",
	"Offline", "KeyNotValid", "KeyInUse", "MovesExhausted", "LicenseExpired", "LicenseCanceled", "RateLimited",
	"ServerUnavailable", "InvalidLicense", "ClockWrong", "StorageFailed", "NotConfigured", "DeviceUnavailable"}

func (k Kind) String() string {
	if k > 0 && int(k) < len(kindNames) {
		return kindNames[k]
	}
	return "Unknown"
}

// Error is returned by Open and the online calls. Message is safe to show
// to customers; Group is the 1-based group of a bad character or typo in a
// license key (0 if unknown).
type Error struct {
	Kind    Kind
	Group   int
	Message string
	err     error
}

func (e *Error) Error() string {
	if e.err != nil {
		return fmt.Sprintf("licensekit: %s: %v", e.Kind, e.err)
	}
	return "licensekit: " + e.Kind.String()
}

func (e *Error) Unwrap() error { return e.err }

// newError returns an *Error with the default message for k.
func newError(k Kind, cause error) *Error { return &Error{Kind: k, Message: messages[k], err: cause} }

// keyError maps a protocol error from parsing a license key.
func keyError(err error) *Error {
	pe, ok := errors.AsType[*protocol.Error](err)
	if !ok {
		return newError(KeyNotValid, err)
	}
	k := map[protocol.Kind]Kind{
		protocol.Empty: Empty, protocol.BadCharacter: BadCharacter, protocol.Incomplete: Incomplete,
		protocol.TooLong: TooLong, protocol.Typo: Typo, protocol.UnsupportedFormat: UnsupportedFormat,
	}[pe.Kind]
	if k == 0 {
		k = KeyNotValid
	}
	e := newError(k, err)
	e.Group = pe.Group
	switch {
	case k == Incomplete:
		e.Message = fmt.Sprintf("The license key looks incomplete (%d of %d groups).", pe.Have, pe.Want)
	case k == BadCharacter && pe.Group > 0:
		e.Message = fmt.Sprintf("Group %d contains a character that isn't used in license keys.", pe.Group)
	case k == Typo && pe.Group > 0:
		e.Message = fmt.Sprintf("There's a typo in group %d. Please check it.", pe.Group)
	}
	return e
}

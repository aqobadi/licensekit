package protocol

import (
	"strings"
	"unicode"
)

// The activation API (spec §10): JSON over HTTPS, POST only. []byte fields
// are Base64 in JSON.
const (
	PathChallenge = "/api/v1/challenge"
	PathSetup     = "/api/v1/setup"
	PathRelease   = "/api/v1/deactivate"
	PathCheckIn   = "/api/v1/checkin"
	// MaxAPIBody bounds request bodies; responses carry a license of
	// about 3.5 KB.
	MaxAPIBody = 16 << 10
)

// ChallengeResponse carries a single-use nonce. When Work is above zero the
// client must find a Counter with WorkBits(Nonce, Counter) >= Work.
type ChallengeResponse struct {
	Nonce []byte `json:"nonce"`
	Work  int    `json:"work"`
}

// SetupRequest asks for a license. Request is a signed Request whose Nonce
// is the challenge nonce and whose KeyHash is the hash of LicenseKey.
type SetupRequest struct {
	LicenseKey string `json:"license_key"`
	Request    []byte `json:"request"`
	Counter    uint64 `json:"counter"`
	// ComputerName is the name the computer reports for staff: its host name
	// or a name the app chose. It is not signed and proves nothing; servers
	// only show it.
	ComputerName string `json:"computer_name,omitempty"`
	// Move asks the server to move the license here from the computer it is
	// set up on (spec §10.1). Without it such a setup returns ErrInUse.
	Move bool `json:"move,omitempty"`
}

// MaxComputerName is the longest computer name, in characters.
const MaxComputerName = 64

// CleanComputerName makes a reported computer name safe to store and show:
// valid UTF-8, control characters as spaces, no invisible formatting
// characters except the zero-width joiners that Persian and other scripts
// need, single spaces, and at most MaxComputerName characters. An empty
// result means no name.
func CleanComputerName(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == unicode.ReplacementChar:
			return -1
		case unicode.IsControl(r), unicode.IsSpace(r):
			return ' '
		case r == '\u200c' || r == '\u200d': // zero-width non-joiner and joiner
			return r
		case unicode.Is(unicode.Cf, r): // bidirectional overrides, zero-width spaces, BOM
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > MaxComputerName {
		s = strings.TrimSpace(string(r[:MaxComputerName]))
	}
	return s
}

// SetupResponse carries the signed license.
type SetupResponse struct {
	License []byte `json:"license"`
}

// CheckInRequest asks for this computer's current license. CheckIn is a
// signed check-in whose Nonce is the challenge nonce.
type CheckInRequest struct {
	CheckIn []byte `json:"checkin"`
	Counter uint64 `json:"counter"`
}

// CheckInResponse carries the license as the Manager would issue it now.
type CheckInResponse struct {
	License []byte `json:"license"`
}

// ReleaseRequest frees a seat. Release is a signed Release whose Nonce is
// the challenge nonce.
type ReleaseRequest struct {
	Release []byte `json:"release"`
	Counter uint64 `json:"counter"`
}

// ReleaseResponse carries the signed receipt.
type ReleaseResponse struct {
	Receipt []byte `json:"receipt"`
}

// APIError is the body of every non-200 response.
type APIError struct {
	Code    string `json:"error"`
	Message string `json:"message"`
}

// API error codes. The same "invalid_key" covers an unknown key, a key for
// another product and a malformed request, so the API never says which.
const (
	ErrInvalidKey     = "invalid_key"
	ErrInUse          = "in_use"           // the key is set up on another computer
	ErrMovesExhausted = "moves_exhausted"  // too many computers or moves in 12 months
	ErrMoved          = "moved"            // check-in: the license now belongs to another computer
	ErrExpired        = "license_expired"  // renew first
	ErrCanceled       = "license_canceled" // the vendor canceled the license
	ErrNotSetUp       = "not_set_up"       // deactivate or check-in: this computer holds no seat
	ErrChallenge      = "bad_challenge"    // unknown, used or expired nonce, or too little work
	ErrRateLimited    = "rate_limited"
	ErrUnavailable    = "unavailable" // the Manager cannot sign right now
	ErrBadRequest     = "bad_request"
)

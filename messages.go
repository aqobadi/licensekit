package licensekit

import "fmt"

// messages are the default customer-safe English texts for each error kind.
var messages = map[Kind]string{
	Empty:             "Enter your license key.",
	BadCharacter:      "The license key contains a character that isn't used in license keys.",
	Incomplete:        "The license key looks incomplete.",
	TooLong:           "The license key is longer than expected. Enter only the key.",
	Typo:              "There's a typo in the license key. Please check it.",
	UnsupportedFormat: "This isn't a license key for this version of the app.",

	Offline:           "The activation server couldn't be reached. Check the internet connection and try again.",
	KeyNotValid:       "This license key isn't valid for this app. Check the key and try again.",
	KeyInUse:          "This license key is in use on another computer. You can move it to this computer.",
	MovesExhausted:    "This license already moved to another computer in the last 12 months. Contact us to move it again.",
	LicenseExpired:    "This license has expired. Contact us to renew it.",
	LicenseCanceled:   "This license was canceled. Contact us for help.",
	RateLimited:       "Too many attempts. Wait a few minutes and try again.",
	ServerUnavailable: "The activation server is temporarily unavailable. Try again later.",
	InvalidLicense:    "The activation server sent a license this app can't accept. Contact the vendor.",
	ClockWrong:        "Your computer's date or time appears to be wrong. Correct it and try again.",
	StorageFailed:     "The license couldn't be saved on this computer. Check that the app can write to its data folder.",

	NotConfigured:     "This build of the app has no valid licensing configuration. Contact the vendor for a corrected build.",
	DeviceUnavailable: "This computer doesn't provide a stable identifier, so the app can't be activated here. Contact the vendor.",
}

func stateMessage(s Status) string {
	const date = "2 Jan 2006"
	switch s.State {
	case Active:
		if s.Perpetual {
			return "Licensed (no expiry)."
		}
		return fmt.Sprintf("Licensed through %s.", s.Expires.Format(date))
	case Expired:
		return fmt.Sprintf("Your license ended on %s. Contact us to renew it; the app picks up the renewal when it is online.", s.Expires.Format(date))
	case WrongDevice:
		return "The saved license belongs to a different computer. Activate this computer with your license key."
	case ClockProblem:
		return "Your computer's date or time appears to be wrong. Correct it to continue."
	case Invalid:
		return "The saved license is no longer accepted by this version. Activate again with your license key."
	}
	return "This copy isn't activated yet. Enter your license key to activate it."
}

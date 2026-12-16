package licensekit

import "time"

// OpenAt opens with a controllable clock and no background check-in, for
// tests.
func OpenAt(c Config, now func() time.Time) (*License, error) {
	return open(c, now)
}

// Internal names the external tests need.
var (
	Mkfifo        = mkfifo
	LicenseFile   = licenseFile
	ClockFile     = clockFile
	DeviceKeyFile = deviceKeyFile
	CheckInFile   = checkInFile
)

// SetCheckInTiming shortens the background check-in for a test.
func SetCheckInTiming(delay, interval, retry time.Duration) (restore func()) {
	d, i, r := checkInDelay, checkInInterval, checkInRetry
	checkInDelay, checkInInterval, checkInRetry = delay, interval, retry
	return func() { checkInDelay, checkInInterval, checkInRetry = d, i, r }
}

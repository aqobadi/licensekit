# LicenseKit SDK API

Module `github.com/aqobadi/licensekit`, Go 1.27.5+, standard library only.

| Package | Network | Purpose |
|---|---|---|
| `licensekit` | `net/http`, to the `ServerURL` only | Open, status, features, activation, moves, check-in, the License page |
| `licensekittest` | test only | A throwaway product key and activation server |
| `protocol` | **None** (`make offline-check`) | The formats in [PROTOCOL.md](PROTOCOL.md) |

## 1. Core API

```go
package licensekit

// Open prepares licensing and re-verifies any saved license, and starts the
// background check-in (stop it with Close). It fails only for build or
// environment problems: NotConfigured, DeviceUnavailable, StorageFailed.
func Open(c Config) (*License, error)

type Config struct {
    Product   string // the product's slug          } the block from the
    Key       string // "zk1-" + 52 characters      } product's page in
    ServerURL string // the activation address      } Zurvan App Manager
    StateDir     string // default: per-user app data dir /licensekit/<product>
    DeviceID     string // 8–256 bytes; containers and servers without a stable OS identity
    ComputerName string // name staff see after activation; empty sends the host name
    Logf         func(format string, args ...any) // background check-in failures
}

func (l *License) Status() Status
func (l *License) Has(feature string) bool                          // Active and the feature is licensed
func (l *License) Activate(ctx context.Context, licenseKey string) error
func (l *License) MoveHere(ctx context.Context, licenseKey string) error
func (l *License) CheckIn(ctx context.Context) error
func (l *License) Handler(opts PageOptions) http.Handler            // the License page
func (l *License) Close()                                            // stops the background check-in

type Status struct {
    State        State     // NotActivated, Active, Expired, WrongDevice, ClockProblem, Invalid
    LicenseID    string    // "B8Y92"
    DeviceSource string    // "os" or "app"
    Expires      time.Time // last valid day, UTC midnight; zero if perpetual or none
    Perpetual    bool
    DaysLeft     int
    Entitlements []string  // sorted; empty unless Active
    CheckedIn    time.Time // last successful check-in; zero if none
    Moved        bool      // the Manager says the license now belongs to another computer
    Canceled     bool      // the Manager says the vendor canceled the license
    Message      string    // customer-safe English
}

type Error struct { Kind Kind; Group int; Message string }
```

`Config.Key` is the only trust: a license is accepted only if the product key it names signed it.
Nothing read at run time can change it.

`Kind` values: a mistyped license key (`Empty`, `BadCharacter`, `Incomplete`, `TooLong`, `Typo`,
`UnsupportedFormat`), activation and check-in (`Offline`, `KeyNotValid`, `KeyInUse`, `MovesExhausted`,
`LicenseExpired`, `LicenseCanceled`, `RateLimited`, `ServerUnavailable`, `InvalidLicense`, `ClockWrong`,
`StorageFailed`) and `Open` only (`NotConfigured`, `DeviceUnavailable`). Every kind has a default
customer-safe message.

## 2. Behavior

| Call | Behavior |
|---|---|
| `Open` | Checks the three block fields (an invalid one is `NotConfigured`, naming the field), derives the product ID and fingerprint ([PROTOCOL §3](PROTOCOL.md)), creates a missing state directory (0700) without changing an existing one's mode, and loads the saved license, last check-in and clock without trusting them. Never writes a license. |
| `Status` | Re-reads the saved license when its content changed (other processes), re-verifies it, re-checks the clock and expiry. Never fails. |
| `Activate` / `MoveHere` | Challenge (and proof of work if asked, at most 24 bits) → request signed with the Ed25519 device key (created on first use) → license → verified with `Config.Key` and saved. `MoveHere` asks the Manager to move the license from the computer that holds it (once in 12 months, else `MovesExhausted`). Sends the computer name (`protocol.CleanComputerName`, at most 64 characters). Network failure: `Offline`. A license `Config.Key` didn't sign: `InvalidLicense`, nothing saved. |
| `CheckIn` | Challenge → device-signed check-in → the license as the Manager issues it now, saved only if it verifies and ends no earlier than the saved one. `moved` or `license_canceled` answers set `Status().Moved` or `Canceled`; the license keeps working until it ends. Returns nil whenever the Manager answered, and when nothing is activated. Runs by itself about 10 s after `Open` and then daily, skipped while the last check-in for the license is less than 24 h old; failures retry after an hour. |

## 3. The License page

`lic.Handler(licensekit.PageOptions{Name, Support}) http.Handler` serves `GET /`, `POST /` (actions
`activate` and `move`) and `GET /license.css`. Mount it with `http.StripPrefix` behind the app's admin
authentication. It wraps itself in `http.CrossOriginProtection`, limits posts to 8 KiB and uses no
JavaScript and no inline styles.

## 4. licensekittest

```go
iss := licensekittest.New(t, "moro-ai")      // a fresh product key and a server until the test ends
lic := iss.Open(t, licensekit.Config{})      // a new installation; empty fields come from iss.Config(t)
cfg := iss.Config(t)                         // Product, Key, ServerURL, a temp StateDir, its own DeviceID
key := iss.NewKey(licensekittest.Terms{Expires: t1, Features: []string{"export"}})
iss.Renew(key, t2); iss.Cancel(key)          // seen at the next lic.CheckIn
iss.SeatHolder(key)                          // which computer holds the key, for assertions
```

It panics outside `go test`. Its server allows one move per license and doesn't record computer names.

## 5. Example: command-line app

See [`examples/cli`](examples/cli/main.go): `activate KEY`, `move KEY`, `checkin`, and the status
otherwise.

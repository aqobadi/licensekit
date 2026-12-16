# LicenseKit SDK API

Module `github.com/aqobadi/licensekit`, Go 1.27.5+, standard library only.

| Package | Network | Purpose |
|---|---|---|
| `licensekit` | `net/http`, only with a `ServerURL` | Open, status, features, activation, moves, check-in, renewal codes, license and request files, the License page |
| `licensekittest` | test only | Throwaway issuer and activation server |
| `protocol` | **None** (`make offline-check`) | The formats in [PROTOCOL.md](PROTOCOL.md) |

## 1. Core API

```go
package licensekit

// Open prepares licensing for a product slug and re-verifies any saved
// license. With a ServerURL it starts the background check-in (stop it with
// Close). It fails only for build, developer or environment problems:
// NotConfigured, BadProduct, DeviceUnavailable, StorageFailed.
func Open(product string, opts Options) (*License, error)

type Options struct {
    ServerURL        string // the Manager's activation address; empty = never online (LICENSEKIT_SERVER_URL overrides)
    StateDir         string // default: per-user app data dir /licensekit/<product>
    DeviceID         string // 8–256 bytes; containers and servers without a stable OS identity
    ComputerName     string // name staff see after online setup; empty sends the host name
    HideComputerName bool   // send no computer name at online setup
    Logf             func(format string, args ...any) // background check-in failures
}

func (l *License) Status() Status
func (l *License) Has(feature string) bool                     // Active and the feature is licensed
func (l *License) Enter(ctx context.Context, input string) error // license key (online), renewal code or license file
func (l *License) Activate(ctx context.Context, licenseKey string) error
func (l *License) MoveHere(ctx context.Context, licenseKey string) error
func (l *License) CheckIn(ctx context.Context) error
func (l *License) Deactivate(ctx context.Context) error
func (l *License) Apply(input string) error                     // renewal code or .license file contents (offline)
func (l *License) RequestFile(licenseKey string) (name string, content []byte, err error)
func (l *License) Handler(opts PageOptions) http.Handler       // the License page
func (l *License) Close()                                       // stops the background check-in

type Status struct {
    State         State     // NotActivated, Active, Expired, WrongDevice, ClockProblem, Invalid
    LicenseID     string    // "B8Y92"
    DeviceSource  string    // "os" or "app"
    Expires       time.Time // last valid day, UTC midnight; zero if perpetual or none
    Perpetual     bool
    DaysLeft      int
    Entitlements  []string  // sorted; empty unless Active
    CanDeactivate bool      // this installation holds the license's device key and it didn't move away
    CheckedIn     time.Time // last successful check-in; zero if none
    Moved         bool      // the Manager says the license now belongs to another computer
    Canceled      bool      // the Manager says the vendor canceled the license
    Message       string    // customer-safe English
}

type Error struct { Kind Kind; Group int; Message string }
```

The trusted publisher keys are compiled into this package (`publisher.go`, from the Manager's
Settings → Signing). `-ldflags "-X github.com/aqobadi/licensekit.publisher=<value>"` replaces them, for
development builds against a development Manager. Nothing read at run time can change the trust.

`Kind` values: input (`Empty`, `BadCharacter`, `Incomplete`, `TooLong`, `Typo`, `UnsupportedFormat`,
`WrongKind`), licenses and renewals (`InvalidLicense`, `OtherComputer`, `WrongRenewal`,
`NeedsActivation`, `AlreadyApplied`, `AlreadyExpired`, `ClockWrong`, `StorageFailed`, `NeedsOnline`),
online (`Offline`, `KeyNotValid`, `KeyInUse`, `MovesExhausted`, `LicenseExpired`, `LicenseCanceled`,
`NotDeactivatable`, `RateLimited`, `ServerUnavailable`) and `Open` only (`NotConfigured`,
`BadProduct`, `DeviceUnavailable`). Every kind has a default customer-safe message.

## 2. Behavior

| Call | Behavior |
|---|---|
| `Open` | Derives the product ID and fingerprint ([PROTOCOL §3](PROTOCOL.md)), resolves the server address (an invalid one is `NotConfigured`, even when overridden), creates a missing state directory (0700) without changing an existing one's mode, and loads the saved license, renewal, last check-in and clock without trusting them. Never writes a license. |
| `Status` | Re-reads the saved files when their content changed (other processes), re-verifies, re-checks the clock and expiry. Never fails. |
| `Enter` | A license key → `Activate`; anything else → `Apply`. |
| `Activate` / `MoveHere` | Without a server: `NeedsOnline`. Challenge (and proof of work if asked, at most 24 bits) → signed request → license → saved as `Apply` does. `MoveHere` asks the Manager to move the license from the computer that holds it (once in 12 months, else `MovesExhausted`). Sends the computer name (`protocol.CleanComputerName`, at most 64 characters). Network failure: `Offline`. |
| `CheckIn` | Challenge → device-signed check-in → the license as the Manager issues it now, saved only if it verifies and ends no earlier than the saved one (a renewal code keeps applying). `moved` or `license_canceled` answers set `Status().Moved` or `Canceled`; the license keeps working until it expires. Returns nil whenever the Manager answered. Runs by itself about 10 s after `Open` and then daily, skipped while the last check-in for the license is less than 24 h old; failures retry after an hour. |
| `Deactivate` | Challenge → device-signed release → receipt verified against the trusted keys → deletes the license, renewal and check-in record. |
| `Apply` | A `.license` file: verified (PROTOCOL §6.2), refused if already expired, saved atomically; a saved renewal stays applied only if it belongs to the new license's chain. A renewal code: needs an installed license and must extend it (`AlreadyApplied` otherwise). A license key: `NeedsOnline`. A request file: `WrongKind`. Failed input never changes saved state. |
| `RequestFile` | Signs a request with the Ed25519 device key (created on first use) and a zero nonce. It carries the key's hash, never the key. The SDK does not save it. |

## 3. The License page

`lic.Handler(licensekit.PageOptions{Name, Support}) http.Handler` serves `GET /`, `POST /` (actions
`enter`, `move`, `file`, `request`, `deactivate`) and `GET /license.css`. Mount it with
`http.StripPrefix` behind the app's admin authentication. It wraps itself in
`http.CrossOriginProtection`, limits uploads to 64 KiB, uses no JavaScript and no inline styles. With a
`ServerURL` it links the offline activation page (`<ServerURL>/activate`).

## 4. licensekittest

```go
iss := licensekittest.New(t, "moro-ai")    // trust a throwaway key for this product in this test
lic := iss.Open(t, licensekit.Options{ServerURL: iss.Server(t)}) // closed when the test ends
key := iss.NewKey(licensekittest.Terms{Expires: t1, Features: []string{"export"}})
iss.Activate(t, lic, terms)                // via a request file
code, _ := iss.RenewalCode(key, t2)
iss.Renew(key, t2); iss.Cancel(key)        // seen at the next lic.CheckIn
licensekittest.UsePublisherKeys(t, "moro-ai", value) // trust a real development Manager instead
```

It panics outside `go test`. Tests that use the same product must not run in parallel. Its trust takes
precedence over `publisher.go` and `-ldflags` in tests. Its server allows one move per license and
doesn't record computer names.

## 5. Example: command-line app

See [`examples/cli`](examples/cli/main.go): `activate KEY`, `move KEY`, `apply CODE|FILE`,
`request KEY FILE`, `checkin`, `deactivate`, and the status otherwise.

# Integrate LicenseKit into a Go app

LicenseKit lets a Go app enforce product- and computer-bound licenses sold through Zurvan App Manager.
The customer enters a short license key once; the app activates online, works offline afterwards and
picks up renewals by itself whenever it is online. A computer without internet uses a request file, the
vendor's public activation page and a `.license` file instead, and renews with short codes. Staff do
everything else in the Manager.

**You need two values**, both on the product's page in Zurvan App Manager, in one ready-to-paste line:
the product's **slug** (for example `moro-ai`) and the Manager's **activation address**. Nothing else:
no file to download, no secret, no build variable, no CLI.

## 1. Add the dependency

LicenseKit needs Go **1.27.5 or newer**, supports Linux, macOS and Windows, and uses only the standard
library. Use **v0.7.0 or later** (see the [CHANGELOG](CHANGELOG.md)). From the app's module:

```sh
go get github.com/aqobadi/licensekit@latest
```

The repository is public and needs no token or `GOPRIVATE` setting.

**Why there is nothing to configure.** The publisher's public keys are compiled into LicenseKit
(`publisher.go`). Whoever chooses the trusted keys chooses who can make licenses, so an app never reads
them at run time: if it took them from an environment variable, a file or a flag, anyone running the app
could trust their own keys and sign their own licenses. When the vendor replaces a key, a new LicenseKit
release carries the new `publisher.go`; update with `go get -u github.com/aqobadi/licensekit` and
release the app. Customers notice nothing: the daily check-in brings licenses signed with the new key.

## 2. Open the license once

```go
lic, err := licensekit.Open("moro-ai", licensekit.Options{ServerURL: "https://activate.example.com"})
if err != nil {
    // *licensekit.Error: show its Message (NotConfigured, BadProduct, DeviceUnavailable, StorageFailed)
}
defer lic.Close()
```

- **The slug** identifies the product. It never changes once licenses exist.
- **`ServerURL`** is the Manager's activation address: `https://`, or `http://` for `localhost`,
  `127.0.0.1` or `[::1]` only; anything else makes `Open` fail with `NotConfigured`. It is not a secret
  (it ends up in the binary, on the License page and in request files), but nothing requires it in a
  public repository: write it in the app's own source. `LICENSEKIT_SERVER_URL` overrides it at run
  time, for example to test against a staging Manager; a wrong server can only fail, never grant a
  license. Without a `ServerURL` the app makes no network request at all: customers then use the
  activation page, license files and renewal codes.
- **Keep the `*licensekit.License`** for the life of the process; it is safe across goroutines. Handle an
  `Open` error before using it: `errors.AsType[*licensekit.Error](err)` and show its `Message`. A missing
  activation is not an error; it is `Status().State == licensekit.NotActivated`.

**Check-in.** With a `ServerURL`, `Open` starts a background check-in about ten seconds after start and
then once a day (skipped while the last one is less than a day old; a failure retries after an hour). It
brings renewals, and licenses re-signed after the vendor replaced a key, with no code in the app. It never
shortens a license and never stops a working one. Pass `Options.Logf` (for example the app's logger) to
see failures. A short-lived CLI that exits before the background check-in runs can call
`lic.CheckIn(ctx)` at the end of a command; `CheckIn` also checks immediately on demand.

**Network.** The app only ever calls `<ServerURL>/api/v1/…` over HTTPS, with a 30-second timeout, and
honors `HTTPS_PROXY` and `NO_PROXY`. Firewalls need to allow outbound HTTPS to that one address.
[SECURITY.md](SECURITY.md) lists exactly what is sent.

**Storage.** By default, per OS user and product: `licensekit/<product>` under `~/.local/share` (Linux),
`~/Library/Application Support` (macOS) or `%LOCALAPPDATA%` (Windows). It holds the license, the latest
renewal code, this installation's device key, the last check-in result and the clock check.

## 3. Servers, containers and several installations

- **`Options.StateDir`**: for a server, a container or an installation shared by several OS users, put
  the state on persistent storage that the service account can write.
- **`Options.DeviceID`**: a container's machine ID is refused (`DeviceUnavailable`). Supply a stable,
  unique ID (8–256 bytes), persisted with the state directory and different for each installation.
  Anyone who copies that ID and the state can reuse the license; that is the trade-off of containers.
  For a local web app, the machine or container running the Go process is the licensed computer.
- **Several installations.** A license key sets up **one** computer or installation at a time. A
  customer who runs the app five times (for example five Moro AI instances, each with its own term) buys
  five licenses and gets five keys; each installation has its own `StateDir` and, in containers, its own
  `DeviceID`. Staff name each license's **instance** when they sell it, for example "Branch 2".
- **`Options.ComputerName`**: at online setup the app tells the Manager a name for this installation,
  shown to staff as "Reported name" beside the instance, so a key entered on the wrong installation is
  easy to spot. The default is the host name, which in a container is usually a random ID, so pass the
  name an administrator gave this installation in the app. It is cleaned (at most 64 characters), shown
  to staff only and trusted for nothing. `Options.HideComputerName` sends none; request files carry none.

```go
lic, err := licensekit.Open("moro-ai", licensekit.Options{
    ServerURL:    "https://activate.example.com",
    StateDir:     "/data/license",
    DeviceID:     cfg.InstallationID, // stable, unique, persisted
    ComputerName: cfg.InstanceName,   // "Branch 2"
    Logf:         logger.Printf,
})
```

## 4. Add the License page

For web apps, mount the ready-made page behind the app's administrator authentication:

```go
mux.Handle("/settings/license/", http.StripPrefix("/settings/license",
    requireAdmin(lic.Handler(licensekit.PageOptions{Name: "Moro AI", Support: "Email support@example.com"}))))
```

One box takes a license key (activates online) or a renewal code (offline). The page also offers **Move
to this computer** when the key is in use elsewhere, opening a `.license` file, saving a request file when
there is no internet (with a link to `<ServerURL>/activate`) and deactivating this computer, and it says
when the license moved away or was canceled. It needs no JavaScript, serves its own stylesheet, rejects
cross-origin form posts and limits uploads to 64 KiB, so it works under a strict Content-Security-Policy.
The app's own authentication decides who can open it.

Apps without a web UI use the same calls:

| User action | Call |
|---|---|
| Enter a license key, renewal code or license file text | `lic.Enter(ctx, text)` |
| The key is in use on another computer (`KeyInUse`) and the user confirms | `lic.MoveHere(ctx, licenseKey)` |
| Open a `.license` file | `lic.Apply(string(contents))` (read at most 64 KiB) |
| No internet: save a request file | `name, content, err := lic.RequestFile(licenseKey)` |
| Give the license back before changing computers | `lic.Deactivate(ctx)` |
| Pick up a renewal now | `lic.CheckIn(ctx)` |

```go
err := lic.Enter(ctx, input)
if e, ok := errors.AsType[*licensekit.Error](err); ok && e.Kind == licensekit.KeyInUse && confirmMove() {
    err = lic.MoveHere(ctx, input)
}
if e, ok := errors.AsType[*licensekit.Error](err); ok {
    show(e.Message) // for example "There's a typo in group 3."
}
```

Show `Error.Message`, or switch on `Error.Kind` to localize. Keep license keys, codes and file contents
out of logs.

**Moves.** `MoveHere` moves the license from the computer that holds it, once in 12 months (beyond that
the vendor decides: `MovesExhausted`). The old computer keeps its license until it expires but gets no
renewals; after its next check-in, `Status().Moved` is true there. `Deactivate` on the old computer, while
it still works, frees the license without using the yearly move.

**No internet.** `RequestFile` returns a small text file (about 550 bytes) that tells the customer what
to do: open `<ServerURL>/activate` on any device with internet, enter the license key and the file, and
open the `.license` file they get on the License page. The activation page needs the key too, so the
request file alone is useless to anyone who intercepts it. Without a `ServerURL` the file says to send it
to the vendor, who turns it into a license file on the same activation page.

## 5. Enforce access where work runs

- Check `lic.Status().State == licensekit.Active` for work covered by the license, including background
  jobs and service endpoints.
- Check `lic.Has("export")` for separately sold features. The feature keys are listed on the product page.
- Keep the License page, recovery and the user's own data reachable when licensed work is blocked.
- Read `Status()` when needed rather than caching it; it reflects check-ins and renewals made by another
  process immediately. Remind the user when `!Perpetual && DaysLeft <= 30` (the License page does). A
  fixed expiry is valid through the stated UTC day.
- `Status().Moved` and `Status().Canceled` mean the license won't be renewed here; it keeps working
  until `Expires`. Tell the user, so they can contact the vendor.

| `Status().State` | Suggested behavior |
|---|---|
| `Active` | Full access. |
| `NotActivated` | Send an administrator to the License page. |
| `Expired` | Block licensed work; keep data readable and exportable. A check-in or a renewal code restores access. |
| `WrongDevice` | The saved license is for another computer: activate this one with the license key. |
| `ClockProblem` | Ask the user to correct the date and time. |
| `Invalid` | This build no longer trusts the saved license: activate again with the license key. |

## 6. Test it

`licensekittest` is a throwaway issuer and activation server, so tests need no real keys and no network:

```go
func TestLicensedExport(t *testing.T) {
    iss := licensekittest.New(t, "moro-ai")
    lic := iss.Open(t, licensekit.Options{ServerURL: iss.Server(t)})
    key := iss.NewKey(licensekittest.Terms{Expires: time.Now().AddDate(1, 0, 0), Features: []string{"export"}})
    if err := lic.Enter(t.Context(), key); err != nil {
        t.Fatal(err)
    }
    // … exercise the app with lic …
}
```

`iss.Activate(t, lic, terms)` installs a license through a request file; `iss.RenewalCode(key, expires)`
makes renewal codes; `iss.Renew(key, expires)` and `iss.Cancel(key)` change the license for the next
`lic.CheckIn`. Tests that use the same product must not run in parallel.

**Against a development Manager.** A local Manager (`zurvan-manager serve --local DIR`, or `make dev` in
the Manager's repository) has its own keys. Copy its publisher value (Settings → Signing → **Development
builds**) and run the app with

```sh
go run -ldflags "-X github.com/aqobadi/licensekit.publisher=$DEV_PUBLISHER" ./cmd/yourapp
```

That build trusts only the development Manager: production licenses don't work in it, and the other way
round. In tests, `licensekittest.UsePublisherKeys(t, "moro-ai", value)` does the same.

## 7. Upgrade from LicenseKit v0.6 or earlier

v0.7.0 is protocol v4. It needs Zurvan App Manager v0.7.0 with new keys; licenses from older Managers are
not accepted, so customers activate once more with their license keys.

1. `go get github.com/aqobadi/licensekit@v0.7.0` (or later).
2. Delete `zurvan_license.go` and any `licensekit.SetBuild` call, and remove
   `-X github.com/aqobadi/licensekit.build=…`, the `LICENSEKIT_BUILD` variable and any build argument
   from CI, Dockerfiles and Makefiles.
3. Replace `licensekit.Open("", opts)` with `licensekit.Open("<slug>", opts)` and set `opts.ServerURL`
   (both are on the product page).
4. Replace `online.Enter(ctx, lic, s)`, `online.Activate` and `online.Deactivate(ctx, lic)` with
   `lic.Enter(ctx, s)`, `lic.Activate` and `lic.Deactivate(ctx)`, and
   `licenseui.Handler(lic, licenseui.Options{…})` with `lic.Handler(licensekit.PageOptions{…})`.
5. Add `defer lic.Close()`, handle `KeyInUse` with `MoveHere` if the app has its own UI, and pass
   `Options.Logf`.

## 8. Before you release

- The app opens with its product slug and the production activation address, and a release build
  opens without `NotConfigured`.
- No `-ldflags "-X …licensekit.publisher=…"` from development is left in release builds or CI.
- Servers and containers: `StateDir` on persistent storage, a stable and unique `DeviceID` per
  installation, and a meaningful `ComputerName`.
- On each target OS or container: online activation, a move, a request file through the activation
  page, access after a restart, a renewal picked up by check-in and one by code, deactivation, and the
  messages for an invalid key.

See [SECURITY.md](SECURITY.md) for the limits of offline enforcement and what leaves the computer.

[CLI example](examples/cli) · [Web example](examples/web) · [SDK API reference](API.md) · [Copy-paste coding-agent prompt](INTEGRATION-PROMPT.md)

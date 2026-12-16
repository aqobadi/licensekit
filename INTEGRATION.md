# Integrate LicenseKit into a Go app

LicenseKit lets a Go app enforce product- and computer-bound licenses sold through Zurvan App Manager.
The customer enters a short license key once; the app activates online, works offline afterwards and
picks up renewals by itself whenever it is online. Staff do everything else in the Manager.

**You need one block of code**, shown filled in on the product's page in Zurvan App Manager. Nothing
else: no file to download, no secret, no build flag, no environment variable, no CLI.

## 1. Add the dependency

LicenseKit needs Go **1.27.5 or newer**, supports Linux, macOS and Windows, and uses only the standard
library. Use **v0.7.0 or later** (see the [CHANGELOG](CHANGELOG.md)). From the app's module:

```sh
go get github.com/aqobadi/licensekit@latest
```

The repository is public and needs no token or `GOPRIVATE` setting.

## 2. Paste the block and open the license once

Open the product in Zurvan App Manager, copy the block under **Developer setup** and paste it where the
app starts, in the process that does the licensed work:

```go
lic, err := licensekit.Open(licensekit.Config{
    Product:   "moro-ai",
    Key:       "zk1-7M2QK4…",
    ServerURL: "https://activate.example.com",
})
if err != nil {
    // *licensekit.Error: show its Message (NotConfigured, DeviceUnavailable or StorageFailed)
}
defer lic.Close()
```

- **`Product`** is the product's slug. It never changes once licenses exist.
- **`Key`** is the product's key, `zk1-` and 52 characters: a fingerprint of the product's public
  signing key. The app accepts only licenses that key signed. It is not a secret, but it is the app's
  whole trust, so it belongs in the source code exactly as copied. Never read it from a file, a flag or
  the environment: whoever could change it could sign their own licenses.
- **`ServerURL`** is the Manager's activation address: `https://`, or `http://` for `localhost`,
  `127.0.0.1` or `[::1]` only. A wrong server can only fail, never grant a license.
- A typo in any of the three makes `Open` fail with `NotConfigured`; the error names the field.
- **Keep the `*licensekit.License`** for the life of the process; it is safe across goroutines. A
  computer that isn't activated yet is not an error: it is `Status().State == licensekit.NotActivated`.

**Check-in.** `Open` starts a background check-in about ten seconds after start and then once a day
(skipped while the last one is less than a day old; a failure retries after an hour). It brings
renewals with no code in the app. It never shortens a license and never stops a working one. Pass
`Config.Logf` (for example the app's logger) to see failures. A short-lived CLI that exits before the
background check-in runs can call `lic.CheckIn(ctx)` at the end of a command.

**Network.** The app only ever calls `<ServerURL>/api/v1/…` over HTTPS, with a 30-second timeout, and
honors `HTTPS_PROXY` and `NO_PROXY`. Firewalls need to allow outbound HTTPS to that one address. The
computer needs internet to activate; after that, only to pick up renewals.
[SECURITY.md](SECURITY.md) lists exactly what is sent.

**Storage.** By default, per OS user and product: `licensekit/<product>` under `~/.local/share` (Linux),
`~/Library/Application Support` (macOS) or `%LOCALAPPDATA%` (Windows). It holds the license, this
installation's device key, the last check-in result and the clock check.

## 3. Servers, containers and several installations

Add these fields to the same `Config` when the app needs them:

- **`StateDir`**: for a server, a container or an installation shared by several OS users, put the
  state on persistent storage that the service account can write.
- **`DeviceID`**: a container's machine ID is refused (`DeviceUnavailable`). Supply a stable, unique ID
  (8–256 bytes), persisted with the state directory and different for each installation. Anyone who
  copies that ID and the state can reuse the license; that is the trade-off of containers. For a local
  web app, the machine or container running the Go process is the licensed computer.
- **Several installations.** A license key sets up **one** computer or installation at a time. A
  customer who runs the app five times (for example five Moro AI instances, each with its own term) buys
  five licenses and gets five keys; each installation has its own `StateDir` and, in containers, its own
  `DeviceID`. Staff name each license's **instance** when they sell it, for example "Branch 2".
- **`ComputerName`**: at activation the app tells the Manager a name for this installation, shown to
  staff as "Reported name" beside the instance, so a key entered on the wrong installation is easy to
  spot. The default is the host name, which in a container is usually a random ID, so pass the name an
  administrator gave this installation in the app. It is cleaned (at most 64 characters), shown to staff
  only and trusted for nothing.

```go
lic, err := licensekit.Open(licensekit.Config{
    Product:      "moro-ai",
    Key:          "zk1-7M2QK4…",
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

It shows the license, takes a license key and, when the key is in use on another computer, offers
**Move to this computer**. It says when the license moved away or was canceled. It needs no JavaScript,
serves its own stylesheet and rejects cross-origin form posts, so it works under a strict
Content-Security-Policy. The app's own authentication decides who can open it.

Apps without a web UI use the same calls:

```go
err := lic.Activate(ctx, input)
if e, ok := errors.AsType[*licensekit.Error](err); ok && e.Kind == licensekit.KeyInUse && confirmMove() {
    err = lic.MoveHere(ctx, input)
}
if e, ok := errors.AsType[*licensekit.Error](err); ok {
    show(e.Message) // for example "There's a typo in group 3."
}
```

Show `Error.Message`, or switch on `Error.Kind` to localize. Keep license keys out of logs.

**Moves.** `MoveHere` moves the license from the computer that holds it, once in 12 months (beyond that
the vendor decides: `MovesExhausted`). The old computer keeps its license until it ends but gets no
renewals; after its next check-in, `Status().Moved` is true there.

## 5. Enforce access where work runs

- Check `lic.Status().State == licensekit.Active` for work covered by the license, including background
  jobs and service endpoints.
- Check `lic.Has("export")` for separately sold features. The feature keys are listed on the product page.
- Keep the License page, recovery and the user's own data reachable when licensed work is blocked.
- Read `Status()` when needed rather than caching it; it reflects check-ins made by another process
  immediately. Remind the user when `!Perpetual && DaysLeft <= 30` (the License page does). A fixed
  expiry is valid through the stated UTC day.
- `Status().Moved` and `Status().Canceled` mean the license won't be renewed here; it keeps working
  until `Expires`. Tell the user, so they can contact the vendor.

| `Status().State` | Suggested behavior |
|---|---|
| `Active` | Full access. |
| `NotActivated` | Send an administrator to the License page. |
| `Expired` | Block licensed work; keep data readable and exportable. A renewal arrives at the next check-in. |
| `WrongDevice` | The saved license is for another computer: activate this one with the license key. |
| `ClockProblem` | Ask the user to correct the date and time. |
| `Invalid` | The saved license isn't signed by the key in this build (the vendor replaced it): activate again. |

## 6. Test it

`licensekittest` is a throwaway product key and activation server, so tests need no real keys and no
network:

```go
func TestLicensedExport(t *testing.T) {
    iss := licensekittest.New(t, "moro-ai")
    lic := iss.Open(t, licensekit.Config{}) // a new installation; empty fields come from iss.Config(t)
    key := iss.NewKey(licensekittest.Terms{Expires: time.Now().AddDate(1, 0, 0), Features: []string{"export"}})
    if err := lic.Activate(t.Context(), key); err != nil {
        t.Fatal(err)
    }
    // … exercise the app with lic …
}
```

`iss.Config(t)` returns the `Config` of a new installation (the test product's block, a temporary
`StateDir` and its own `DeviceID`) for code that calls `licensekit.Open` itself. `iss.Renew(key,
expires)` and `iss.Cancel(key)` change the license for the next `lic.CheckIn`. Its server allows one move
per license.

**Trying it for real.** Create the product in a Zurvan App Manager (a local one with
`zurvan-manager serve --local DIR` works too), paste its block, sell yourself a short license and
activate with it. A development copy needs its own `StateDir` (and `DeviceID` in a container).

## 7. Upgrade from LicenseKit v0.6 or earlier

v0.7.0 is licensing v5. It needs Zurvan App Manager v0.7.0; licenses from older Managers are not
accepted, so customers activate once more with their license keys.

1. `go get github.com/aqobadi/licensekit@v0.7.0` (or later).
2. Delete `zurvan_license.go` and any `licensekit.SetBuild` call, and remove
   `-X github.com/aqobadi/licensekit.build=…`, the `LICENSEKIT_BUILD` variable and any build argument
   from CI, Dockerfiles and Makefiles.
3. Replace `licensekit.Open("…", licensekit.Options{…})` with the block from the product's page; move
   `StateDir`, `DeviceID`, `ComputerName` and `Logf` into the same `Config`.
4. Replace `online.Enter`/`online.Activate` with `lic.Activate`, and `licenseui.Handler(lic, …)` with
   `lic.Handler(licensekit.PageOptions{…})`. Remove request files, license files, renewal codes and
   `Deactivate` from the app: renewals arrive by check-in, and moves replace deactivation.
5. Add `defer lic.Close()`, and handle `KeyInUse` with `MoveHere` if the app has its own UI.

## 8. Before you release

- The app opens with the block from the production Manager's product page, and a release build opens
  without `NotConfigured`.
- Servers and containers: `StateDir` on persistent storage, a stable and unique `DeviceID` per
  installation, and a meaningful `ComputerName`.
- On each target OS or container: activation, a move, access after a restart and offline, a renewal
  picked up by check-in, and the messages for an invalid key.

See [SECURITY.md](SECURITY.md) for the limits of offline enforcement and what leaves the computer.

[CLI example](examples/cli) · [Web example](examples/web) · [SDK API reference](API.md) · [Copy-paste coding-agent prompt](INTEGRATION-PROMPT.md)

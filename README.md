# LicenseKit

**License checks for Go apps sold through Zurvan App Manager.** Customers enter a short key once;
after that the app works offline and picks up renewals by itself whenever it is online.

- Standard library only · Go 1.27.5+ · Linux, macOS and Windows
- Nothing to configure: the publisher's public keys come with LicenseKit
- Quantum-safe signatures (Ed25519 + ML-DSA-65)
- A ready-made License page for web apps, and a test issuer for your tests

## What your customers do

| When | They |
|---|---|
| They buy | Type the license key, such as `47E6-R5Q1-6VC8-KBJT-3YHP-XCK0`. The app activates online. |
| They renew | Nothing, if the computer is online: the app checks in once a day. Offline: type a renewal code. |
| They have no internet | Save a request file, open the vendor's activation page on any device, and open the license file they get. |
| They change computers | Enter the key on the new computer and choose **Move to this computer** (once a year), or deactivate the old one first. |
| They run the app several times | Each installation has its own license key, with its own term. |

## Add it to your app

### 1. Install

```sh
go get github.com/aqobadi/licensekit@latest
```

### 2. Open the license at startup

```go
lic, err := licensekit.Open("moro-ai", licensekit.Options{ServerURL: "https://activate.example.com"})
if err != nil {
    log.Fatal(err) // *licensekit.Error: show err.Message to the user
}
defer lic.Close()
```

- `"moro-ai"` is your product's slug, shown on its page in Zurvan App Manager.
- `ServerURL` is your Manager's activation address (the same page shows the whole line). Leave it out and
  the app never goes online: customers then use license files and renewal codes only.

Keep `lic` for the life of the process; it is safe to share between goroutines. With a `ServerURL` it
checks in once a day in the background to pick up renewals; `Close` stops that.

### 3. Add the License page

For a web app, mount the ready-made page behind your admin login:

```go
page := lic.Handler(licensekit.PageOptions{Name: "Moro AI"})
mux.Handle("/settings/license/",
    http.StripPrefix("/settings/license", requireAdmin(page)))
```

No web UI? Use `lic.Enter`, `lic.MoveHere`, `lic.RequestFile` and `lic.Deactivate`
([INTEGRATION.md §4](INTEGRATION.md#4-add-the-license-page)).

### 4. Check the license where work runs

```go
if lic.Status().State != licensekit.Active {
    // pause licensed work; keep the License page and the user's data reachable
}
if lic.Has("export") {
    // a separately sold feature
}
```

<details>
<summary>Suggested behavior for each state</summary>

| `Status().State` | Suggested behavior |
|---|---|
| `Active` | Full access. Remind about renewal when `!Perpetual && DaysLeft <= 30` (the License page does). |
| `NotActivated` | Send an administrator to the License page. |
| `Expired` | Block licensed work; keep data readable and exportable. A check-in or a renewal code restores access. |
| `WrongDevice` | The saved license is for another computer: activate this one with the license key. |
| `ClockProblem` | Ask the user to correct the date and time. |
| `Invalid` | This build no longer trusts the saved license: activate again with the license key. |

`Status().Moved` and `Status().Canceled` say the license moved to another computer or was canceled; it
keeps working here until `Expires`.

</details>

### 5. Test without real keys

```go
iss := licensekittest.New(t, "moro-ai")
lic := iss.Open(t, licensekit.Options{ServerURL: iss.Server(t)})
key := iss.NewKey(licensekittest.Terms{Features: []string{"export"}})
err := lic.Enter(t.Context(), key) // activates against a throwaway server
```

That's it. Full walkthrough: [INTEGRATION.md](INTEGRATION.md). To hand the work to a coding agent:
[INTEGRATION-PROMPT.md](INTEGRATION-PROMPT.md).

## Good to know

- **Storage:** per OS user by default. Servers and installers set `Options.StateDir`.
- **Containers:** the image's machine ID is refused (`DeviceUnavailable`). Set a stable, unique
  `Options.DeviceID` (8–256 bytes) and keep it and `StateDir` on a persistent volume.
- **Computer name:** at online setup the app tells the Manager a name for the computer (the host name,
  or `Options.ComputerName`), so the vendor sees which installation holds which license. It is shown to
  staff only; `Options.HideComputerName` sends none.
- **Server address:** `LICENSEKIT_SERVER_URL` overrides `Options.ServerURL`. A fake server can only fail;
  it can't produce a license your build accepts.
- **Trust:** `publisher.go` in this module lists the publisher's public keys. Nothing at run time can
  change them. A development build can trust a development Manager instead with
  `-ldflags "-X github.com/aqobadi/licensekit.publisher=<value>"` (Settings → Signing shows the value).
- **Security:** each license is bound to one product and one computer and carries a quantum-safe
  signature. Like all offline licensing, it can't stop someone who patches your binary
  ([SECURITY.md](SECURITY.md)).

## Documentation

| Document | For |
|---|---|
| [INTEGRATION.md](INTEGRATION.md) | Step-by-step integration: containers, several installations, testing, upgrading |
| [INTEGRATION-PROMPT.md](INTEGRATION-PROMPT.md) | A prompt to give a coding agent |
| [API.md](API.md) | The complete API contract |
| [SECURITY.md](SECURITY.md) | What LicenseKit guarantees and its limits |
| [PROTOCOL.md](PROTOCOL.md) | The formats, test vectors and an independent Python verifier |
| [CHANGELOG.md](CHANGELOG.md) | Versions and what changed |

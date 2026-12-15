# LicenseKit

**License checks for Go apps sold through Zurvan App Manager.** Customers enter a short key once, online;
after that the app works offline.

- Standard library only · Go 1.27.5+ · Linux, macOS and Windows
- No secrets and no build settings: one generated, public file (`zurvan_license.go`) carries the trust
- Quantum-safe signatures (Ed25519 + ML-DSA-65)
- A ready-made License page for web apps, and a test issuer for your tests

## What your customers do

| When | They |
|---|---|
| They buy | Type the license key, such as `47E6-R5Q1-6VC8-KBJT-3YHP-XCK0`. The app activates online, once. |
| They renew | Type a renewal code. It works offline. |
| They have no internet | Save a request file and send it to you. Open the `.license` file you send back. |
| They change computers | Click **Deactivate this computer**, then enter the same key on the new one. |
| They run the app several times | Each installation has its own license key, with its own term. |

## Add it to your app

### 1. Install

```sh
go get github.com/aqobadi/licensekit@latest
```

`zurvan_license.go` (next step) needs v0.5.0 or later.

### 2. Add your product's zurvan_license.go

Download **zurvan_license.go** from your product's page in Zurvan App Manager, put it next to the app's
`main.go` and commit it. It holds only public values (root key fingerprints, the activation address and
the product) and passes them to `licensekit.SetBuild` when the app starts, so plain `go build`,
`go run` and `docker build` produce a licensed app with no CI variables or `-ldflags`.

Without it, `Open` reports `NotConfigured`, so an unlicensed build can't ship by accident. To build
against another Manager (for example a local one), `-ldflags "-X github.com/aqobadi/licensekit.build=…"`
overrides the file. Details: [INTEGRATION.md §2](INTEGRATION.md#2-add-zurvan_licensego-once-committed-with-the-app).

### 3. Open the license at startup

```go
lic, err := licensekit.Open("", licensekit.Options{})
if err != nil {
    log.Fatal(err) // *licensekit.Error: show err.Message to the user
}
```

Keep `lic` for the life of the process; it is safe to share between goroutines.

### 4. Add the License page

For a web app, mount the ready-made page behind your admin login:

```go
page := licenseui.Handler(lic, licenseui.Options{Name: "Example App"})
mux.Handle("/settings/license/",
    http.StripPrefix("/settings/license", requireAdmin(page)))
```

No web UI? Use `online.Enter`, `lic.Apply`, `lic.RequestFile` and `online.Deactivate`
([INTEGRATION.md §4](INTEGRATION.md#4-add-the-license-page)).

### 5. Check the license where work runs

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
| `Expired` | Block licensed work; keep data readable and exportable. A renewal code restores access. |
| `WrongDevice` | The saved license is for another computer: activate this one with the license key. |
| `ClockProblem` | Ask the user to correct the date and time. |
| `Invalid` | This build no longer trusts the saved license: activate again with the license key. |

</details>

### 6. Test without real keys

```go
iss := licensekittest.New(t, "")
lic := iss.Open(t, licensekit.Options{ServerURL: iss.Server(t)})
key := iss.NewKey(licensekittest.Terms{Features: []string{"export"}})
err := online.Enter(t.Context(), lic, key) // activates against a throwaway server
```

That's it. Full walkthrough: [INTEGRATION.md](INTEGRATION.md). To hand the work to a coding agent:
[INTEGRATION-PROMPT.md](INTEGRATION-PROMPT.md).

## Good to know

- **Storage:** per OS user by default. Servers and installers set `Options.StateDir`.
- **Containers:** the image's machine ID is refused (`DeviceUnavailable`). Set a stable, unique
  `Options.DeviceID` (8–256 bytes) and keep it and `StateDir` on a persistent volume.
- **Computer name:** at online setup the app tells the Manager a name for the computer (the host name,
  or `Options.ComputerName`), so the vendor sees which installation holds which license. In containers,
  where the host name is a random ID, pass the installation's own name. It is shown to staff only;
  `Options.HideComputerName` sends none.
- **Server address:** override it with `Options.ServerURL` or `LICENSEKIT_SERVER_URL`. A fake server
  can only fail; it can't produce a license your build accepts.
- **Security:** each license is bound to one product and one computer and carries a quantum-safe
  signature. Like all offline licensing, it can't stop someone who patches your binary
  ([SECURITY.md](SECURITY.md)).

## Documentation

| Document | For |
|---|---|
| [INTEGRATION.md](INTEGRATION.md) | Step-by-step integration: the build file, containers, several installations, testing |
| [INTEGRATION-PROMPT.md](INTEGRATION-PROMPT.md) | A prompt to give a coding agent |
| [API.md](API.md) | The complete API contract |
| [SECURITY.md](SECURITY.md) | What LicenseKit guarantees and its limits |
| [PROTOCOL.md](PROTOCOL.md) | The formats, test vectors and an independent Python verifier |
| [CHANGELOG.md](CHANGELOG.md) | Versions and what changed |

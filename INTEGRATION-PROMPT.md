# Coding-agent prompt for a LicenseKit integration

Copy the block into your coding agent in the consuming app's repository. Fill in what you know; the agent
infers routine choices from the app and flags anything that needs an owner decision.

```text
Integrate LicenseKit into this Go application and verify it through the app's normal entry points.

Project details
- LicenseKit version (v0.7.0 or later):
- The block from the product's page in Zurvan App Manager (Developer setup), pasted as is:

- Features to protect and their keys (leave empty if the license grants the whole app):
- Target environments (native OS, local web app, container, or server):
- Installations per customer (one, or several such as one per branch) and the app's own name for an
  installation, if it has one:
- Product policy for access to existing data when licensed work is unavailable:
- What customers see for support (leave empty for "contact us"):

Read README.md, INTEGRATION.md, API.md and SECURITY.md in the public repository
github.com/aqobadi/licensekit at that version, and use the SDK source and examples/ as the reference.
Inspect this application's layout, Go toolchain, build scripts, CI, Dockerfile, startup and shutdown,
UI, background jobs and tests before choosing integration points.

The app needs only the SDK and the block. There is no file to download, no secret, no build flag, no
environment variable and no CLI.

1. Dependency: go get github.com/aqobadi/licensekit@<version>. LicenseKit needs Go 1.27.5 or later;
   if the app's go.mod or CI uses an older Go, say so and propose the toolchain change rather than
   working around it.
2. Open: paste the block (licensekit.Open(licensekit.Config{Product, Key, ServerURL})) once, in the
   process that does the licensed work, reuse the returned *License everywhere and call Close on
   shutdown. Keep Product, Key and ServerURL as literal values in the source, exactly as given: the
   Key is the app's whole trust, so never read it (or the others) from environment variables, files,
   flags or the network. Handle Open errors with errors.AsType[*licensekit.Error] and show its
   Message. Pass the app's logger as Config.Logf. A short-lived CLI that exits within seconds also
   calls lic.CheckIn(ctx) at the end of a command, because the background check-in starts about ten
   seconds after Open.
3. Servers and containers: set Config.StateDir on persistent storage and a stable, unique
   Config.DeviceID per installation, persisted with it, and say which OS account owns the state. If
   the app has its own name for an installation, pass it as Config.ComputerName so staff see it;
   otherwise the host name is sent, which in containers is usually a random ID. The app needs
   outbound HTTPS to the activation address only (HTTPS_PROXY is honored), once to activate and then
   to pick up renewals.
4. Remove leftovers from LicenseKit v0.6 and earlier: zurvan_license.go, licensekit.SetBuild,
   -X github.com/aqobadi/licensekit.build=…, the LICENSEKIT_BUILD variable and build arguments, the
   online and licenseui packages, licensekit.Options, request files, license files, renewal codes,
   Apply, Enter, RequestFile and Deactivate.
5. License page for administrators. For a web app, mount
   lic.Handler(licensekit.PageOptions{Name: "<product name>", Support: "<support text>"})
   under the app's existing administrator authentication with http.StripPrefix. For other apps, build
   the same flow: lic.Activate with the license key; on a KeyInUse error ask the user to confirm,
   then lic.MoveHere with the same key. Show Error.Message, or switch on Error.Kind to localize. Keep
   license keys out of logs.
6. Enforce access where work runs: lic.Status().State == licensekit.Active for licensed work, including
   background jobs and service endpoints; lic.Has("<key>") for separately sold features. Read Status()
   when needed instead of caching it. Keep the License page, recovery and the user's own data reachable
   when work is blocked, per the product policy. Show a renewal reminder when
   !Perpetual && DaysLeft <= 30 (the License page does), and tell the user when Status().Moved or
   Status().Canceled is set (the license keeps working until Expires but won't be renewed).
7. Test with licensekittest, with no real keys and no network: iss := licensekittest.New(t, "<slug>");
   iss.Open(t, licensekit.Config{}) for a new installation, or iss.Config(t) where the app calls
   licensekit.Open itself; iss.NewKey for license keys; iss.Renew and iss.Cancel followed by
   lic.CheckIn for check-ins. Don't run tests for the same product in parallel. Cover: not activated,
   activation, KeyInUse and a move, restart, a renewal by check-in, expiry, cancellation, invalid and
   mistyped keys, enabled and disabled features. Run the app's normal build, vet and tests.

Deliver working code, the License page, and a short integration note listing: where Open is called and
where the license is enforced; where state is stored and which account owns it; where DeviceID and
ComputerName come from; any v0.6 wiring removed; and what the owner must confirm before release (the
block from the production Manager, and the checks in INTEGRATION.md §8 on each target OS or container).
Report commands and results truthfully and list anything not verified, for example native macOS or
Windows, or a real container deployment.
```

[Developer integration guide](INTEGRATION.md)

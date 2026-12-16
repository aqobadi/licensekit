# Coding-agent prompt for a LicenseKit integration

Copy the block into your coding agent in the consuming app's repository. Fill in what you know; the agent
infers routine choices from the app and flags anything that needs an owner decision.

```text
Integrate LicenseKit into this Go application and verify it through the app's normal entry points.

Project details
- LicenseKit version (v0.7.0 or later):
- The line from the product's page in Zurvan App Manager (it holds the product slug and the
  activation address):  licensekit.Open("<slug>", licensekit.Options{ServerURL: "<address>"})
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

The app needs only the SDK. There is no file to download, no secret, no build variable and no CLI:
the publisher's public keys are compiled into LicenseKit.

1. Dependency: go get github.com/aqobadi/licensekit@<version>. LicenseKit needs Go 1.27.5 or later;
   if the app's go.mod or CI uses an older Go, say so and propose the toolchain change rather than
   working around it.
2. Open: call licensekit.Open("<slug>", licensekit.Options{ServerURL: "<address>", ...}) once, in the
   process that does the licensed work, reuse the returned *License everywhere and call Close on
   shutdown. Write the slug and address in this app's source exactly as given (https only; plain http
   is accepted for localhost alone). LICENSEKIT_SERVER_URL may override the address at run time for
   testing; never read trusted keys or a publisher value from environment variables, files or flags.
   Handle Open errors with errors.AsType[*licensekit.Error] and show its Message. Pass the app's logger
   as Options.Logf. A short-lived CLI that exits within seconds also calls lic.CheckIn(ctx) at the end
   of a command, because the background check-in starts about ten seconds after Open.
3. Servers and containers: set Options.StateDir on persistent storage and a stable, unique
   Options.DeviceID per installation, persisted with it, and say which OS account owns the state. If
   the app has its own name for an installation, pass it as Options.ComputerName so staff see it;
   otherwise the host name is sent, which in containers is usually a random ID. The app needs
   outbound HTTPS to the activation address only (HTTPS_PROXY is honored).
4. Remove leftovers from LicenseKit v0.6 and earlier: zurvan_license.go, licensekit.SetBuild,
   -X github.com/aqobadi/licensekit.build=…, the LICENSEKIT_BUILD variable and build arguments, the
   online and licenseui packages, and licensekit.Open("", …). Never add
   -X github.com/aqobadi/licensekit.publisher=… to release builds or CI; it is for development
   Managers only.
5. License page for administrators. For a web app, mount
   lic.Handler(licensekit.PageOptions{Name: "<product name>", Support: "<support text>"})
   under the app's existing administrator authentication with http.StripPrefix. For other apps, build
   the same flow: lic.Enter (license key, renewal code or license file text); on a KeyInUse error ask
   the user to confirm, then lic.MoveHere with the same key; lic.Apply for .license file contents
   (read at most 64 KiB); lic.RequestFile when there is no internet (the file tells the customer to
   open <address>/activate on any device); lic.Deactivate. Show Error.Message, or switch on
   Error.Kind to localize. Keep license keys, codes and file contents out of logs.
6. Enforce access where work runs: lic.Status().State == licensekit.Active for licensed work, including
   background jobs and service endpoints; lic.Has("<key>") for separately sold features. Read Status()
   when needed instead of caching it. Keep the License page, recovery and the user's own data reachable
   when work is blocked, per the product policy. Show a renewal reminder when
   !Perpetual && DaysLeft <= 30 (the License page does), and tell the user when Status().Moved or
   Status().Canceled is set (the license keeps working until Expires but won't be renewed).
7. Test with licensekittest, with no real keys and no network: licensekittest.New(t, "<slug>") and
   iss.Open with iss.Server(t) for online activation; iss.Activate for request-file activation;
   iss.RenewalCode for codes; iss.Renew and iss.Cancel followed by lic.CheckIn for check-ins. Don't
   run tests for the same product in parallel. Cover: not activated, online activation, KeyInUse and
   a move, request-file activation, restart, a renewal by check-in and by code, expiry, cancellation,
   deactivation, invalid and mistyped keys, enabled and disabled features. Run the app's normal build,
   vet and tests.

Deliver working code, the License page, and a short integration note listing: where Open is called and
where the license is enforced; where state is stored and which account owns it; where DeviceID and
ComputerName come from; any v0.6 wiring removed; and what the owner must confirm before release (the
production activation address, a LicenseKit release that carries the production publisher keys, and the
checks in INTEGRATION.md §8 on each target OS or container). Report commands and results truthfully and
list anything not verified, for example native macOS or Windows, or a real container deployment.
```

[Developer integration guide](INTEGRATION.md)

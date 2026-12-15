# Coding-agent prompt for a LicenseKit integration

Copy the block into your coding agent in the consuming app's repository. Fill in what you know; the agent infers routine choices from the app and flags anything that needs an owner decision.

```text
Integrate LicenseKit into this Go application and verify it through the app's normal entry points.

Project details
- LicenseKit version (v0.5.0 or later):
- Features to protect and their keys (leave empty if the license grants the whole app):
- Target environments (native OS, local web app, container, or server):
- Installations per customer (one, or several such as one per branch) and the app's own name for an
  installation, if it has one:
- Product policy for access to existing data when licensed work is unavailable:
- What customers see for support (leave empty for "contact us"):

Read README.md, INTEGRATION.md and API.md in the public repository
github.com/aqobadi/licensekit at that version, and use the SDK source and examples as the
reference. Inspect this application's layout, Go toolchain, build scripts, Dockerfile, startup, UI,
background jobs and tests before choosing integration points.

The app needs only the SDK and the generated zurvan_license.go. There is no bundle file, no secret, no build variable and no CLI.
1. go get github.com/aqobadi/licensekit@<version> (Go 1.27.5 or later).
2. Call licensekit.Open("", licensekit.Options{...}) once in the process that does the
   licensed work, and reuse the returned *License. Handle Open errors with errors.As on
   *licensekit.Error and show its Message. For servers and containers, set Options.StateDir on
   persistent storage and a stable, unique Options.DeviceID per installation, persisted with it.
   Say which OS account owns the state. If the app has its own name for an installation (a site or
   instance name in its settings), pass it as Options.ComputerName so staff see it after online
   setup; otherwise the host name is sent. In containers the host name is usually a random ID.
3. Licensing settings come from one generated file, zurvan_license.go, which the owner downloads
   from the product page in the Manager. Ask for it if it isn't in the repository; never write or
   guess its contents. Commit it next to main.go (package main). It calls licensekit.SetBuild from
   func init with public values only, so plain go build, go run, Docker and CI builds need no
   variables or -ldflags. Remove any existing -X github.com/aqobadi/licensekit.build=… from the
   Makefile, scripts, CI and Dockerfile once the file is committed. Never call SetBuild yourself and
   never read trust from environment variables, files or flags at run time.
   Automated tests use licensekittest and need no build value.
4. Give administrators the License page. For a web app, mount
   licenseui.Handler(lic, licenseui.Options{Name: "<product name>", Support: "<support text>"})
   under the app's existing administrator authentication with http.StripPrefix. For other apps,
   build the same flow with online.Enter (license key or renewal code), lic.Apply (.license file
   contents, bounded to 64 KiB), lic.RequestFile (no internet) and online.Deactivate (move).
   Keep license keys, codes and file contents out of logs.
5. Enforce access where work runs: lic.Status().State == licensekit.Active for licensed work,
   including background jobs and service endpoints; lic.Has("<key>") for separately sold features.
   Keep the License page, recovery and the user's own data reachable when work is blocked, per the
   product policy. Show a renewal reminder when !Perpetual && DaysLeft <= 30 (the License page does).
6. Test with licensekittest (no real keys, no network): licensekittest.New(t, "") with
   iss.Server(t) for online activation, iss.Activate for file activation, iss.RenewalCode for
   renewals. Cover: not activated, online activation, request-file activation, restart, renewal,
   expiry, deactivation and activation on another computer, invalid and mistyped keys, enabled and
   disabled features. Run the app's normal build and tests. If a development Manager is available,
   also build once with its build value via -ldflags (it overrides zurvan_license.go) and activate.

Deliver working code, the License page, and a short integration note listing where access is
enforced, where state is stored, where DeviceID and ComputerName come from, whether
zurvan_license.go is committed (or that the owner must download it from the product page), any
-ldflags or LICENSEKIT_BUILD wiring removed, and what the owner must provide before release. Report commands and results truthfully and list anything not
verified (for example native macOS or Windows, or a real container deployment).
```

[Developer integration guide](INTEGRATION.md)

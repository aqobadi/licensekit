# Changelog

LicenseKit follows semantic versioning; install a release with
`go get github.com/aqobadi/licensekit@vX.Y.Z`. Before 1.0, a minor release may change the API; the notes say so.

## Unreleased

## v0.7.1 — 2026-12-16

- **From the code review:** a check-in answer for the license that was installed when it left no longer
  overwrites, or marks as moved, a license activated while it was on its way; the SDK never follows a
  redirect, so a license key can't be resent to another host; and two OS users on one computer both keep
  getting renewals (with Zurvan App Manager v0.7.1).
- Activation saves the license and its check-in in one step, so the background check-in never runs a
  second time right after an activation (it showed as a flaky `TestBackgroundCheckIn` in CI).

## v0.7.0 — 2026-12-15

**Breaking: licensing v5, rebuilt for simplicity** (needs Zurvan App Manager v0.7.0; customers activate
once more). See INTEGRATION.md §7 to upgrade.

- **One block from the product's page is the whole setup:**
  `licensekit.Open(licensekit.Config{Product, Key, ServerURL})`. Each product has its own key, and the
  app names it with a short key string (`zk1-…`) in its source. No `publisher.go`, no `zurvan_license.go`,
  no `SetBuild`, no `LICENSEKIT_BUILD`, no `-ldflags`, no environment variables. `Options` is now
  `Config`, which also holds `StateDir`, `DeviceID`, `ComputerName` and `Logf`.
- **Online once, then offline.** Customers activate with the license key once; renewals arrive by the
  daily check-in. Request files, license files, renewal codes, `Apply`, `Enter`, `RequestFile` and
  `Deactivate` are gone; `MoveHere` (once a year) replaces deactivation. `CheckIn`, `Close`,
  `Status.CheckedIn`, `Status.Moved` and `Status.Canceled` are new.
- **One package.** `online` and `licenseui` are gone: `lic.Activate`, `lic.MoveHere` and
  `lic.Handler(PageOptions{…})` replace them. The License page is one key box and Move here.
- **Protocol v5** (PROTOCOL.md): licenses (`0x34`) carry the product's public key and one quantum-safe
  hybrid signature; requests `0x5B`, check-ins `0x5C`, Ed25519 device keys. v2–v4 objects and renewal
  codes are `UnsupportedFormat`. A v0.6 device key is replaced on first use.
- Error kinds: `WrongKind`, `OtherComputer`, `WrongRenewal`, `NeedsActivation`, `AlreadyApplied`,
  `AlreadyExpired`, `NeedsOnline`, `NotDeactivatable` and `BadProduct` are gone (`BadProduct` is now
  `NotConfigured`, naming the field).
- `licensekittest`: `New` makes a product key and starts the server; `Config(t)`, `Open(t, Config)`,
  `Renew` and `Cancel`. `Activate`, `LicenseFile`, `RenewalCode`, `Server` and `UseBuildSetting` are gone.

## v0.6.0 — 2026-12-14

- Docs: the README puts `zurvan_license.go` right after installing; INTEGRATION.md covers Docker and
  upgrading from `-ldflags`, several installations per customer with `ComputerName`, and a release
  checklist; SECURITY.md lists exactly what leaves the computer; API.md documents `SetBuild`; the
  coding-agent prompt asks about installations and no longer wires `-ldflags`.
- Internal: code and the CLI example modernized with `go fix` (`errors.AsType`, `slices.Contains`,
  range-over-int loops, `strings.Cut`). No API or behavior change; the spec vectors are unchanged.

## v0.5.0 — 2026-12-13

- `Options.ComputerName` and `Options.HideComputerName`: at online setup the app reports a name for the
  computer (by default its host name) so staff can tell a customer's installations apart. It is sent only
  to a Manager whose challenge says it accepts it (`computer_name`), so new apps still activate against
  older Managers. Not signed, never trusted. Request files are unchanged and carry no name.
- `protocol.CleanComputerName` and `protocol.MaxComputerName`; `ChallengeResponse.ComputerName` and
  `SetupRequest.ComputerName` (optional JSON fields, PROTOCOL.md §10).

- `licensekit.SetBuild(value)` compiles the licensing configuration in from source: the
  `zurvan_license.go` file from the product page calls it from `func init`, so plain `go build`,
  `go run` and Docker builds are licensed with no `-ldflags`. It accepts a value only from a package
  initializer, before the first `Open`, and only one value; otherwise `Open` returns `NotConfigured`
  with the reason. `-ldflags "-X github.com/aqobadi/licensekit.build=…"` still works and takes
  precedence. No protocol change.

## v0.4.0 — 2026-12-13

- Requires Go 1.27.5 or newer (security fixes to `net/http`, `mime/multipart` and `encoding/json`). No API,
  protocol or behavior change.

## v0.3.0 — 2026-12-13

- The Manager is now called Zurvan App Manager; the docs say so. No API, protocol or behavior change.

## v0.2.0 — 2026-12-13

**Breaking: quantum-safe signatures (protocol v3).** Rebuild apps with a new `LICENSEKIT_BUILD` value from a
Manager with new keys.

- Every key and signature is a hybrid of Ed25519 and ML-DSA-65 (FIPS 204, Go's `crypto/mldsa`); both must
  verify. New formats: certificate `0x42`, license `0x32`, request `0x54`, release `0x55`, receipt `0x56`.
  Protocol v2 objects are rejected as `UnsupportedFormat`. License keys and renewal codes are unchanged.
- The build setting lists root hashes (`h1:…`) instead of Ed25519 keys (`r1:…`); an old value is refused
  with a message to copy it again from the Manager. Its length is unchanged.
- `device.key` holds a 64-byte hybrid seed; a v0.1 device key is replaced when one is next needed.
- License files are larger (about 25 KB): the saved-state read limit rises from 16 KiB to 64 KiB and the
  activation API body limit from 8 KiB to 32 KiB.
- `Open` returns `NotConfigured` with a clear reason in a build whose Go cryptography has no ML-DSA
  (`GOFIPS140=v1.0.0`).
- `protocol`: new `PublicKey`, `PrivateKey`, `GenerateKey`, `NewPrivateKey`, `RootHash`,
  `CryptoAvailable` and `ErrNoMLDSA`; `Trust.Roots` holds root hashes; `Release.Receipt` returns an error.
- README rewritten as a short step-by-step guide.
- `spec/verify.py` verifies ML-DSA-65 itself (FIPS 204, standard library only); full vector bytes are in
  `spec/vectors.txt`.

## v0.1.3 — 2026-11-26

## v0.1.2 — 2026-11-25

- `Open("", opts)` gets its product identity from `LICENSEKIT_BUILD`. Explicit slugs and legacy build values remain supported.
- INTEGRATION.md §2 "On your computer": run apps locally by exporting `LICENSEKIT_BUILD` and `GOFLAGS`; the agent prompt covers it too.
- INTEGRATION.md §2: where to set `LICENSEKIT_BUILD` in GitHub Actions, Docker, Coolify and Compose.
- The "not configured" error names `LICENSEKIT_BUILD`; shorter texts on the License page.

## v0.1.1 — 2026-11-25

First public release. (v0.1.0 was an internal version under an older module path; it isn't available here.)

- `licensekit.Open(slug, opts)`, `Status`, `Has`, `Apply` (renewal codes and `.license` files) and
  `RequestFile` (for computers without internet). No network access in the core package.
- Trust from one build setting: `-ldflags "-X github.com/aqobadi/licensekit.build=…"`. A build without it
  reports `NotConfigured`.
- `online`: activate with a 24-character license key, deactivate to move to another computer.
- `licenseui`: a drop-in License page (no JavaScript, cross-origin protected).
- `licensekittest`: a throwaway issuer and activation server for tests.
- Protocol v2 ([PROTOCOL.md](PROTOCOL.md)) with test vectors and an independent Python verifier.

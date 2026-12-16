# Changelog

LicenseKit follows semantic versioning; install a release with
`go get github.com/aqobadi/licensekit@vX.Y.Z`. Before 1.0, a minor release may change the API; the notes say so.

## Unreleased

**Breaking: protocol v4, one package, nothing to configure** (needs Zurvan App Manager with protocol v4
and new keys; customers activate once more). See INTEGRATION.md §7 to upgrade.

- **The publisher's public keys come with LicenseKit** (`publisher.go`): no `zurvan_license.go`, no
  `SetBuild`, no `LICENSEKIT_BUILD`. `Open("<slug>", Options{ServerURL: "<activation address>"})` is the
  whole setup; without a `ServerURL` the app never goes online. `-ldflags -X …/licensekit.publisher=…`
  points a development build at a development Manager.
- **One package.** `online` and `licenseui` are gone: `lic.Enter`, `lic.Activate`, `lic.Deactivate` and
  `lic.Handler(PageOptions{…})` replace them. `protocol` stays free of networking.
- **Daily check-in.** With a `ServerURL`, the app checks in shortly after `Open` and once a day, and saves
  the license the Manager issues now: renewals and re-signed licenses arrive without codes. It never
  shortens a license. `CheckIn`, `Close`, `Options.Logf`, `Status.CheckedIn`, `Status.Moved` and
  `Status.Canceled` are new.
- **Move here.** `MoveHere` moves a license from the computer that holds it, once a year; the License page
  offers **Move to this computer** after `KeyInUse`.
- **Smaller formats.** Licenses carry one hybrid signature and name their key: about 3.5 KB instead of
  25–40 KB. Device keys are Ed25519; a request is 201 bytes. Formats `0x33`, `0x57`–`0x5A`
  (PROTOCOL.md); v3 objects are `UnsupportedFormat`. A v0.6 device key is replaced on first use.
- The License page links the vendor's offline activation page (`<ServerURL>/activate`) for computers
  without internet; request files go there instead of to staff.
- Request files say what to do with them: open `<ServerURL>/activate` with the license key, or, without
  a `ServerURL`, send the file to the vendor.
- Docs: INTEGRATION.md reorganized (servers and containers get their own section, the move flow in code,
  network and proxy needs, the development Manager under testing); the coding-agent prompt follows it.
- `licensekittest`: `New` needs the product slug; `UsePublisherKeys`, `Renew` and `Cancel` are new;
  `UseBuildSetting` is gone. Its server answers check-ins and allows one move.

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

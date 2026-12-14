# Changelog

LicenseKit follows semantic versioning; install a release with
`go get github.com/aqobadi/licensekit@vX.Y.Z`. Before 1.0, a minor release may change the API; the notes say so.

## Unreleased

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

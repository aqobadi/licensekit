# Security

## What LicenseKit guarantees (on an unmodified app build)

- **Licenses can't be forged, even with a quantum computer.** Each product has its own signing key, a
  hybrid of Ed25519 and ML-DSA-65 (FIPS 204), and every license signature must verify with both halves:
  forging one needs a quantum computer *and* a break of ML-DSA.
- **The app trusts exactly one key, written in its source.** `Config.Key` is a SHA-256 fingerprint of
  the product's public key; a license must carry the key that matches it and verify with it. Nothing
  read at run time (files, environment, network) can add or change a trusted key.
- **A license works on one product and one computer.** The product and the computer's fingerprint are
  signed.
- **Saved state can't be edited into a better license.** Everything saved is re-verified on every load.
- **The activation server can't be impersonated.** A fake server can't produce a license the app
  accepts; it can only fail. A check-in never shortens a saved license.
- **No secret lives in this SDK or in apps.** Publishing this code, or an app's product key, doesn't
  weaken it.

## What leaves the computer

Only to the app's `ServerURL`, over HTTPS:

- **Activation and moves:** the license key; a request signed by this installation's Ed25519 device key
  holding the product ID, a hashed fingerprint of the machine (never the raw machine ID) and whether it
  came from the OS or the app, the device's public key, the key's hash and the time; the LicenseKit
  version and product (in the User-Agent); and a **computer name**: the host name, or
  `Config.ComputerName`. The name is shown to the vendor's staff and trusted for nothing.
- **Check-in** (about once a day while the app runs): the product ID, the license ID, the hashed
  fingerprint, the device's public key and a device signature. The Manager records when the computer
  last checked in.
- LicenseKit sends nothing else; an app's own update checks are the app's.

## Honest limits

- A computer needs internet once, to activate.
- An app built with Go's frozen FIPS 140-3 module v1.0.0 (`GOFIPS140=v1.0.0`) has no ML-DSA and
  refuses to start licensing (`NotConfigured`). Build with Go's default cryptography or FIPS module
  v1.26.0 or later.
- Patching the app's binary bypasses every check (true of all offline licensing).
- Expiry holds only against an honest clock. A clock moved back more than 48 hours, or before the
  license was issued, is detected; a clock held still is not.
- A computer keeps its license until its current end date even after the license moves away or is
  canceled; check-in only reports it. It isn't renewed.
- Anyone holding a license key can move its license to their computer once a year. The vendor sees
  every move and can replace the key.
- A stolen product key can sign licenses for that product until apps ship with the new block after the
  vendor replaces the key.
- A faithful disk or VM clone shares the license. In containers, copying the `DeviceID` and the state
  directory together shares it too.

## Reporting a vulnerability

Please report privately through GitHub: **Security → Report a vulnerability** on this repository. Don't
open a public issue for security problems.

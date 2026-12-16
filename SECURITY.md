# Security

## What LicenseKit guarantees (on an unmodified app build)

- **Licenses can't be forged, even with a quantum computer.** Every publisher key is a hybrid of Ed25519
  and ML-DSA-65 (FIPS 204), and every license and receipt signature must verify with both: forging one
  needs a quantum computer *and* a break of ML-DSA. The publisher's public keys are compiled into
  LicenseKit (`publisher.go`, or `-ldflags` for development builds); nothing read at run time can add
  one.
- **A license works on one product and one computer.** The product and the computer's fingerprint are
  signed; a renewal code is bound to the computer it was made for.
- **Saved state can't be edited into a better license.** Everything saved is re-verified on every load.
- **The activation server can't be impersonated.** A fake server can't produce a license or receipt the
  app accepts; it can only fail. A check-in never shortens a saved license.
- **No secret lives in this SDK or in apps.** Publishing this code doesn't weaken it.

## What leaves the computer

Nothing leaves the computer when the app has no `ServerURL`. With one:

- **Online setup and moves** (over HTTPS): the license key; a request signed by this installation's
  Ed25519 device key holding the product ID, a hashed fingerprint of the machine (never the raw machine
  ID) and whether it came from the OS or the app, the device's public key, the key's hash and the time;
  the LicenseKit version and product (in the User-Agent); and a **computer name**: the host name, or
  `Options.ComputerName`. The name is shown to the vendor's staff and trusted for nothing.
  `Options.HideComputerName` sends none.
- **Check-in** (about once a day while the app runs): the product ID, the license ID, the hashed
  fingerprint, the device's public key and a device signature. The Manager records when the computer
  last checked in.
- **Deactivation:** the same fields as a check-in.
- **Request files** (no internet): the same signed request, without the license key and without a
  computer name. They contain no personal data.
- Renewal codes and license files only travel to the computer. LicenseKit sends nothing else; an app's
  own update checks are the app's.

## Honest limits

- An app built with Go's frozen FIPS 140-3 module v1.0.0 (`GOFIPS140=v1.0.0`) has no ML-DSA and
  refuses to start licensing (`NotConfigured`). Build with Go's default cryptography or FIPS module
  v1.26.0 or later.
- Patching the app's binary bypasses every check (true of all offline licensing).
- Expiry holds only against an honest clock. A clock moved back more than 48 hours, or before the
  license was issued, is detected; a clock held still is not.
- A computer keeps its license until its current expiry even after the vendor releases it, the
  customer moves it, or the vendor cancels it; check-in only reports it. It can't be renewed.
- Anyone holding a license key can move its license to their computer once a year. The vendor sees
  every move and can replace the key.
- A stolen active publisher key can sign licenses until apps update to a LicenseKit release that no
  longer trusts it.
- A faithful disk or VM clone shares the license. In containers, copying the `DeviceID` and the state
  directory together shares it too.

## Reporting a vulnerability

Please report privately through GitHub: **Security → Report a vulnerability** on this repository. Don't
open a public issue for security problems.

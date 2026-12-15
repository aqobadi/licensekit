# Security

## What LicenseKit guarantees (on an unmodified app build)

- **Licenses can't be forged, even with a quantum computer.** Every key is a hybrid of Ed25519 and
  ML-DSA-65 (FIPS 204), and every signature must verify with both: forging one needs a quantum computer
  *and* a break of ML-DSA. A license is signed by a signing key that the app's trusted roots certify.
  The roots are compiled into the app (the generated `zurvan_license.go`, or `-ldflags`); nothing read
  at run time can add one. `SetBuild` accepts a value only from a package initializer, before the first
  `Open`.
- **A license works on one product and one computer.** The product and the computer's fingerprint are
  signed; a renewal code is bound to the computer it was made for.
- **Saved state can't be edited into a better license.** Everything saved is re-verified on every load.
- **The activation server can't be impersonated.** A fake server can't produce a license or receipt the
  app accepts; it can only fail.
- **No secret lives in this SDK or in apps.** Publishing this code doesn't weaken it.

## What leaves the computer

- **Online setup** (once per computer, over HTTPS): the license key; a request signed by this
  installation's device key holding the product ID, a hashed fingerprint of the machine (never the raw
  machine ID) and whether it came from the OS or the app, the device's public key, the key's hash and
  the time; the LicenseKit version and product (in the User-Agent); and a **computer
  name**: the host name, or `Options.ComputerName`. The name is shown to the vendor's staff and trusted
  for nothing. `Options.HideComputerName` sends none.
- **Deactivation:** the product ID, the license ID, the hashed fingerprint, the device's public key
  and a device signature.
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
- A computer that never goes online again keeps its license until its current expiry, even after the
  vendor releases it or cancels the license. It can't be renewed.
- A faithful disk or VM clone shares the license. In containers, copying the `DeviceID` and the state
  directory together shares it too.

## Reporting a vulnerability

Please report privately through GitHub: **Security → Report a vulnerability** on this repository. Don't
open a public issue for security problems.

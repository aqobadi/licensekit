# Rules for this repository

`github.com/aqobadi/licensekit` is the **public** LicenseKit SDK: Go, standard library only,
Go 1.27.5+. Start with [README.md](README.md); the formats are in [PROTOCOL.md](PROTOCOL.md) and the
API in [API.md](API.md).

## This repository is public

**Never add anything secret or sensitive**, in code, tests, docs, examples, file names or commit
messages:

- private keys, seeds, passphrases, tokens, passwords or `.age`, `.pem`, `.key`, `.env` files;
- a real Manager's activation address, or real license keys, renewal codes, license or request files;
- customer, staff or company data: names, email addresses, domains, host names, server addresses;
- links to private repositories, internal documents or internal tickets;
- compiled binaries, databases, backups or logs.

Use `example.com`, `example-app` and the published test vectors instead. `make public-check` (run by
the publishing workflow) rejects the patterns it can recognize; it can't recognize everything, so check
each change yourself.

The one real value this repository carries is `publisher.go`: the publisher's **public** keys, as
Zurvan App Manager writes it (owner decision, 2026-12-14). Public keys only verify; private keys never
leave the Manager. Apps pass the activation address in their own code.

## How changes arrive

This repository is published one way, as snapshots, from the maintainers' upstream repository. Changes
made here directly are overwritten by the next snapshot. Report problems as GitHub issues; report
security problems privately (see [SECURITY.md](SECURITY.md)).

## Engineering rules

- `protocol` never imports `net` or `net/*` and does no I/O. `licensekit` uses `net/http` only when the
  app passes a `ServerURL`.
- `protocol` is the only implementation of the formats. A change to a signed format needs a new format
  byte and updates to PROTOCOL.md, `spec/verify.py` and the test vectors together.
- Trust is compiled in: `publisher.go`, or `-ldflags -X …/licensekit.publisher=…` for development
  builds. Never add a runtime way (environment, file, network, UI) to add or replace trusted keys.
- A check-in may only bring a license that ends no earlier; it never revokes or shortens one.
- The computer name sent at online setup is display-only. Never let it decide anything or put it in a
  signed message.
- `go vet ./...`, `go test ./...` and `python3 -I spec/verify.py vectors` must pass. Every change updates
  [CHANGELOG.md](CHANGELOG.md).

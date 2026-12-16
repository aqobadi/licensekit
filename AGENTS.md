# Rules for this repository

`github.com/aqobadi/licensekit` is the **public** LicenseKit SDK: Go, standard library only,
Go 1.27.5+. Start with [README.md](README.md); the formats are in [PROTOCOL.md](PROTOCOL.md) and the
API in [API.md](API.md).

## This repository is public

**Never add anything secret or sensitive**, in code, tests, docs, examples, file names or commit
messages:

- private keys, seeds, passphrases, tokens, passwords or `.age`, `.pem`, `.key`, `.env` files;
- a real Manager's activation address or product key, or real license keys or license files;
- customer, staff or company data: names, email addresses, domains, host names, server addresses;
- links to private repositories, internal documents or internal tickets;
- compiled binaries, databases, backups or logs.

Use `example.com`, `example-app` and the published test vectors instead. `make public-check` (run by
the publishing workflow) rejects the patterns it can recognize; it can't recognize everything, so check
each change yourself.

Product keys and activation addresses belong in each app's own code (the block from the product's
page), never here. The only key string in this repository is the public test key from PROTOCOL.md §11;
`make public-check` rejects any other.

## How changes arrive

This repository is published one way, as snapshots, from the maintainers' upstream repository. Changes
made here directly are overwritten by the next snapshot. Report problems as GitHub issues; report
security problems privately (see [SECURITY.md](SECURITY.md)).

## Engineering rules

- `protocol` never imports `net` or `net/*` and does no I/O. `licensekit` uses `net/http` only to talk
  to the app's `ServerURL`.
- `protocol` is the only implementation of the formats. A change to a signed format needs a new format
  byte and updates to PROTOCOL.md, `spec/verify.py` and the test vectors together.
- Trust is the product key in the app's `Config`, written in the app's source. Never add a runtime way
  (environment, file, network, UI, build flag) to add or replace a trusted key.
- A check-in may only bring a license that ends no earlier; it never revokes or shortens one.
- The computer name sent at activation is display-only. Never let it decide anything or put it in a
  signed message.
- `go vet ./...`, `go test ./...` and `python3 -I spec/verify.py vectors` must pass. Every change updates
  [CHANGELOG.md](CHANGELOG.md).

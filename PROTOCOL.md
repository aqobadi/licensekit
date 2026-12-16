# LicenseKit protocol v5 (normative)

This document is the normative specification of the Zurvan licensing protocol v5. Each product has its
own signing key; every license carries a quantum-safe hybrid signature of Ed25519 and ML-DSA-65 (§1.1)
and the product's public key, which the app checks against the product key written in its source (§2).
Two implementations exist: `protocol` (Go) and `spec/verify.py` (Python, written from this document
only). Both reproduce §11.

All integers are unsigned and big-endian. `‖` is concatenation. `SHA-256` is FIPS 180-4; Ed25519
is RFC 8032 (pure Ed25519, cofactorless verification, `S < L`, canonical `R`; Go's
`crypto/ed25519` meets this). ML-DSA-65 is FIPS 204, pure (not HashML-DSA), with a context string;
Go's `crypto/mldsa` meets this. Day numbers count UTC days since 2020-01-01 (`day = (unix − 1577836800) div 86400`).

## 1. Objects

| Object | Made by | Secret? | Travels |
|---|---|---|---|
| Product key (hybrid, §1.1), one per product | Manager, with the product | **Yes**: sealed in the Manager's database | Public half in every license; its fingerprint (§2) in the app's source |
| Manager secret (32 bytes) | Manager, at its first start | **Yes** | Never. License keys are derived from it (not normative) |
| Device key (Ed25519) | App, on first use | **Yes**, on the device | Public half in requests and licenses (§8) |
| License key (§5) | Manager | Yes, to its owner | To the customer; typed once |
| License (§6) | Manager | No | Activation and check-in responses (§9) |
| Request (§8.1), check-in (§8.2) | App | No | Activation API (§9) |

**Trust rule.** An app trusts exactly one product key, named in its source (§2). No runtime input
(environment, file, network, UI) can change it. Changing it means building the app again, which is
binary modification for an attacker and out of scope.

### 1.1 Hybrid keys and signatures

Every product key is a pair of an Ed25519 key and an ML-DSA-65 key, and every license signature is made
with both. A signature is valid only when **both** halves verify, so forging one needs both a quantum
computer (against Ed25519) and a break of ML-DSA.

```text
public key  = ed25519_public(32) ‖ mldsa65_public(1952)                        1984 bytes
seed        = ed25519_seed(32) ‖ mldsa65_seed(32)                              64 bytes (secret)
signature   = Ed25519.Sign(M) ‖ ML-DSA-65.Sign(M, ctx = "ZURVAN/HYBRID/1")      64 + 3309 = 3373 bytes
valid       ⇔ Ed25519.Verify(pk[0..32), M, sig[0..64))
              ∧ ML-DSA-65.Verify(pk[32..1984), M, sig[64..3373), ctx = "ZURVAN/HYBRID/1")
```

`M` is the domain-tagged message each section names. Any other length of key or signature does not
verify. Signers use FIPS 204 hedged (randomized) signing; the §11 vectors use deterministic signing so
they can be reproduced. A build whose cryptography has no ML-DSA (Go's frozen FIPS 140-3 module v1.0.0)
cannot verify anything and refuses to start.

Device keys are plain Ed25519 (32-byte public key, 64-byte signature). A device signature only proves
that a message comes from that installation at that moment, so a later forgery gains nothing.

## 2. Product keys

An app names its product's key by a **key string**:

```text
product key = SHA-256("ZURVAN/PRODUCT-KEY/5\0" ‖ public key)                 32 bytes
key string  = "zk1-" ‖ Crockford Base32 of the product key (§4, no groups)    56 characters
```

The 52 characters after `zk1-` decode to exactly 32 bytes with zero pad bits; any other text, case
or length is an error. A license is accepted only when the public key it carries hashes to the product
key the app names (§6.2). The key string is public; it is the app's whole trust.

The activation address is not part of the trust: apps pass it (`Config.ServerURL`). It is
`https://host[:port][/path]`, or `http://` only for `localhost`, `127.0.0.1` or `[::1]`, with no query,
fragment, user info, spaces or commas. A wrong address can only fail: every result is verified.

The Manager may replace a product's key (a leaked key). Licenses signed with the new key name the new
public key, so apps must be built with the new key string to accept them.

## 3. Product and device

```text
product_id  = SHA-256("ZURVAN/PRODUCT/1\0" ‖ slug)[0..16)
fingerprint = SHA-256("ZURVAN/DEVICE/1\0" ‖ product_id ‖ source ‖ identity)[0..15)
```

`slug` is 3–40 ASCII characters `^[a-z][a-z0-9-]{1,38}[a-z0-9]$`. `source` is one byte:

| `source` | `identity` |
|---|---|
| `0x01` OS machine identifier | ASCII of the normalized identifier below |
| `0x02` application-supplied `DeviceID` | UTF-8 bytes exactly as supplied, 8–256 bytes |

| OS | Read | Normalize and validate |
|---|---|---|
| Linux | `/etc/machine-id`, else `/var/lib/dbus/machine-id` (at most 4 KiB) | Trim ASCII whitespace, lowercase; exactly 32 hex digits, not all zero (`uninitialized` is rejected) |
| macOS | `IOPlatformUUID` of `IOPlatformExpertDevice` (`ioreg`, 5 s timeout, 1 MiB cap) | Lowercase; 8-4-4-4-12 hex UUID, not all zero |
| Windows | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`, 64-bit view | Trim, lowercase; 8-4-4-4-12 hex UUID, not all zero |
| Other | — | Unsupported: the app must supply a `DeviceID` |

On Linux the OS identifier is refused inside a detected container (`/.dockerenv`,
`/run/.containerenv`, `/run/systemd/container`, `KUBERNETES_SERVICE_HOST` or `container` set, or
`/proc/1/cgroup` naming docker, kubepods, containerd, lxc or libpod); the app must supply a
`DeviceID`. There is no fallback to host names, MAC addresses or random values.

## 4. Text encoding of license keys

**Alphabet** (Crockford Base32, value = index): `0123456789ABCDEFGHJKMNPQRSTVWXYZ`.

**Encode:** read the bytes as one MSB-first bit string, emit 5 bits per character (pad the last
with zero bits), and show groups of four joined by `-`.

**Decode:**

1. Reject input over 65,536 bytes or not valid UTF-8.
2. Split into lines at LF or CR; drop every line whose first character, after the step-3 code points, is `#`.
3. Remove only these code points: U+0009, U+000A, U+000D, U+0020, U+002D (`-`), U+00A0,
   U+2002–U+200D, U+202F, U+2060, U+FEFF, U+2010–U+2015, U+2212.
4. Map `a`–`z` to upper case, then `O`→`0`, `I`→`1`, `L`→`1`.
5. Every remaining character must be in the alphabet, else `BadCharacter` with group `floor(index/4)+1`.
   Nothing left: `Empty`.
6. Exactly **24** characters, else `Incomplete` (shorter) or `TooLong`.
7. Decode to 15 bytes (no pad bits). Check `crc16(bytes[0..13)) == bytes[13..15)`, else `Typo`.
8. `bytes[0]` must be `0x21` (a license key), else `UnsupportedFormat`.

**CRC-16/XMODEM:** polynomial 0x1021, initial 0, no reflection, no final XOR (`binascii.crc_hqx(b, 0)`;
check value for `123456789` is `0x31C3`).

### 4.1 Typo location (recommended)

After a CRC failure, try every single-character substitution (31 per position). If exactly one
position yields a valid CRC, report `Typo` with its group; otherwise `Typo` without a group. Never
auto-correct.

## 5. License keys (15 bytes, 24 characters)

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `0x21` |
| 1 | 12 | `secret` (96 bits) |
| 13 | 2 | CRC |

`key_hash = SHA-256("ZURVAN/LICENSE-KEY/1\0" ‖ secret)`. The Manager stores only `key_hash`;
requests (§8.1) carry only `key_hash`.

## 6. Licenses

### 6.1 License (format `0x34`)

| Field | Size |
|---|---|
| format `0x34` | 1 |
| `product_id` | 16 |
| `fingerprint` | 15 |
| `source` | 1 |
| `device_key` (Ed25519 public key of the installation, §8) | 32 |
| `license_id` (1 – 16,777,215) | 3 |
| `issued_day` | 2 |
| `expiry_day` (last valid day; 0 = perpetual) | 2 |
| `n` (0–16) | 1 |
| `n` × (`len` (1–32) ‖ entitlement key `^[a-z][a-z0-9_-]{0,31}$`), strictly ascending | |
| `signed_by`: the product's hybrid public key (§1.1) | 1984 |
| `signature` (§1.1) | 3373 |

`signature` is the `signed_by` key signing `"ZURVAN/LICENSE/5\0" ‖ ` every byte before it. A license with
no entitlements is 5,430 bytes (about 7.4 KB as a saved file, §7); the largest (16 entitlements of 32
characters) is 5,958 bytes. Constraints: `license_id ≠ 0`; `source` is `0x01` or `0x02`; a dated
license has `expiry_day ≥ issued_day`. Trailing bytes are malformed.

### 6.2 Verification (device)

In order, first failure wins: decode (`Malformed`/`UnsupportedFormat`); `SHA-256("ZURVAN/PRODUCT-KEY/5\0"
‖ signed_by)` equals the app's product key (§2, `Untrusted`); the signature verifies with `signed_by`
(`BadSignature`); `product_id` equals the app's (`WrongProduct`); `fingerprint` equals this computer's
(`WrongDevice`). Then validity in time (§7).

### 6.3 Signing (Manager)

The Manager signs with the product's current key and **self-verifies** every license with §6.2 before
it leaves. `expiry_day` is the license's end in the Manager's records; `issued_day` is the Manager's
current day, or `expiry_day` if that is earlier (an ended license stays ended).

## 7. Device state and time

The state directory holds `license` (the license as a text block, below), `device.key` (hex of the
32-byte Ed25519 seed of the device key, mode 0600; any other content is replaced by a new key when one
is needed), `checkin` (the last check-in's time, license and result) and `clock`. Files are written
atomically (temporary file, fsync, rename, fsync of the directory where supported); symlinks, FIFOs and
devices are refused; saved state is never trusted and is re-verified on every load.

```text
# optional comment lines
-----BEGIN ZURVAN LICENSE-----
Base64 (RFC 4648 standard alphabet, with padding), 64 characters per line
-----END ZURVAN LICENSE-----
```

Readers ignore text around the block and whitespace inside it; input over 64 KiB is rejected. Apps send
this file to the Manager to prove their license when they check for updates.

- `now < 1577836800` → `ClockProblem`. `today = (now − 1577836800) div 86400`.
- A license is valid while `today ≤ expiry_day` (or always, if perpetual). A license that has already
  ended is refused when received (`LicenseExpired`).
- **Clock high-water `H`** (Unix seconds, saved in `clock`, never decreases): if `now < H − 172800`
  (48 hours) → `ClockProblem`; else `H = max(H, now)`, persisted when it advances by more than an
  hour. Loading a license raises `H` to the start of its `issued_day`.
- If the state directory is read-only, the license is still honored, `clock` moves to the per-user
  directory, and activating returns `StorageFailed`.

What this does not stop: a clock held before the expiry, deleting `clock`, restoring a snapshot,
or patching the binary (see [SECURITY.md](SECURITY.md)).

## 8. Messages from apps

Each installation has an Ed25519 **device key**, created on first use and kept in its state directory.
Every message is followed by the device key's 64-byte Ed25519 signature over its domain tag and the
message bytes.

### 8.1 Request (format `0x5B`)

`0x5B ‖ product_id(16) ‖ fingerprint(15) ‖ source(1) ‖ device_key(32) ‖ key_hash(32) ‖ nonce(32) ‖ created(8)`,
signed with domain `"ZURVAN/REQUEST/5\0"`; 201 bytes in all. `nonce` is the activation API challenge
(§9). `created` is the device's Unix time (informational).

### 8.2 Check-in (format `0x5C`)

`0x5C ‖ product_id(16) ‖ fingerprint(15) ‖ license_id(3) ‖ device_key(32) ‖ nonce(32)`, signed with domain
`"ZURVAN/CHECKIN/5\0"`; 163 bytes. It asks for the license as the Manager would issue it now. The
Manager accepts it only when `device_key` is the key recorded for that computer's seat.

## 9. Activation API

HTTPS, `POST`, JSON request bodies of at most 16 KiB, `[]byte` fields in Base64. Paths are relative to
the activation address.

| Path | Request | 200 response |
|---|---|---|
| `/api/v1/challenge` | `{}` | `{"nonce": 32 bytes, "work": bits}` |
| `/api/v1/setup` | `{"license_key": text, "request": §8.1 with the nonce, "counter": n, "computer_name": text, "move": bool}` | `{"license": §6.1}` |
| `/api/v1/checkin` | `{"checkin": §8.2 with the nonce, "counter": n}` | `{"license": §6.1}` |

`computer_name` (optional) is the name the computer reports for staff (its host name, or one the app
chose), at most 64 characters after cleaning (`protocol.CleanComputerName`: valid UTF-8, no control or
invisible formatting characters except the zero-width joiners, single spaces). It is not part of the
signed request, proves nothing, and servers only store and show it. `move` (optional) asks to move the
license here from the computer it is set up on (§9.1).

Every other response is `{"error": code, "message": text}` with code `invalid_key`, `in_use`,
`moves_exhausted`, `license_expired`, `license_canceled`, `not_set_up`, `moved`, `bad_challenge`,
`rate_limited`, `unavailable` or `bad_request`. `invalid_key` covers an unknown key, a key for
another product and a malformed request alike.

### 9.1 Server rules

A nonce is single-use and expires after 5 minutes. `setup` requires
`SHA-256("ZURVAN/LICENSE-KEY/1\0" ‖ secret(license_key)) = request.key_hash` and a valid request
signature. Limits are per client address and per key hash; repeated failures for one key lock it
for an hour.

- **Setup** on the computer that holds the seat returns a fresh license. On another computer it returns
  `in_use`, unless `move` is set: then the Manager ends the old seat as *moved* and sets up this computer,
  if the license had no move or staff release in the last 12 months and at most 4 setups in that time;
  otherwise `moves_exhausted`. A moved computer keeps its license until its current expiry and is never
  renewed. An ended license is `license_expired`.
- **Check-in** returns the license for the seat with the current expiry, signed by the product's current
  key; `moved` when that computer's seat ended; `license_canceled` when the license was canceled;
  `not_set_up` when the Manager knows no such seat. The app saves the returned license only if it
  verifies (§6.2) and its `expiry_day` is not earlier than the one it has.

### 9.2 Proof of work

When `work > 0`, the client finds `counter` such that
`SHA-256("ZURVAN/POW/1\0" ‖ nonce ‖ counter(8))` starts with at least `work` zero bits. Clients
refuse `work > 24`.

## 10. Versioning

Format bytes identify each object and version. A new layout gets a new format byte; verifiers
reject unknown formats (`UnsupportedFormat`: "update the app"). Domain tags change with any change
to a signed message. Protocol v1 was never released. Protocols v2 (formats `0x31`, `0x41`,
`0x51`–`0x53`), v3 (certificates: `0x32`, `0x42`, `0x54`–`0x56`) and v4 (publisher keys compiled into
LicenseKit, renewal codes, request files: `0x33`, `0x57`–`0x5A`) issued no production licenses and are
not supported; v5 replaced them. License keys (`0x21`) are unchanged since v2: they rely on SHA-256 only.
Renewal codes (`0x22`) no longer exist and are `UnsupportedFormat`.

## 11. Test vectors (development keys; never used for real licenses)

The product key's seed is `SHA-512(label)`: bytes `[0..32)` are the Ed25519 seed and `[32..64)` the
ML-DSA-65 seed. ML-DSA-65 signatures here are deterministic (FIPS 204 `ML-DSA.Sign` with `rnd = 0^32`).
The device key's Ed25519 seed is `SHA-256(label)`. The full bytes of every object, and the product's
public key, are in [spec/vectors.txt](spec/vectors.txt).

```text
product key       seed SHA-512("zurvan test product key 1")
key string        zk1-WG0YZTHQC1SG034JBJAH7KVTY115JFK0NVEWVWGHK0J0S3TPG7J0
device key        seed SHA-256("zurvan test device")
product slug      example-app      → product_id b0c28bfd19208068fca6a422351a8327
machine id        0123456789abcdef0123456789abcdef (source 0x01)
fingerprint       908ec2f8d6b1c098cd88f3b3b9b4ae
license key       secret = SHA-256("zurvan test license key")[0..12)
                  47E6-R5Q1-6VC8-KBJT-3YHP-XCK0
key hash          0fae3a48032b7f19f2e275ab31a25197fc123af7c4363efed66e5ed8b8f41f4c
license           id 0x5a3c91, issued 2520, expiry 2883, entitlements sync, export; 5,442 bytes:
                  SHA-256 159504d5a45a4330cd1974529d49a4436837f900b00e8dc9b859a3fe8c9a164f
nonce             SHA-256("zurvan test nonce")
request           with the key hash and nonce above, created 1795000000; 201 bytes:
                  SHA-256 40b7aaeff996b25e61dae1ae36c83b6dc15db46e37d630d6e449a7673da7f3ed
check-in          license 0x5a3c91 with that nonce; 163 bytes:
                  SHA-256 79bf74f293fa8a8778ae0679dcbc53e3f7ce405584829b709b09dcd47650dcc4
```

Negative cases (every bit of the license and request flipped, either signature half altered, swapped or
missing, a wrong ML-DSA context, a license signed by another key with or without the product's public
key in place, truncation, trailing data, protocol v2–v4 formats, wrong product and device, every typo
position, malformed key strings, perpetual licenses, clock rollback) are Go tests in `protocol` and the
module root. `spec/verify.py vectors` reproduces every value above from this document and
`spec/vectors.txt` alone: it recomputes every byte except the ML-DSA-65 halves (the product's public key
and its signature), whose signature it verifies with its own FIPS 204 code. `TestIndependentCrossCheck`
feeds it 100 random Go-signed licenses.

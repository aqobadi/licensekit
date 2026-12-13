#!/usr/bin/env python3
"""Independent verifier for the License-ZG licensing protocol v3.

Written only from PROTOCOL.md, with no Go code. Uses the Python
standard library, the RFC 8032 section 6 reference Ed25519 code, and
ML-DSA-65 verification written from FIPS 204 (verification only).

  python3 -I spec/verify.py vectors   reproduce and check the spec section 13 vectors
                                      (the full bytes are in spec/vectors.txt)
  python3 -I spec/verify.py check     read JSON lines from stdin and verify each:
      {"trust": str, "product": optional_slug, "fingerprint": hex, "license": hex,
       "renewal": code, "expiry": n, "entitlements": [str]}
"""
import base64
import binascii
import hashlib
import json
import os
import re
import sys

# ---- RFC 8032 section 6 reference Ed25519 (verbatim logic) ----
p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, p - 2, p) % p
modp_sqrt_m1 = pow(2, (p - 1) // 4, p)
G_y = 4 * pow(5, p - 2, p) % p


def sha512(s):
    return hashlib.sha512(s).digest()


def point_add(P, Q):
    A, B = (P[1] - P[0]) * (Q[1] - Q[0]) % p, (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C, D = 2 * P[3] * Q[3] * d % p, 2 * P[2] * Q[2] % p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F, G * H, F * G, E * H)


def point_mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = point_add(Q, P)
        P = point_add(P, P)
        s >>= 1
    return Q


def point_equal(P, Q):
    if (P[0] * Q[2] - Q[0] * P[2]) % p != 0:
        return False
    return (P[1] * Q[2] - Q[1] * P[2]) % p == 0


def recover_x(y, sign):
    if y >= p:
        return None
    x2 = (y * y - 1) * pow(d * y * y + 1, p - 2, p)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = x * modp_sqrt_m1 % p
    if (x * x - x2) % p != 0:
        return None
    if (x & 1) != sign:
        x = p - x
    return x


G_x = recover_x(G_y, 0)
G = (G_x, G_y, 1, G_x * G_y % p)


def point_compress(P):
    zinv = pow(P[2], p - 2, p)
    x, y = P[0] * zinv % p, P[1] * zinv % p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def point_decompress(s):
    if len(s) != 32:
        raise ValueError("bad point")
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % p)


def secret_expand(secret):
    h = sha512(secret)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return (a, h[32:])


def secret_to_public(secret):
    a, _ = secret_expand(secret)
    return point_compress(point_mul(a, G))


def sha512_modq(s):
    return int.from_bytes(sha512(s), "little") % L


def sign(secret, msg):
    a, prefix = secret_expand(secret)
    A = point_compress(point_mul(a, G))
    r = sha512_modq(prefix + msg)
    Rs = point_compress(point_mul(r, G))
    h = sha512_modq(Rs + A + msg)
    s = (r + h * a) % L
    return Rs + int.to_bytes(s, 32, "little")


def verify(public, msg, signature):
    if len(public) != 32 or len(signature) != 64:
        return False
    A = point_decompress(public)
    if not A:
        return False
    Rs = signature[:32]
    R = point_decompress(Rs)
    if not R:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    h = sha512_modq(Rs + public + msg)
    sB = point_mul(s, G)
    hA = point_mul(h, A)
    return point_equal(sB, point_add(R, hA))


# ---- FIPS 204 ML-DSA-65 verification (Algorithms 3, 8, 21-23, 28-30, 32, 36, 40-42) ----
Q, N = 8380417, 256
K, LL, TAU, BETA, OMEGA = 6, 5, 49, 196, 55
GAMMA1, GAMMA2, D = 1 << 19, (Q - 1) // 32, 13
CTILDE = 48  # lambda / 4
MLDSA_PK, MLDSA_SIG = 32 + K * 320, CTILDE + LL * 640 + OMEGA + K


def _brv8(m):
    return int(f"{m:08b}"[::-1], 2)


ZETAS = [pow(1753, _brv8(m), Q) for m in range(256)]


def ntt(w):
    w = list(w)
    m, length = 0, 128
    while length >= 1:
        for start in range(0, N, 2 * length):
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
        length //= 2
    return w


def ntt_inv(w):
    w = list(w)
    m, length = 256, 1
    while length < N:
        for start in range(0, N, 2 * length):
            m -= 1
            z = -ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = z * (t - w[j + length]) % Q
        length *= 2
    return [8347681 * x % Q for x in w]  # 8347681 = 256^-1 mod q


def unpack(b, bits):
    v, mask = int.from_bytes(b, "little"), (1 << bits) - 1
    return [(v >> (bits * i)) & mask for i in range(N)]


def rej_ntt_poly(seed):
    n = 894
    while True:
        stream = hashlib.shake_128(seed).digest(n)
        a = []
        for i in range(0, n - 2, 3):
            c = stream[i] | stream[i + 1] << 8 | (stream[i + 2] & 0x7F) << 16
            if c < Q:
                a.append(c)
                if len(a) == N:
                    return a
        n *= 2


def sample_in_ball(seed):
    n = 8 + 256
    while True:
        stream = hashlib.shake_256(seed).digest(n)
        signs = int.from_bytes(stream[:8], "little")
        c, pos, ok = [0] * N, 8, True
        for i in range(N - TAU, N):
            while pos < n and stream[pos] > i:
                pos += 1
            if pos >= n:
                ok = False
                break
            j = stream[pos]
            pos += 1
            c[i] = c[j]
            c[j] = -1 if (signs >> (i + TAU - N)) & 1 else 1
        if ok:
            return c
        n *= 2


def hint_unpack(y):
    h, index = [[0] * N for _ in range(K)], 0
    for i in range(K):
        if y[OMEGA + i] < index or y[OMEGA + i] > OMEGA:
            return None
        first = index
        while index < y[OMEGA + i]:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    if any(y[i] != 0 for i in range(index, OMEGA)):
        return None
    return h


def use_hint(h, r):
    rp = r % Q
    r0 = rp % (2 * GAMMA2)
    if r0 > GAMMA2:
        r0 -= 2 * GAMMA2
    if rp - r0 == Q - 1:
        r1, r0 = 0, r0 - 1
    else:
        r1 = (rp - r0) // (2 * GAMMA2)
    if h and r0 > 0:
        return (r1 + 1) % 16
    if h:
        return (r1 - 1) % 16
    return r1


def mldsa65_verify(pk, msg, sig, ctx):
    if len(pk) != MLDSA_PK or len(sig) != MLDSA_SIG or len(ctx) > 255:
        return False
    rho = pk[:32]
    t1 = [unpack(pk[32 + 320 * i:32 + 320 * (i + 1)], 10) for i in range(K)]
    c_tilde = sig[:CTILDE]
    z = [[GAMMA1 - x for x in unpack(sig[CTILDE + 640 * i:CTILDE + 640 * (i + 1)], 20)] for i in range(LL)]
    h = hint_unpack(sig[CTILDE + 640 * LL:])
    if h is None or max(abs(x) for zi in z for x in zi) >= GAMMA1 - BETA:
        return False
    tr = hashlib.shake_256(pk).digest(64)
    mu = hashlib.shake_256(tr + bytes([0, len(ctx)]) + ctx + msg).digest(64)
    c_hat = ntt([x % Q for x in sample_in_ball(c_tilde)])
    z_hat = [ntt([x % Q for x in zi]) for zi in z]
    w1 = b""
    for i in range(K):
        acc = [0] * N
        for j in range(LL):
            a = rej_ntt_poly(rho + bytes([j, i]))
            acc = [(x + y * w) % Q for x, y, w in zip(acc, a, z_hat[j])]
        t_hat = ntt([x << D for x in t1[i]])
        w = ntt_inv([(x - c * t) % Q for x, c, t in zip(acc, c_hat, t_hat)])
        w1 += sum(use_hint(h[i][n], w[n]) << (4 * n) for n in range(N)).to_bytes(128, "little")
    return hashlib.shake_256(mu + w1).digest(CTILDE) == c_tilde


# ---- Spec section 1.1: hybrid keys and signatures ----
HYBRID_PK, HYBRID_SIG = 32 + MLDSA_PK, 64 + MLDSA_SIG
HYBRID_CONTEXT = b"ZURVAN/HYBRID/1"


def hybrid_verify(public, msg, signature):
    if len(public) != HYBRID_PK or len(signature) != HYBRID_SIG:
        return False
    ed = verify(public[:32], msg, signature[:64])
    ml = mldsa65_verify(public[32:], msg, signature[64:], HYBRID_CONTEXT)
    return ed and ml


# ---- Spec section 4: text encoding ----
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
IGNORED = set("\t\n\r -") | {chr(c) for c in [0xA0, 0x202F, 0x2060, 0xFEFF, 0x2212]} \
    | {chr(c) for c in range(0x2002, 0x200E)} | {chr(c) for c in range(0x2010, 0x2016)}


def encode(b):
    bits = "".join(f"{x:08b}" for x in b)
    bits += "0" * (-len(bits) % 5)
    return "".join(ALPHABET[int(bits[i:i + 5], 2)] for i in range(0, len(bits), 5))


def group(s):
    return "-".join(s[i:i + 4] for i in range(0, len(s), 4))


def normalize(text):
    out = []
    for line in text.replace("\r", "\n").split("\n"):
        if line.lstrip("".join(IGNORED)).startswith("#"):
            continue
        for ch in line:
            if ch in IGNORED:
                continue
            ch = ch.upper() if "a" <= ch <= "z" else ch
            ch = {"O": "0", "I": "1", "L": "1"}.get(ch, ch)
            if ch not in ALPHABET:
                raise ValueError("BadCharacter")
            out.append(ch)
    return "".join(out)


def decode(chars, nbytes):
    bits = "".join(f"{ALPHABET.index(c):05b}" for c in chars)
    if len(bits) != nbytes * 8:
        raise ValueError("length")
    data = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))
    if binascii.crc_hqx(data[:-2], 0) != int.from_bytes(data[-2:], "big"):
        raise ValueError("Typo")
    return data


def with_crc(b):
    return b + binascii.crc_hqx(b, 0).to_bytes(2, "big")


# ---- Spec section 3: product and device ----
def sha256(b):
    return hashlib.sha256(b).digest()


def product_id(slug):
    return sha256(b"ZURVAN/PRODUCT/1\0" + slug.encode())[:16]


def fingerprint(pid, source, identity):
    return sha256(b"ZURVAN/DEVICE/1\0" + pid + bytes([source]) + identity)[:15]


# ---- Spec section 5: typed codes ----
def license_key(secret):
    return group(encode(with_crc(b"\x21" + secret)))


def key_hash(secret):
    return sha256(b"ZURVAN/LICENSE-KEY/1\0" + secret)


def renewal_code(step, value):
    return group(encode(with_crc(b"\x22" + step.to_bytes(2, "big") + value)))


def parse_code(text):
    chars = normalize(text)
    if len(chars) != 24:
        raise ValueError("length")
    data = decode(chars, 15)
    if data[0] == 0x21:
        return ("key", data[1:13])
    if data[0] == 0x22:
        step = int.from_bytes(data[1:3], "big")
        if step == 0:
            raise ValueError("Malformed")
        return ("renewal", step, data[3:13])
    raise ValueError("UnsupportedFormat")


# ---- Spec section 2: trust ----
def parse_trust(text):
    roots, distrusted = {}, set()
    product = ""
    for item in [i.strip() for i in text.split(",") if i.strip()]:
        if item.startswith("url="):
            continue
        if item.startswith("product="):
            slug = item[len("product="):]
            if product or not re.fullmatch(r"[a-z][a-z0-9-]{1,38}[a-z0-9]", slug):
                raise ValueError("invalid or repeated product")
            product = slug
        elif item.startswith("-s"):
            distrusted.add(int(item[2:]))
        elif item.startswith("h"):
            num, key = item[1:].split(":")
            if len(key) != 64 or key != key.lower():
                raise ValueError("bad root " + item)
            roots[int(num)] = bytes.fromhex(key)
        else:
            raise ValueError("trust item " + item)
    return roots, distrusted, product


def root_hash(public):
    return sha256(b"ZURVAN/ROOT/2\0" + public)


# ---- Spec section 6: certificates and licenses ----
class Reader:
    def __init__(self, b):
        self.b, self.i = b, 0

    def take(self, n):
        if self.i + n > len(self.b):
            raise ValueError("short")
        out = self.b[self.i:self.i + n]
        self.i += n
        return out

    def u(self, n):
        return int.from_bytes(self.take(n), "big")


def cert_body(number, public, created):
    return b"\x42" + number.to_bytes(2, "big") + public + created.to_bytes(2, "big")


def check_cert(roots, distrusted, data):
    r = Reader(data)
    if r.u(1) != 0x42:
        raise ValueError("UnsupportedFormat")
    number, public, created = r.u(2), r.take(HYBRID_PK), r.u(2)
    count = r.u(1)
    sigs = [(r.u(1), r.take(HYBRID_PK), r.take(HYBRID_SIG)) for _ in range(count)]
    if r.i != len(data) or not 1 <= count <= 4 or number == 0:
        raise ValueError("Malformed")
    if number in distrusted:
        raise ValueError("Untrusted")
    msg = b"ZURVAN/CERT/2\0" + cert_body(number, public, created)
    if not any(n in roots and root_hash(pub) == roots[n] and hybrid_verify(pub, msg, s) for n, pub, s in sigs):
        raise ValueError("Untrusted")
    return public


def chain_step(pid, fp, lid, i, x):
    return sha256(b"ZURVAN/RENEW/1\0" + pid + fp + lid.to_bytes(3, "big") + i.to_bytes(2, "big") + x)[:10]


def chain_value(seed, pid, fp, lid, n, k):
    x = sha256(b"ZURVAN/RENEW-SEED/1\0" + seed)[:10]
    for i in range(n, k, -1):
        x = chain_step(pid, fp, lid, i, x)
    return x


def license_body(f):
    b = b"\x32" + f["product"] + f["fingerprint"] + bytes([f["source"]]) + f["device_key"]
    b += f["id"].to_bytes(3, "big")
    for k in ("issued", "expiry", "chain_base", "chain_length"):
        b += f[k].to_bytes(2, "big")
    b += f["lock"] + bytes([len(f["entitlements"])])
    for e in sorted(f["entitlements"]):
        b += bytes([len(e)]) + e.encode()
    return b


def verify_license(roots, distrusted, data, pid, fp):
    r = Reader(data)
    if r.u(1) != 0x32:
        raise ValueError("UnsupportedFormat")
    f = {"product": r.take(16), "fingerprint": r.take(15), "source": r.u(1), "device_key": r.take(HYBRID_PK),
         "id": r.u(3), "issued": r.u(2), "expiry": r.u(2), "chain_base": r.u(2), "chain_length": r.u(2),
         "lock": r.take(10)}
    f["entitlements"] = [r.take(r.u(1)).decode() for _ in range(r.u(1))]
    body = data[:r.i]
    sig = r.take(HYBRID_SIG)
    cert = r.take(r.u(2))
    if r.i != len(data):
        raise ValueError("Malformed")
    if f["entitlements"] != sorted(set(f["entitlements"])) or (f["expiry"] == 0) != (f["chain_length"] == 0):
        raise ValueError("Malformed")
    public = check_cert(roots, distrusted, cert)
    if not hybrid_verify(public, b"ZURVAN/LICENSE/3\0" + body, sig):
        raise ValueError("BadSignature")
    if f["product"] != pid:
        raise ValueError("WrongProduct")
    if f["fingerprint"] != fp:
        raise ValueError("WrongDevice")
    return f


def renewed_expiry(f, step, value):
    """Spec section 7.2: hash the value down step times; it must reach the lock."""
    if not 1 <= step <= f["chain_length"]:
        raise ValueError("WrongRenewal")
    x = value
    for i in range(step, 0, -1):
        x = chain_step(f["product"], f["fingerprint"], f["id"], i, x)
    if x != f["lock"]:
        raise ValueError("WrongRenewal")
    return max(f["expiry"], f["chain_base"] + step)


# ---- Spec section 8: requests ----
def request_body(pid, fp, source, device_public, khash, nonce, created):
    return b"\x54" + pid + fp + bytes([source]) + device_public + khash + nonce + created.to_bytes(8, "big")


def check_signed(seed, public, msg, signature):
    """A vector signature: the Ed25519 half is reproduced from the seed (RFC 8032
    is deterministic) and the ML-DSA half is verified."""
    assert signature[:64] == sign(seed[:32], msg), "Ed25519 half"
    assert hybrid_verify(public, msg, signature), "hybrid signature"
    bad = bytearray(signature)
    bad[100] ^= 1
    assert not hybrid_verify(public, msg, bytes(bad)), "altered ML-DSA half accepted"


# ---- Spec section 13: vectors (copied from the spec) ----
V = {
    "product": "b0c28bfd19208068fca6a422351a8327",
    "fingerprint": "908ec2f8d6b1c098cd88f3b3b9b4ae",
    "key": "47E6-R5Q1-6VC8-KBJT-3YHP-XCK0",
    "key_hash": "0fae3a48032b7f19f2e275ab31a25197fc123af7c4363efed66e5ed8b8f41f4c",
    "trust": "h1:6f35550ae5964d0ac1466a957f524e7de3d7fc86bfa3a8c1e132d6c7b5ced893",
    "product_build": "h1:6f35550ae5964d0ac1466a957f524e7de3d7fc86bfa3a8c1e132d6c7b5ced893,product=example-app",
    "cert_sha256": "25d2e60a283baff77ab6c662d6a4ec5c6a38413f2c7b4a287a55f187b0f36655",
    "lock": "a65587dd3e3cadc7b1a4",
    "license_sha256": "e4193575f1f9e9465276a9fda37503757e2dac9ba80b557870b7b9080d06b7e7",
    "renewal": "481D-H145-4JQW-E5FZ-Z5RC-YSQJ",
    "request_sha256": "4499a913f13947756cdf2fe8baeb6a12c43540ca949931e3540286f84b17fe5e",
}


def load_vector_file():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors.txt")
    out = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                name, value = line.split(" ", 1)
                out[name] = bytes.fromhex(value)
    return out


def check_vectors():
    sha512seed = lambda s: hashlib.sha512(s.encode()).digest()
    seed = lambda s: sha256(s.encode())
    root, signing, device = (sha512seed("zurvan test root 1"), sha512seed("zurvan test signing key 1"),
                             sha512seed("zurvan test device"))
    vf = load_vector_file()
    root_pub = secret_to_public(root[:32]) + vf["root_mldsa_public"]
    signing_pub = secret_to_public(signing[:32]) + vf["signing_mldsa_public"]
    device_pub = secret_to_public(device[:32]) + vf["device_mldsa_public"]
    pid = product_id("example-app")
    fp = fingerprint(pid, 1, b"0123456789abcdef0123456789abcdef")
    secret = seed("zurvan test license key")[:12]
    assert pid.hex() == V["product"], pid.hex()
    assert fp.hex() == V["fingerprint"], fp.hex()
    assert license_key(secret) == V["key"]
    assert key_hash(secret).hex() == V["key_hash"]
    assert "h1:" + root_hash(root_pub).hex() == V["trust"]
    # Certificate: body, root entry, hybrid signature.
    cert = vf["cert"]
    assert sha256(cert).hex() == V["cert_sha256"]
    body = cert_body(1, signing_pub, 2520)
    head = body + bytes([1, 1]) + root_pub
    assert cert[:len(head)] == head and len(cert) == len(head) + HYBRID_SIG
    check_signed(root, root_pub, b"ZURVAN/CERT/2\0" + body, cert[len(head):])
    # License.
    lid, base, n = 0x5A3C91, 2520, 18262
    chain_seed = seed("zurvan test chain seed")
    lock = chain_value(chain_seed, pid, fp, lid, n, 0)
    assert lock.hex() == V["lock"]
    f = {"product": pid, "fingerprint": fp, "source": 1, "device_key": device_pub, "id": lid, "issued": 2520,
         "expiry": 2883, "chain_base": base, "chain_length": n, "lock": lock, "entitlements": ["sync", "export"]}
    lic = vf["license"]
    assert sha256(lic).hex() == V["license_sha256"]
    body = license_body(f)
    assert lic[:len(body)] == body
    assert lic[len(body) + HYBRID_SIG:] == len(cert).to_bytes(2, "big") + cert
    check_signed(signing, signing_pub, b"ZURVAN/LICENSE/3\0" + body, lic[len(body):len(body) + HYBRID_SIG])
    step = 2883 + 365 - base
    assert renewal_code(step, chain_value(chain_seed, pid, fp, lid, n, step)) == V["renewal"]
    # Request.
    req = vf["request"]
    assert sha256(req).hex() == V["request_sha256"]
    body = request_body(pid, fp, 1, device_pub, key_hash(secret), bytes(32), 1795000000)
    assert req[:len(body)] == body and len(req) == len(body) + HYBRID_SIG
    check_signed(device, device_pub, b"ZURVAN/REQUEST/2\0" + body, req[len(body):])
    # The device side, from the documented bytes alone.
    roots, distrusted, slug = parse_trust(V["product_build"])
    assert slug == "example-app" and parse_trust(V["trust"]) == (roots, distrusted, "")
    got = verify_license(roots, distrusted, lic, product_id(slug), fp)
    assert got["entitlements"] == ["export", "sync"] and got["expiry"] == 2883
    kind, step, value = parse_code(V["renewal"].lower().replace("-", " "))
    assert kind == "renewal" and renewed_expiry(got, step, value) == 2883 + 365
    other_root = {1: sha256(b"another root")}
    for bad, why in ((lambda: verify_license(roots, {1}, lic, pid, fp), "Untrusted"),
                     (lambda: verify_license(other_root, distrusted, lic, pid, fp), "Untrusted"),
                     (lambda: verify_license(roots, distrusted, lic, product_id("other-app"), fp), "WrongProduct"),
                     (lambda: renewed_expiry(got, step + 1, value), "WrongRenewal")):
        try:
            bad()
            raise AssertionError("accepted: " + why)
        except ValueError as e:
            assert str(e) == why, (str(e), why)
    print("spec vectors: ok")


def check_stream():
    n = 0
    for line in sys.stdin:
        c = json.loads(line)
        roots, distrusted, built_product = parse_trust(c["trust"])
        product = c.get("product") or built_product
        if not product or (built_product and product != built_product):
            raise ValueError("product does not match the build setting")
        fp = bytes.fromhex(c["fingerprint"])
        f = verify_license(roots, distrusted, bytes.fromhex(c["license"]), product_id(product), fp)
        kind, step, value = parse_code(c["renewal"])
        assert kind == "renewal" and renewed_expiry(f, step, value) == c["expiry"], line
        assert f["entitlements"] == c["entitlements"], line
        n += 1
    print(f"{n} licenses ok")


if __name__ == "__main__":
    {"vectors": check_vectors, "check": check_stream}[sys.argv[1] if len(sys.argv) > 1 else "vectors"]()

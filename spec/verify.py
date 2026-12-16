#!/usr/bin/env python3
"""Independent verifier for the Zurvan licensing protocol v5.

Written only from PROTOCOL.md, with no Go code. Uses the Python
standard library, the RFC 8032 section 6 reference Ed25519 code, and
ML-DSA-65 verification written from FIPS 204 (verification only).

  python3 -I spec/verify.py vectors   reproduce and check the spec section 11 vectors
                                      (the full bytes are in spec/vectors.txt)
  python3 -I spec/verify.py check     read JSON lines from stdin and verify each:
      {"key": product key string, "product": slug, "fingerprint": hex,
       "license": hex, "expiry": n, "entitlements": [str]}
"""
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


# ---- Spec section 5: license keys ----
def license_key(secret):
    return group(encode(with_crc(b"\x21" + secret)))


def key_hash(secret):
    return sha256(b"ZURVAN/LICENSE-KEY/1\0" + secret)


def parse_license_key(text):
    chars = normalize(text)
    if len(chars) != 24:
        raise ValueError("length")
    data = decode(chars, 15)
    if data[0] != 0x21:
        raise ValueError("UnsupportedFormat")
    return data[1:13]


# ---- Spec section 2: product keys ----
def product_key(public):
    return "zk1-" + encode(sha256(b"ZURVAN/PRODUCT-KEY/5\0" + public))


def parse_product_key(text):
    if not text.startswith("zk1-") or len(text) != 56 or any(c not in ALPHABET for c in text[4:]):
        raise ValueError("product key")
    bits = "".join(f"{ALPHABET.index(c):05b}" for c in text[4:])
    if bits[256:] != "0000":
        raise ValueError("product key")
    return bytes(int(bits[i:i + 8], 2) for i in range(0, 256, 8))


# ---- Spec section 6: licenses ----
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


def license_body(f):
    b = b"\x34" + f["product"] + f["fingerprint"] + bytes([f["source"]]) + f["device_key"]
    b += f["id"].to_bytes(3, "big") + f["issued"].to_bytes(2, "big") + f["expiry"].to_bytes(2, "big")
    b += bytes([len(f["entitlements"])])
    for e in sorted(f["entitlements"]):
        b += bytes([len(e)]) + e.encode()
    return b + f["signed_by"]


def verify_license(key, data, pid, fp):
    """Spec section 6.2. key is the 32-byte product key the app names."""
    r = Reader(data)
    if r.u(1) != 0x34:
        raise ValueError("UnsupportedFormat")
    f = {"product": r.take(16), "fingerprint": r.take(15), "source": r.u(1), "device_key": r.take(32),
         "id": r.u(3), "issued": r.u(2), "expiry": r.u(2)}
    f["entitlements"] = [r.take(r.u(1)).decode() for _ in range(r.u(1))]
    f["signed_by"] = r.take(HYBRID_PK)
    body = data[:r.i]
    sig = r.take(HYBRID_SIG)
    if r.i != len(data) or f["id"] == 0 or f["source"] not in (1, 2):
        raise ValueError("Malformed")
    if f["entitlements"] != sorted(set(f["entitlements"])) or len(f["entitlements"]) > 16 \
            or not all(re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", e) for e in f["entitlements"]):
        raise ValueError("Malformed")
    if f["expiry"] != 0 and f["expiry"] < f["issued"]:
        raise ValueError("Malformed")
    if sha256(b"ZURVAN/PRODUCT-KEY/5\0" + f["signed_by"]) != key:
        raise ValueError("Untrusted")
    if not hybrid_verify(f["signed_by"], b"ZURVAN/LICENSE/5\0" + body, sig):
        raise ValueError("BadSignature")
    if f["product"] != pid:
        raise ValueError("WrongProduct")
    if f["fingerprint"] != fp:
        raise ValueError("WrongDevice")
    return f


# ---- Spec section 8: messages ----
def request_body(pid, fp, source, device_public, khash, nonce, created):
    return b"\x5b" + pid + fp + bytes([source]) + device_public + khash + nonce + created.to_bytes(8, "big")


def checkin_body(pid, fp, lid, device_public, nonce):
    return b"\x5c" + pid + fp + lid.to_bytes(3, "big") + device_public + nonce


def check_device_signed(seed, public, domain, data, body):
    """Spec section 8: body, then Ed25519 (RFC 8032, deterministic) over domain ‖ body."""
    assert data[:len(body)] == body and len(data) == len(body) + 64, "layout"
    assert data[len(body):] == sign(seed, domain + body), "device signature"
    assert verify(public, domain + body, data[len(body):]), "device signature verifies"


def check_hybrid(public, msg, signature):
    assert hybrid_verify(public, msg, signature), "hybrid signature"
    for i in (3, 100):  # one bit in each half
        bad = bytearray(signature)
        bad[i] ^= 1
        assert not hybrid_verify(public, msg, bytes(bad)), "altered signature accepted"


# ---- Spec section 11: vectors (copied from the spec) ----
V = {
    "product": "b0c28bfd19208068fca6a422351a8327",
    "fingerprint": "908ec2f8d6b1c098cd88f3b3b9b4ae",
    "key": "47E6-R5Q1-6VC8-KBJT-3YHP-XCK0",
    "key_hash": "0fae3a48032b7f19f2e275ab31a25197fc123af7c4363efed66e5ed8b8f41f4c",
    "product_key": "zk1-WG0YZTHQC1SG034JBJAH7KVTY115JFK0NVEWVWGHK0J0S3TPG7J0",
    "license_sha256": "159504d5a45a4330cd1974529d49a4436837f900b00e8dc9b859a3fe8c9a164f",
    "request_sha256": "40b7aaeff996b25e61dae1ae36c83b6dc15db46e37d630d6e449a7673da7f3ed",
    "checkin_sha256": "79bf74f293fa8a8778ae0679dcbc53e3f7ce405584829b709b09dcd47650dcc4",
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
    seed = lambda s: sha256(s.encode())
    key1 = hashlib.sha512(b"zurvan test product key 1").digest()
    device = seed("zurvan test device")
    vf = load_vector_file()
    key1_pub = vf["key1_public"]
    assert key1_pub[:32] == secret_to_public(key1[:32]), "key 1 Ed25519 half"
    device_pub = secret_to_public(device)
    pid = product_id("example-app")
    fp = fingerprint(pid, 1, b"0123456789abcdef0123456789abcdef")
    secret = seed("zurvan test license key")[:12]
    assert pid.hex() == V["product"], pid.hex()
    assert fp.hex() == V["fingerprint"], fp.hex()
    assert license_key(secret) == V["key"]
    assert parse_license_key(V["key"].lower().replace("-", " ")) == secret
    assert key_hash(secret).hex() == V["key_hash"]
    assert product_key(key1_pub) == V["product_key"], product_key(key1_pub)
    key = parse_product_key(V["product_key"])
    # License.
    lid = 0x5A3C91
    f = {"product": pid, "fingerprint": fp, "source": 1, "device_key": device_pub, "id": lid,
         "issued": 2520, "expiry": 2883, "entitlements": ["sync", "export"], "signed_by": key1_pub}
    lic = vf["license"]
    assert sha256(lic).hex() == V["license_sha256"] and len(lic) == 5442
    body = license_body(f)
    assert lic[:len(body)] == body and len(lic) == len(body) + HYBRID_SIG
    assert lic[len(body):len(body) + 64] == sign(key1[:32], b"ZURVAN/LICENSE/5\0" + body), "Ed25519 half"
    check_hybrid(key1_pub, b"ZURVAN/LICENSE/5\0" + body, lic[len(body):])
    # Request and check-in.
    nonce = seed("zurvan test nonce")
    req = vf["request"]
    assert sha256(req).hex() == V["request_sha256"] and len(req) == 201
    check_device_signed(device, device_pub, b"ZURVAN/REQUEST/5\0", req,
                        request_body(pid, fp, 1, device_pub, key_hash(secret), nonce, 1795000000))
    assert sha256(vf["checkin"]).hex() == V["checkin_sha256"] and len(vf["checkin"]) == 163
    check_device_signed(device, device_pub, b"ZURVAN/CHECKIN/5\0", vf["checkin"],
                        checkin_body(pid, fp, lid, device_pub, nonce))
    # The device side, from the documented bytes alone.
    got = verify_license(key, lic, pid, fp)
    assert got["entitlements"] == ["export", "sync"] and got["expiry"] == 2883
    other = bytes(31) + b"\x01"
    for bad, why in ((lambda: verify_license(other, lic, pid, fp), "Untrusted"),
                     (lambda: verify_license(key, lic[:-1] + bytes([lic[-1] ^ 1]), pid, fp), "BadSignature"),
                     (lambda: verify_license(key, lic, product_id("other-app"), fp), "WrongProduct"),
                     (lambda: verify_license(key, lic, pid, bytes(15)), "WrongDevice")):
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
        key = parse_product_key(c["key"])
        fp = bytes.fromhex(c["fingerprint"])
        f = verify_license(key, bytes.fromhex(c["license"]), product_id(c["product"]), fp)
        assert f["expiry"] == c["expiry"], line
        assert f["entitlements"] == c["entitlements"], line
        n += 1
    print(f"{n} licenses ok")


if __name__ == "__main__":
    {"vectors": check_vectors, "check": check_stream}[sys.argv[1] if len(sys.argv) > 1 else "vectors"]()

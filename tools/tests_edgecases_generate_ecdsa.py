#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php.
"""Deterministically generate Wycheproof-style ECDSA (SHA-512, low-S DER) edge-case test vectors for secp512k1."""

import hashlib
import hmac

from wycheproof_utils import to_c_array

P = (1 << 512) - 115401765
N = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe1b15e6d415349d8b211d4426113d4d10351674f79d6849b3ffe147daf2637909
B = 3
Gx = 0x5c09747717fd1ccbc3aca3c3ef3c6d6ab648bfe2744a58dc60683c883961072cb21bc16ccc727fa042ac65dda7549f812720c1a3a5718f1918141759f7c58c5a
Gy = 0x83f6bb3a9c287ffe6bab91dbfd2043c96840a8ee39079e51f6e56541520205ff365040ded04278ba63ad360a50dc7be78b8c0a330be59b0bceae671e6f3ebbbc
G = (Gx, Gy)
HALF_N = (N - 1) // 2


def fp_sqrt(a: int):
    a %= P
    if a == 0:
        return 0
    if pow(a, (P - 1) // 2, P) != 1:
        return None
    return pow(a, (P + 1) // 4, P)


def pt_add(P1, P2):
    if P1 is None:
        return P2
    if P2 is None:
        return P1
    x1, y1 = P1
    x2, y2 = P2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, -1, P)) % P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def pt_neg(Pt):
    return None if Pt is None else (Pt[0], (-Pt[1]) % P)


def pt_mul(k: int, Pt):
    k %= N
    R = None
    Q = Pt
    while k > 0:
        if k & 1:
            R = pt_add(R, Q)
        Q = pt_add(Q, Q)
        k >>= 1
    return R


def pubkey_uncompressed(Pt) -> bytes:
    assert Pt is not None
    return b"\x04" + Pt[0].to_bytes(64, "big") + Pt[1].to_bytes(64, "big")


def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    if n <= 0xFF:
        return bytes([0x81, n])
    raise ValueError(f"DER length too large: {n}")


def der_seq(body: bytes) -> bytes:
    return b"\x30" + der_len(len(body)) + body


def der_int_minimal(val: int) -> bytes:
    if val == 0:
        raw = b"\x00"
    else:
        blen = (val.bit_length() + 7) // 8
        raw = val.to_bytes(blen, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + der_len(len(raw)) + raw


def der_sig(r: int, s: int) -> bytes:
    return der_seq(der_int_minimal(r) + der_int_minimal(s))


def rfc6979_sha512(sk_int: int, msg_hash64: bytes) -> int:
    x = sk_int.to_bytes(64, "big")
    h1_int = int.from_bytes(msg_hash64, "big")
    if h1_int >= N:
        h1_int -= N
    bx = x + h1_int.to_bytes(64, "big")
    V = b"\x01" * 64
    K = b"\x00" * 64
    K = hmac.new(K, V + b"\x00" + bx, hashlib.sha512).digest()
    V = hmac.new(K, V, hashlib.sha512).digest()
    K = hmac.new(K, V + b"\x01" + bx, hashlib.sha512).digest()
    V = hmac.new(K, V, hashlib.sha512).digest()
    while True:
        V = hmac.new(K, V, hashlib.sha512).digest()
        cand = int.from_bytes(V, "big")
        if 1 <= cand < N:
            return cand
        K = hmac.new(K, V + b"\x00", hashlib.sha512).digest()
        V = hmac.new(K, V, hashlib.sha512).digest()


def ecdsa_sign(sk_int: int, msg: bytes):
    digest = hashlib.sha512(msg).digest()
    z = int.from_bytes(digest, "big")
    if z >= N:
        z -= N
    k = rfc6979_sha512(sk_int, digest)
    R = pt_mul(k, G)
    r = R[0] % N
    assert r != 0
    s = (pow(k, -1, N) * (z + r * sk_int)) % N
    assert s != 0
    if s > HALF_N:
        s = N - s
    return r, s


def point_at_x(x_start: int):
    x = x_start
    while True:
        assert x < P
        y = fp_sqrt(pow(x, 3, P) + B)
        if y is not None:
            return (x, y)
        x += 1


def build_vectors():
    vectors = []

    def add(pk_bytes: bytes, msg: bytes, sig_bytes: bytes, valid: int, comment: str):
        assert len(pk_bytes) == 129
        vectors.append((pk_bytes, msg, sig_bytes, valid, comment))

    sk1 = int.from_bytes(hashlib.sha512(b"secp512k1-wycheproof-ecdsa-sk1").digest(), "big") % (N - 1) + 1
    pk1 = pubkey_uncompressed(pt_mul(sk1, G))

    sk2 = 1
    pk2 = pubkey_uncompressed(G)

    # 1. Valid signatures across message sizes & SHA-512 block boundaries
    for label, m in [
        ("empty message", b""),
        ("short ASCII message '123400'", b"123400"),
        ("111-byte message (single SHA-512 block max)", b"A" * 111),
        ("112-byte message (two SHA-512 blocks boundary)", b"B" * 112),
        ("128-byte message (exact SHA-512 block size)", b"C" * 128),
        ("256-byte message (two full SHA-512 blocks)", bytes(range(256))),
    ]:
        r, s = ecdsa_sign(sk1, m)
        add(pk1, m, der_sig(r, s), 1, f"valid RFC6979-SHA512 low-S signature ({label})")

    r_g, s_g = ecdsa_sign(sk2, b"generator key test")
    add(pk2, b"generator key test", der_sig(r_g, s_g), 1, "valid signature with private key = 1 (pubkey = G)")

    # Wrong message / wrong pubkey rejections
    r0, s0 = ecdsa_sign(sk1, b"123400")
    add(pk1, b"123401", der_sig(r0, s0), 0, "modified message byte")
    add(pk2, b"123400", der_sig(r0, s0), 0, "valid signature verified under wrong public key")
    add(pk1, b"123400", der_sig(r0 ^ 1, s0), 0, "flipped LSB of r")
    add(pk1, b"123400", der_sig(r0, s0 ^ 1), 0, "flipped LSB of s")

    # 2. High-S malleability & exact s boundary vectors
    add(pk1, b"123400", der_sig(r0, N - s0), 0, "high-S malleable signature (r, n - s) rejected")

    # Algebraically constructed exact boundary cases: Q = r^-1 * (s*R - z*G)
    msg_bnd = b"boundary-s-and-r-tests"
    z_bnd = int.from_bytes(hashlib.sha512(msg_bnd).digest(), "big") % N

    # s = 1 (minimum valid s)
    R_s1 = pt_mul(7, G)
    r_s1 = R_s1[0] % N
    Q_s1 = pt_mul(pow(r_s1, -1, N), pt_add(R_s1, pt_neg(pt_mul(z_bnd, G))))
    add(pubkey_uncompressed(Q_s1), msg_bnd, der_sig(r_s1, 1), 1, "valid signature with s = 1")

    # s = (n - 1) // 2 (maximum valid low-S)
    Q_shalf = pt_mul(pow(r_s1, -1, N), pt_add(pt_mul(HALF_N, R_s1), pt_neg(pt_mul(z_bnd, G))))
    add(pubkey_uncompressed(Q_shalf), msg_bnd, der_sig(r_s1, HALF_N), 1, "valid signature at exact low-S upper bound s = (n - 1) / 2")

    # s = (n + 1) // 2 (minimum invalid high-S, even when algebraically valid!)
    s_high_min = HALF_N + 1
    Q_shigh = pt_mul(pow(r_s1, -1, N), pt_add(pt_mul(s_high_min, R_s1), pt_neg(pt_mul(z_bnd, G))))
    add(pubkey_uncompressed(Q_shigh), msg_bnd, der_sig(r_s1, s_high_min), 0, "algebraically valid signature at exact high-S lower bound s = (n + 1) / 2 rejected")

    # s = n - 1 (algebraically valid before low-S check)
    Q_snm1 = pt_mul(pow(r_s1, -1, N), pt_add(pt_mul(N - 1, R_s1), pt_neg(pt_mul(z_bnd, G))))
    add(pubkey_uncompressed(Q_snm1), msg_bnd, der_sig(r_s1, N - 1), 0, "algebraically valid signature with s = n - 1 rejected")

    # 3. Critical r + n < p edge case: R has x(R) in [n, p), so r = x(R) - n in [1, p - n)
    R_large_x = point_at_x(N + 1)
    assert N <= R_large_x[0] < P
    r_alias = R_large_x[0] - N
    s_alias = 42
    Q_alias = pt_mul(pow(r_alias, -1, N), pt_add(pt_mul(s_alias, R_large_x), pt_neg(pt_mul(z_bnd, G))))
    add(pubkey_uncompressed(Q_alias), msg_bnd, der_sig(r_alias, s_alias), 1, "valid signature where x(R) >= n (r in [1, p - n), exercises r + n < p path)")
    add(pubkey_uncompressed(Q_alias), msg_bnd, der_sig(R_large_x[0], s_alias), 0, "unreduced r = x(R) >= n rejected")

    # r small (1-byte DER integer) and r with MSB set (65-byte DER integer with 0x00 sign pad)
    R_rsmall = point_at_x(1)
    r_small = R_rsmall[0]
    Q_rsmall = pt_mul(pow(r_small, -1, N), pt_add(pt_mul(5, R_rsmall), pt_neg(pt_mul(z_bnd, G))))
    add(pubkey_uncompressed(Q_rsmall), msg_bnd, der_sig(r_small, 5), 1, f"valid signature with tiny 1-byte r = {r_small}")

    R_msb = point_at_x(1 << 511)
    r_msb = R_msb[0] % N
    assert r_msb >> 511 == 1
    Q_msb = pt_mul(pow(r_msb, -1, N), pt_add(pt_mul(1 << 503, R_msb), pt_neg(pt_mul(z_bnd, G))))
    sig_msb = der_sig(r_msb, 1 << 503)
    assert sig_msb[:3] == b"\x30\x81\x85"  # seqlen = 67 + 66 = 133 = 0x85 (max low-S DER length = 136B)
    add(pubkey_uncompressed(Q_msb), msg_bnd, sig_msb, 1, "valid max-length low-S DER signature (136B, 0x30 0x81 0x85 long-form sequence)")

    # Exact X.690 short-form / long-form DER sequence length boundary: seqlen = 127 vs seqlen = 128
    # r_msb_tlv is 67 bytes (2 + 65); s of 58 bytes (1 << 462) gives s_tlv of 60 bytes -> seqlen = 127 (0x7f)
    s_len60 = 1 << (57 * 8 + 6)
    assert len(der_int_minimal(s_len60)) == 60
    body_127 = der_int_minimal(r_msb) + der_int_minimal(s_len60)
    assert len(body_127) == 127
    Q_127 = pt_mul(pow(r_msb, -1, N), pt_add(pt_mul(s_len60, R_msb), pt_neg(pt_mul(z_bnd, G))))
    add(pubkey_uncompressed(Q_127), msg_bnd, b"\x30\x7f" + body_127, 1, "valid signature at X.690 max short-form sequence length (seqlen = 127)")
    add(pubkey_uncompressed(Q_127), msg_bnd, b"\x30\x81\x7f" + body_127, 0, "non-minimal BER 0x81 sequence length at seqlen = 127 rejected")

    # s of 59 bytes (1 << 470) gives s_tlv of 61 bytes -> seqlen = 128 (0x80)
    s_len61 = 1 << (58 * 8 + 6)
    assert len(der_int_minimal(s_len61)) == 61
    body_128 = der_int_minimal(r_msb) + der_int_minimal(s_len61)
    assert len(body_128) == 128
    Q_128 = pt_mul(pow(r_msb, -1, N), pt_add(pt_mul(s_len61, R_msb), pt_neg(pt_mul(z_bnd, G))))
    add(pubkey_uncompressed(Q_128), msg_bnd, b"\x30\x81\x80" + body_128, 1, "valid signature at X.690 min long-form sequence length (seqlen = 128)")

    # 4. Out-of-range (r, s) values
    for bad_r, desc in [
        (0, "r = 0"),
        (P - N, "r = p - n (boundary of r + n == p)"),
        (N - 1, "r = n - 1 (wrong r)"),
        (N, "r = n"),
        (N + 1, "r = n + 1"),
        (P, "r = p"),
        (P + 1, "r = p + 1"),
        ((1 << 512) - 1, "r = 2^512 - 1"),
        (1 << 512, "r = 2^512 (65-byte unsigned integer)"),
    ]:
        add(pk1, b"123400", der_sig(bad_r, s0), 0, f"invalid range: {desc}")

    for bad_s, desc in [
        (0, "s = 0"),
        (N, "s = n"),
        (N + 1, "s = n + 1"),
        (P, "s = p"),
        ((1 << 512) - 1, "s = 2^512 - 1"),
        (1 << 512, "s = 2^512 (65-byte unsigned integer)"),
    ]:
        add(pk1, b"123400", der_sig(r0, bad_s), 0, f"invalid range: {desc}")

    add(pk1, b"123400", der_sig(0, 0), 0, "r = 0 and s = 0")
    add(pk1, b"123400", der_sig(N, N), 0, "r = n and s = n")

    # 5. Strict BIP-66 / X.690 DER encoding violations around valid (r0, s0)
    r_tlv = der_int_minimal(r0)
    s_tlv = der_int_minimal(s0)
    body0 = r_tlv + s_tlv
    valid_der = der_seq(body0)

    add(pk1, b"123400", b"", 0, "empty signature")
    add(pk1, b"123400", b"\x30\x00", 0, "empty ASN.1 sequence")
    add(pk1, b"123400", valid_der[:-1], 0, "truncated signature (missing last byte)")
    add(pk1, b"123400", valid_der + b"\x00", 0, "trailing zero byte after DER sequence")
    add(pk1, b"123400", valid_der + b"\x01", 0, "trailing SIGHASH_ALL byte after DER sequence")
    add(pk1, b"123400", b"\x31" + valid_der[1:], 0, "wrong container tag 0x31 (SET instead of SEQUENCE)")
    add(pk1, b"123400", b"\x30" + der_len(len(body0) + 1) + body0, 0, "sequence length 1 byte larger than actual")
    add(pk1, b"123400", b"\x30" + der_len(len(body0) - 1) + body0, 0, "sequence length 1 byte smaller than actual")
    add(pk1, b"123400", b"\x30\x80" + body0 + b"\x00\x00", 0, "BER indefinite-length sequence")
    body_small = der_int_minimal(r_small) + der_int_minimal(5)
    assert len(body_small) < 128
    add(pubkey_uncompressed(Q_rsmall), msg_bnd, b"\x30\x81" + bytes([len(body_small)]) + body_small, 0, "non-minimal BER long-form sequence length (0x81) on short signature")
    add(pk1, b"123400", b"\x30\x82\x00" + bytes([len(body0)]) + body0, 0, "non-minimal BER 2-byte sequence length (0x82)")
    add(pk1, b"123400", b"\x30\x84\xff\xff\xff\xff" + body0, 0, "4-byte length overflow")

    # Integer tag / padding / sign violations on r and s
    bad_r_tag = b"\x03" + r_tlv[1:] + s_tlv
    add(pk1, b"123400", der_seq(bad_r_tag), 0, "wrong tag 0x03 for r")
    bad_s_tag = r_tlv + b"\x03" + s_tlv[1:]
    add(pk1, b"123400", der_seq(bad_s_tag), 0, "wrong tag 0x03 for s")

    zero_len_r = b"\x02\x00" + s_tlv
    add(pk1, b"123400", der_seq(zero_len_r), 0, "zero-length integer for r")
    zero_len_s = r_tlv + b"\x02\x00"
    add(pk1, b"123400", der_seq(zero_len_s), 0, "zero-length integer for s")

    # Unnecessary leading 0x00 on positive integer (r_raw[0] <= 0x7f by minimal DER invariant)
    r_raw = r_tlv[2:]
    assert (r_raw[0] & 0x80) == 0
    padded_r = b"\x02" + der_len(len(r_raw) + 1) + b"\x00" + r_raw + s_tlv
    add(pk1, b"123400", der_seq(padded_r), 0, "unnecessary leading 0x00 byte on r")

    s_raw = s_tlv[2:]
    assert (s_raw[0] & 0x80) == 0
    padded_s = r_tlv + b"\x02" + der_len(len(s_raw) + 1) + b"\x00" + s_raw
    add(pk1, b"123400", der_seq(padded_s), 0, "unnecessary leading 0x00 byte on s")

    # Negative r / negative s (strip 0x00 sign pad from MSB-set r_msb, or set MSB)
    r_msb_tlv = der_int_minimal(r_msb)
    assert r_msb_tlv[2] == 0x00 and (r_msb_tlv[3] & 0x80) != 0
    neg_r_body = b"\x02" + der_len(len(r_msb_tlv) - 3) + r_msb_tlv[3:] + der_int_minimal(1 << 503)
    add(pubkey_uncompressed(Q_msb), msg_bnd, der_seq(neg_r_body), 0, "negative DER integer r (missing 0x00 sign pad when MSB set)")

    neg_s_raw = bytes([s_raw[0] | 0x80]) + s_raw[1:]
    neg_s_body = r_tlv + b"\x02" + der_len(len(neg_s_raw)) + neg_s_raw
    add(pk1, b"123400", der_seq(neg_s_body), 0, "negative DER integer s (MSB set without 0x00 pad)")

    # Long-form length on r or s
    long_r_body = b"\x02\x81" + bytes([len(r_raw)]) + r_raw + s_tlv
    add(pk1, b"123400", der_seq(long_r_body), 0, "BER long-form length on r")
    long_s_body = r_tlv + b"\x02\x81" + bytes([len(s_raw)]) + s_raw
    add(pk1, b"123400", der_seq(long_s_body), 0, "BER long-form length on s")

    # Extra third integer inside sequence
    three_ints = r_tlv + s_tlv + b"\x02\x01\x01"
    add(pk1, b"123400", der_seq(three_ints), 0, "extra third INTEGER inside DER sequence")

    # Missing s integer inside sequence
    only_r = r_tlv
    add(pk1, b"123400", der_seq(only_r), 0, "missing s INTEGER inside DER sequence")

    return vectors


def main():
    vectors = build_vectors()
    offset_msg_running = 0
    offset_pk_running = 0
    offset_sig = 0
    num_vectors = 0
    out = ""
    messages = ""
    signatures = ""
    public_keys = ""
    cache_msgs = {}
    cache_public_keys = {}

    for tcid, (pk_bytes, msg_bytes, sig_bytes, expected_verify, comment) in enumerate(vectors, start=1):
        sig_hex = sig_bytes.hex()
        msg_hex = msg_bytes.hex()
        pk_hex = pk_bytes.hex()
        sig_size = len(sig_bytes)
        msg_size = len(msg_bytes)

        if signatures and sig_size != 0:
            signatures += ",\n  "
        signatures += to_c_array(sig_hex)

        new_msg = False
        msg_c = to_c_array(msg_hex)
        msg_offset = offset_msg_running
        if msg_hex not in cache_msgs:
            if messages and msg_size != 0:
                messages += ",\n  "
            cache_msgs[msg_hex] = offset_msg_running
            messages += msg_c
            new_msg = True
        else:
            msg_offset = cache_msgs[msg_hex]

        new_pk = False
        pk_c = to_c_array(pk_hex)
        pk_offset = offset_pk_running
        if pk_hex not in cache_public_keys:
            if public_keys:
                public_keys += ",\n  "
            cache_public_keys[pk_hex] = offset_pk_running
            public_keys += pk_c
            new_pk = True
        else:
            pk_offset = cache_public_keys[pk_hex]

        out += f"  /* tcId: {tcid}. {comment} */\n"
        out += f"  {{{pk_offset}, {msg_offset}, {msg_size}, {offset_sig}, {sig_size}, {expected_verify} }},\n"
        if new_msg:
            offset_msg_running += msg_size
        if new_pk:
            offset_pk_running += 129
        offset_sig += sig_size
        num_vectors += 1

    print("/* Note: this file was autogenerated using tests_edgecases_generate_ecdsa.py. Do not edit. */")
    print(f"#define SECP512K1_ECDSA_WYCHEPROOF_NUMBER_TESTVECTORS ({num_vectors})")
    print(
        """
typedef struct {
    size_t pk_offset;
    size_t msg_offset;
    size_t msg_len;
    size_t sig_offset;
    size_t sig_len;
    int expected_verify;
} wycheproof_ecdsa_testvector;
"""
    )
    print("static const unsigned char wycheproof_ecdsa_messages[]    = { " + messages + "};\n")
    print("static const unsigned char wycheproof_ecdsa_public_keys[] = { " + public_keys + "};\n")
    print("static const unsigned char wycheproof_ecdsa_signatures[]  = { " + signatures + "};\n")
    print("static const wycheproof_ecdsa_testvector testvectors[SECP512K1_ECDSA_WYCHEPROOF_NUMBER_TESTVECTORS] = {")
    print(out, end="")
    print("};")


if __name__ == "__main__":
    main()

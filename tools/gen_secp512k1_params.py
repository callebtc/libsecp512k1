#!/usr/bin/env python3
# Copyright (c) 2026 The libsecp512k1 developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php.

"""Deterministic ("Nothing-Up-My-Sleeve") parameter & constant generator for secp512k1.

Usage:
  python3 tools/gen_secp512k1_params.py             # Verify & print full C/Sage constant summary
  python3 tools/gen_secp512k1_params.py --json      # Emit machine-readable JSON of all constants
  python3 tools/gen_secp512k1_params.py --search    # Re-run full NUMS search from c = 9 upward
"""

import argparse
from fractions import Fraction
import hashlib
import json
from math import isqrt
import struct
import sys

# Small odd primes for fast trial division
SMALL_PRIMES = [
    p for p in range(3, 50000, 2)
    if all(p % d != 0 for d in range(3, isqrt(p) + 1, 2))
]


def is_probable_prime(n: int) -> bool:
    """Deterministic Miller-Rabin for 64-bit, strong multi-base MR for 512-bit.

    Note: True mathematical primality proofs (ECPP down to < 2^24) are verified
    separately by tools/verify_secp512k1_certs.py.
    """
    if n < 2:
        return False
    if n % 2 == 0:
        return n == 2
    for sp in SMALL_PRIMES[:400]:
        if n == sp:
            return True
        if n % sp == 0:
            return False
    d = n - 1
    s = 0
    while (d & 1) == 0:
        d >>= 1
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53):
        if a >= n:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def cornacchia_4p(p: int) -> tuple[int, int]:
    """Solve A^2 + 3*B^2 = 4*p (A, B > 0) for prime p == 7 (mod 12)."""
    assert p % 12 == 7
    r = pow(p - 3, (p + 1) // 4, p)
    assert (r * r + 3) % p == 0
    if (r & 1) == 0:
        r = p - r
    a, b = 2 * p, r
    limit = isqrt(4 * p)
    while b > limit:
        a, b = b, a % b
    rem = 4 * p - b * b
    assert rem % 3 == 0
    B = isqrt(rem // 3)
    assert b * b + 3 * B * B == 4 * p
    return b, B


def ec_add(P, Q, p: int):
    """Affine point addition on y^2 = x^3 + b over F_p (a = 0)."""
    if P is None:
        return Q
    if Q is None:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = (3 * x1 * x1) * pow(2 * y1, -1, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


def ec_mul(k: int, P, p: int):
    """Double-and-add scalar multiplication on y^2 = x^3 + b over F_p."""
    if k < 0:
        assert P is not None
        P = (P[0], (-P[1]) % p)
        k = -k
    R = None
    Q = P
    while k > 0:
        if k & 1:
            R = ec_add(R, Q, p)
        Q = ec_add(Q, Q, p)
        k >>= 1
    return R


def lift_x_even(x: int, b: int, p: int):
    """Lift x to (x, y) on y^2 = x^3 + b with even y, or return None."""
    rhs = (pow(x, 3, p) + b) % p
    if rhs == 0:
        return (x % p, 0)
    y = pow(rhs, (p + 1) // 4, p)
    if (y * y) % p != rhs:
        return None
    if y & 1:
        y = p - y
    return (x % p, y)


def check_glv_babai_bounds(p: int, n: int) -> dict | None:
    """Compute 512-bit GLV lattice constants (768-bit Babai shift) and verify Lemmas 1-5."""
    t = p + 1 - n
    if t <= isqrt(p) + 2:
        return None
    rem = 4 * p - t * t
    if rem <= 0 or rem % 3 != 0:
        return None
    c_tof = isqrt(rem // 3)
    if c_tof * c_tof * 3 != rem:
        return None
    if c_tof >= isqrt(n):
        return None

    A1 = (t - c_tof) // 2 - 1
    B1 = -c_tof
    A2 = (t + c_tof) // 2 - 1
    B2 = (t - c_tof) // 2 - 1

    assert A1 * B2 - B1 * A2 == n
    assert 0 < B2 < isqrt(n)
    assert 0 < -B1 < isqrt(n)

    G1 = ((B2 << 769) + n) // (2 * n)
    G2 = (((-B1) << 769) + n) // (2 * n)
    if not (0 < G1 < n and 0 < G2 < n):
        return None

    eps1 = (1 << 512) * abs(Fraction(G1, 1 << 768) - Fraction(B2, n))
    eps2 = (1 << 512) * abs(Fraction(G2, 1 << 768) - Fraction(-B1, n))
    err_k1 = A1 * eps1 + A2 * eps2
    err_k2 = (-B1) * eps1 + B2 * eps2
    if not (err_k1 < Fraction(1, 2) and err_k2 < Fraction(1, 2)):
        return None

    k1_bound = (A1 + A2 + 1) // 2
    k2_bound = (-B1 + B2) // 2 + 1
    assert k1_bound < (1 << 256)
    assert k2_bound < (1 << 256)

    return {
        "t": t,
        "c_tof": c_tof,
        "A1": A1,
        "B1": B1,
        "A2": A2,
        "B2": B2,
        "minus_b1": -B1,
        "minus_b2_mod_n": (-B2) % n,
        "G1": G1,
        "G2": G2,
        "k1_bound": k1_bound,
        "k2_bound": k2_bound,
        "special_k": (1 << 767) // G2 if n * G2 > ((-B1) << 768) else (1 << 767) // G2 + 1,
        "err_k1": float(err_k1),
        "err_k2": float(err_k2),
    }


def check_mov_degree(p: int, mod: int, min_deg: int = 10000) -> bool:
    acc = 1
    for _ in range(1, min_deg + 1):
        acc = (acc * p) % mod
        if acc == 1:
            return False
    return True


def valid_traces_for_prime(p: int) -> dict[int, dict]:
    """Return {n: glv_info} for all valid traces on p == 7 (mod 12)."""
    if not is_probable_prime(p):
        return {}
    A, B = cornacchia_4p(p)
    sqrt_p = isqrt(p)
    traces = (A, -A, (A + 3 * B) // 2, -(A + 3 * B) // 2, (A - 3 * B) // 2, -(A - 3 * B) // 2)
    valid = {}
    for t in traces:
        if t <= sqrt_p + 2 or (t & 1) == 0:
            continue
        n = p + 1 - t
        if n >= (1 << 512) or n % 3 != 1:
            continue
        assert (1 << 256) < ((1 << 512) - n) < (1 << 257)
        nt = p + 1 + t
        if nt % 3 != 0:
            continue
        q_tw = nt // 3
        if (q_tw & 1) == 0:
            continue
        if any(n % sp == 0 or q_tw % sp == 0 for sp in SMALL_PRIMES[:400]):
            continue
        if not (is_probable_prime(n) and is_probable_prime(q_tw)):
            continue
        glv = check_glv_babai_bounds(p, n)
        if glv is None:
            continue
        if not (check_mov_degree(p, n) and check_mov_degree(p, q_tw)):
            continue
        glv["q_twist"] = q_tw
        valid[n] = glv
    return valid


def find_minimal_b_for_valid_orders(p: int, valid_orders: dict[int, dict]) -> tuple[int, int]:
    """Iterate b = 1, 2, 3, ... and return (b, n) for the smallest b whose order is in valid_orders."""
    for b in range(1, 10000):
        for x in range(1, 500):
            pt = lift_x_even(x, b, p)
            if pt is not None:
                for n_cand in valid_orders:
                    if ec_mul(n_cand, pt, p) is None:
                        return b, n_cand
                break
    raise RuntimeError("Failed to match curve order for any b")


def run_nums_search() -> tuple[int, int, int, dict]:
    """Run the full deterministic NUMS search from c = 9 upward."""
    base = 1 << 512
    c_start = (base - 7) % 12 or 12
    for c in range(c_start, 150_000_000, 12):
        p = base - c
        valid = valid_traces_for_prime(p)
        if valid:
            b, n = find_minimal_b_for_valid_orders(p, valid)
            return c, b, n, valid[n]
    raise RuntimeError("No candidate found in range")


# Canonical NUMS solution verified by run_nums_search()
CANONICAL_C = 115401765  # 0x6e0e425
CANONICAL_B = 3


def derive_nums_generator(p: int, b: int, n: int) -> tuple[int, int, int]:
    """Derive G = lift_x_even(SHA512('secp512k1 generator:<ctr>')) for minimal ctr >= 0."""
    for ctr in range(1000):
        digest = hashlib.sha512(f"secp512k1 generator:{ctr}".encode("ascii")).digest()
        gx = int.from_bytes(digest, "big")
        if 0 < gx < p:
            pt = lift_x_even(gx, b, p)
            if pt is not None:
                assert ec_mul(n, pt, p) is None
                return ctr, pt[0], pt[1]
    raise RuntimeError("Generator search failed")


def derive_endomorphism(p: int, n: int, G: tuple[int, int], glv: dict) -> tuple[int, int]:
    """Derive canonical (beta, lambda) matching positive c_tof GLV basis."""
    for g_n in range(2, 100):
        l1 = pow(g_n, (n - 1) // 3, n)
        if l1 != 1:
            break
    l2 = (l1 * l1) % n
    lam = l1 if (glv["A1"] + l1 * glv["B1"]) % n == 0 else l2
    assert (glv["A1"] + lam * glv["B1"]) % n == 0
    assert (glv["A2"] + lam * glv["B2"]) % n == 0
    assert (lam * lam + lam + 1) % n == 0

    for g_p in range(2, 100):
        b1 = pow(g_p, (p - 1) // 3, p)
        if b1 != 1:
            break
    b2 = (b1 * b1) % p
    beta = b1 if ec_mul(lam, G, p) == ((b1 * G[0]) % p, G[1]) else b2
    assert (beta * beta + beta + 1) % p == 0
    assert ec_mul(lam, G, p) == ((beta * G[0]) % p, G[1])

    # Verify GLV split round-trip on edge-case scalars
    G1, G2 = glv["G1"], glv["G2"]
    mb1, mb2 = glv["minus_b1"], glv["minus_b2_mod_n"]

    def rnddiv2(v: int) -> int:
        return (v + 1) >> 1 if (v & 1) else (v >> 1)

    def split_lambda(k: int) -> tuple[int, int]:
        c1 = rnddiv2((k * G1) >> 767)
        c2 = rnddiv2((k * G2) >> 767)
        r2 = (c1 * mb1 + c2 * mb2) % n
        r1 = (k + r2 * (n - lam)) % n
        return r1, r2

    for k_test in (0, 1, 2, n - 1, n // 2, glv["special_k"], glv["special_k"] - 1):
        k_mod = k_test % n
        r1, r2 = split_lambda(k_mod)
        assert (r1 + lam * r2) % n == k_mod
        abs_r1 = r1 if r1 < (1 << 256) else n - r1
        abs_r2 = r2 if r2 < (1 << 256) else n - r2
        assert abs_r1 < glv["k1_bound"] < (1 << 256)
        assert abs_r2 < glv["k2_bound"] < (1 << 256)

    assert split_lambda(glv["special_k"]) != split_lambda(glv["special_k"] + n)
    return beta, lam


def derive_exhaustive_subgroups(p: int, n_real: int, beta: int, max_order: int = 1000) -> dict:
    """Replicate sage/gen_exhaustive_groups.sage over F_p in pure Python."""
    A, B = cornacchia_4p(p)
    all_orders = [
        p + 1 - A,
        p + 1 + A,
        p + 1 - (A + 3 * B) // 2,
        p + 1 + (A + 3 * B) // 2,
        p + 1 - (A - 3 * B) // 2,
        p + 1 + (A - 3 * B) // 2,
    ]
    orders_done = set()
    solutions = {}

    for b_val in range(1, 200):
        if len(orders_done) == 6:
            break
        sample_pts = []
        for x in range(1, 400):
            pt = lift_x_even(x, b_val, p)
            if pt is not None:
                sample_pts.append(pt)
                if len(sample_pts) >= 6:
                    break
        matched_ord = None
        for cand_ord in all_orders:
            if all(ec_mul(cand_ord, pt, p) is None for pt in sample_pts):
                matched_ord = cand_ord
                break
        assert matched_ord is not None
        if matched_ord in orders_done:
            continue
        orders_done.add(matched_ord)
        if matched_ord == n_real:
            continue

        rem = matched_ord
        prime_factors = []
        for f in range(4, max_order + 1):
            if rem % f == 0 and is_probable_prime(f):
                cnt = 0
                while rem % f == 0:
                    rem //= f
                    cnt += 1
                prime_factors.append((f, cnt))

        for f, mult in prime_factors:
            if f % 3 != 1:
                continue
            cbrts = sorted(c for c in range(2, f) if pow(c, 3, f) == 1)
            cof_full = matched_ord // (f ** mult)
            # Collect all non-zero f-torsion points in E_{b_val}(F_p)[f]
            torsion_pts = set()
            for x in range(1, 1500):
                pt = lift_x_even(x, b_val, p)
                if pt is None:
                    continue
                q = ec_mul(cof_full, pt, p)
                if q is None:
                    continue
                # Reduce q of order f^k (1 <= k <= mult) into order f
                while True:
                    qf = ec_mul(f, q, p)
                    if qf is None:
                        break
                    q = qf
                if q not in torsion_pts:
                    # Expand subgroup generated by q (and with existing torsion_pts)
                    cur_list = list(torsion_pts) or [None]
                    acc = None
                    for _ in range(1, f):
                        acc = ec_add(acc, q, p)
                        torsion_pts.add(acc)
                        for existing in cur_list:
                            if existing is not None:
                                comb = ec_add(existing, acc, p)
                                if comb is not None:
                                    torsion_pts.add(comb)
                if len(torsion_pts) == (f ** mult) - 1:
                    break
                if mult > 1 and x > 200 and len(torsion_pts) >= f - 1:
                    # Either cyclic Z/f^2Z (size f - 1) or (Z/fZ)^2 (size f^2 - 1)
                    if len(torsion_pts) in (f - 1, f * f - 1):
                        break
            assert len(torsion_pts) in (f - 1, f * f - 1)
            for cur in sorted(torsion_pts):
                lam_f = None
                target_endo = ((beta * cur[0]) % p, cur[1])
                for l_cand in cbrts:
                    if ec_mul(l_cand, cur, p) == target_endo:
                        lam_f = l_cand
                        break
                if lam_f is not None:
                    full_g = ec_add(cur, cur, p)
                    solutions.setdefault(f, []).append(
                        (b_val, cur[0], cur[1], full_g[0], full_g[1], lam_f)
                    )

    chosen = {}
    for f in sorted(solutions.keys()):
        b_val, hx, hy, gx, gy, lam_f = min(solutions[f])
        chosen[f] = {
            "b": b_val,
            "half_g": (hx, hy),
            "g": (gx, gy),
            "lambda": lam_f,
        }
    return chosen


# SHA-512 single-block compression in pure Python to compute 8-word midstates
SHA512_IV = (
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
)

SHA512_K = (
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
)


def sha512_compress_block(state: tuple[int, ...], block128: bytes) -> tuple[int, ...]:
    assert len(block128) == 128
    M64 = (1 << 64) - 1

    def rotr(x: int, n: int) -> int:
        return ((x >> n) | (x << (64 - n))) & M64

    w = list(struct.unpack(">16Q", block128)) + [0] * 64
    for i in range(16, 80):
        s0 = rotr(w[i - 15], 1) ^ rotr(w[i - 15], 8) ^ (w[i - 15] >> 7)
        s1 = rotr(w[i - 2], 19) ^ rotr(w[i - 2], 61) ^ (w[i - 2] >> 6)
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & M64

    a, b, c, d, e, f, g, h = state
    for i in range(80):
        S1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41)
        ch = (e & f) ^ ((~e & M64) & g)
        t1 = (h + S1 + ch + SHA512_K[i] + w[i]) & M64
        S0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & M64
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & M64, c, b, a, (t1 + t2) & M64

    return tuple((s + v) & M64 for s, v in zip(state, (a, b, c, d, e, f, g, h)))


TAGGED_HASH_TAGS = [
    # schnorrsig
    "BIP0340-512/nonce",
    "BIP0340-512/aux",
    "BIP0340-512/challenge",
    # musig
    "KeyAgg-512 list",
    "KeyAgg-512 coefficient",
    "MuSig-512/aux",
    "MuSig-512/nonce",
    "MuSig-512/noncecoef",
    # ellswift
    "secp512k1_ellswift_encode",
    "secp512k1_ellswift_create",
    "bip324_ellswift_xonly_ecdh_512",
    # silentpayments
    "BIP0352-512/Inputs",
    "BIP0352-512/SharedSecret",
    "BIP0352-512/Label",
]


def u512_to_u32_be16(val: int) -> list[int]:
    """Return 16 big-endian uint32 words [d15, d14, ..., d0] for FE_CONST / SCALAR_CONST."""
    assert 0 <= val < (1 << 512)
    return [(val >> (32 * (15 - i))) & 0xFFFFFFFF for i in range(16)]


def to_signed_limbs(val: int, bits: int, count: int) -> list[int]:
    """Pack non-negative integer into `count` limbs of `bits` bits each."""
    mask = (1 << bits) - 1
    return [(val >> (bits * i)) & mask for i in range(count)]


def build_all_constants(verify_search: bool = False) -> dict:
    if verify_search:
        c, b, n_found, glv = run_nums_search()
        assert c == CANONICAL_C
        if CANONICAL_B is not None:
            assert b == CANONICAL_B
        p = (1 << 512) - c
        n = n_found
    else:
        c = CANONICAL_C
        p = (1 << 512) - c
        valid = valid_traces_for_prime(p)
        b, n = find_minimal_b_for_valid_orders(p, valid)
        if CANONICAL_B is not None:
            assert b == CANONICAL_B
        glv = valid[n]

    ctr, gx, gy = derive_nums_generator(p, b, n)
    beta, lam = derive_endomorphism(p, n, (gx, gy), glv)
    exhaustive = derive_exhaustive_subgroups(p, n, beta)

    # ElligatorSwift constants: c0 = (-3)^((p+1)/4) mod p (canonical QR root)
    c0 = pow(p - 3, (p + 1) // 4, p)
    assert (c0 * c0 + 3) % p == 0
    assert pow(c0, (p - 1) // 2, p) == 1
    inv2 = (p + 1) // 2
    ellswift_c1 = ((c0 - 1) * inv2) % p
    ellswift_c2 = ((-c0 - 1) * inv2) % p
    ellswift_c3 = (-ellswift_c1) % p
    ellswift_c4 = (-ellswift_c2) % p
    assert ellswift_c1 == beta

    # ecmult_const_K = (2^l - 2^257 - 1) * (1 + lambda) mod n
    ecmult_const_K = {}
    for l_bits in (257, 258, 259, 260, 264):
        ecmult_const_K[l_bits] = (((1 << l_bits) - (1 << 257) - 1) * (1 + lam)) % n

    # TaggedHash512 8-word midstates (after 128-byte SHA512(tag)||SHA512(tag) block)
    tag_midstates = {}
    tag_prefixes = {}
    for tag in TAGGED_HASH_TAGS:
        th = hashlib.sha512(tag.encode("ascii")).digest()
        block128 = th + th
        ms = sha512_compress_block(SHA512_IV, block128)
        # Verify midstate against hashlib on an example suffix
        pad_msg = b"verify_midstate"
        final_pad = pad_msg + b"\x80" + b"\x00" * (111 - len(pad_msg)) + struct.pack(">QQ", 0, (128 + len(pad_msg)) * 8)
        ms2 = sha512_compress_block(ms, final_pad)
        assert struct.pack(">8Q", *ms2) == hashlib.sha512(block128 + pad_msg).digest()
        tag_midstates[tag] = [f"0x{w:016x}" for w in ms]
        tag_prefixes[tag] = block128.hex()

    aux_th = hashlib.sha512(b"BIP0340-512/aux").digest()
    zero_mask = hashlib.sha512(aux_th + aux_th + b"\x00" * 64).digest()

    return {
        "c": c,
        "b": b,
        "p": f"0x{p:0128x}",
        "p_u32_be16": [f"0x{w:08x}" for w in u512_to_u32_be16(p)],
        "n": f"0x{n:0128x}",
        "n_u32_be16": [f"0x{w:08x}" for w in u512_to_u32_be16(n)],
        "n_u64_le8": [f"0x{(n >> (64 * i)) & ((1 << 64) - 1):016x}" for i in range(8)],
        "two512_minus_n": f"0x{(1 << 512) - n:066x}",
        "n_c_u64_le5": [
            f"0x{(((1 << 512) - n) >> (64 * i)) & ((1 << 64) - 1):016x}" for i in range(5)
        ],
        "n_half_u64_le8": [
            f"0x{((n >> 1) >> (64 * i)) & ((1 << 64) - 1):016x}" for i in range(8)
        ],
        "p_minus_n": f"0x{p - n:0128x}",
        "q_twist": f"0x{glv['q_twist']:0128x}",
        "generator_ctr": ctr,
        "Gx": f"0x{gx:0128x}",
        "Gy": f"0x{gy:0128x}",
        "beta": f"0x{beta:0128x}",
        "lambda": f"0x{lam:0128x}",
        "glv": {
            "minus_b1": f"0x{glv['minus_b1']:0128x}",
            "minus_b2_mod_n": f"0x{glv['minus_b2_mod_n']:0128x}",
            "g1": f"0x{glv['G1']:0128x}",
            "g2": f"0x{glv['G2']:0128x}",
            "k1_bound": f"0x{glv['k1_bound']:0128x}",
            "k2_bound": f"0x{glv['k2_bound']:0128x}",
            "special_k": f"0x{glv['special_k']:0128x}",
            "err_k1": glv["err_k1"],
            "err_k2": glv["err_k2"],
        },
        "modinv": {
            "fe_signed62": [f"0x{v:016x}" for v in to_signed_limbs(p, 62, 9)],
            "fe_inv62": f"0x{pow(p, -1, 1 << 62):016x}",
            "fe_signed30": [f"0x{v:08x}" for v in to_signed_limbs(p, 30, 18)],
            "fe_inv30": f"0x{pow(p, -1, 1 << 30):08x}",
            "scalar_signed62": [f"0x{v:016x}" for v in to_signed_limbs(n, 62, 9)],
            "scalar_inv62": f"0x{pow(n, -1, 1 << 62):016x}",
            "scalar_signed30": [f"0x{v:08x}" for v in to_signed_limbs(n, 30, 18)],
            "scalar_inv30": f"0x{pow(n, -1, 1 << 30):08x}",
        },
        "ecmult_const_K": {str(k): f"0x{v:0128x}" for k, v in ecmult_const_K.items()},
        "ellswift": {
            "c0": f"0x{c0:0128x}",
            "c1": f"0x{ellswift_c1:0128x}",
            "c2": f"0x{ellswift_c2:0128x}",
            "c3": f"0x{ellswift_c3:0128x}",
            "c4": f"0x{ellswift_c4:0128x}",
        },
        "exhaustive_subgroups": {
            str(f): {
                "b": info["b"],
                "lambda": info["lambda"],
                "gx": f"0x{info['g'][0]:0128x}",
                "gy": f"0x{info['g'][1]:0128x}",
            }
            for f, info in exhaustive.items()
        },
        "tagged_hash512_midstates": tag_midstates,
        "tagged_hash512_prefixes128": tag_prefixes,
        "bip340_512_zero_mask64": zero_mask.hex(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Output JSON")
    parser.add_argument("--search", action="store_true", help="Run full NUMS search from c=9")
    args = parser.parse_args()

    data = build_all_constants(verify_search=args.search)
    if args.json:
        print(json.dumps(data, indent=2))
        return 0

    print("=== secp512k1 Canonical Domain Parameters & Derived Constants ===")
    print(f"p        = {data['p']} (2^512 - {data['c']})")
    print(f"b        = {data['b']} (y^2 = x^3 + {data['b']})")
    print(f"n        = {data['n']}")
    print(f"2^512-n  = {data['two512_minus_n']}")
    print(f"q_twist  = {data['q_twist']} (n_twist = 3 * q_twist)")
    print(f"G (ctr={data['generator_ctr']}):")
    print(f"  Gx     = {data['Gx']}")
    print(f"  Gy     = {data['Gy']}")
    print(f"beta     = {data['beta']}")
    print(f"lambda   = {data['lambda']}")
    print(f"GLV Babai errors: err_k1={data['glv']['err_k1']:.6f} (< 0.5), err_k2={data['glv']['err_k2']:.6f} (< 0.5)")
    print(f"Exhaustive subgroup orders (< 2000): {list(data['exhaustive_subgroups'].keys())}")
    for order_str, info in data["exhaustive_subgroups"].items():
        print(f"  order {order_str:>4s}: B={info['b']}, lambda={info['lambda']}")
    print("All algebraic, GLV, MOV (>10,000), and ElligatorSwift invariants verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

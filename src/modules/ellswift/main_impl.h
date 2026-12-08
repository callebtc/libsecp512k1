/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_MODULE_ELLSWIFT_MAIN_H
#define SECP512K1_MODULE_ELLSWIFT_MAIN_H

#include "../../../include/secp512k1.h"
#include "../../../include/secp512k1_ellswift.h"
#include "../../eckey.h"
#include "../../hash.h"

/** c1 = (sqrt(-3)-1)/2 */
static const secp512k1_fe secp512k1_ellswift_c1 = SECP512K1_FE_CONST(0xbdc02cf7, 0xb389ed8d, 0xfb274d03, 0xf0bd3977, 0x8ff4b11a, 0xb89ba4d2, 0xea6ece04, 0x733fee92, 0x96360825, 0x2706acec, 0x1cd1d6ee, 0xc030dc88, 0x1f070c01, 0x9485a07a, 0xfdf6e195, 0xc499206d);
/** c2 = (-sqrt(-3)-1)/2 = -(c1+1) */
static const secp512k1_fe secp512k1_ellswift_c2 = SECP512K1_FE_CONST(0x423fd308, 0x4c761272, 0x04d8b2fc, 0x0f42c688, 0x700b4ee5, 0x47645b2d, 0x159131fb, 0x8cc0116d, 0x69c9f7da, 0xd8f95313, 0xe32e2911, 0x3fcf2377, 0xe0f8f3fe, 0x6b7a5f85, 0x02091e6a, 0x3485fb6d);
/** c3 = (-sqrt(-3)+1)/2 = -c1 = c2+1 */
static const secp512k1_fe secp512k1_ellswift_c3 = SECP512K1_FE_CONST(0x423fd308, 0x4c761272, 0x04d8b2fc, 0x0f42c688, 0x700b4ee5, 0x47645b2d, 0x159131fb, 0x8cc0116d, 0x69c9f7da, 0xd8f95313, 0xe32e2911, 0x3fcf2377, 0xe0f8f3fe, 0x6b7a5f85, 0x02091e6a, 0x3485fb6e);
/** c4 = (sqrt(-3)+1)/2 = -c2 = c1+1 */
static const secp512k1_fe secp512k1_ellswift_c4 = SECP512K1_FE_CONST(0xbdc02cf7, 0xb389ed8d, 0xfb274d03, 0xf0bd3977, 0x8ff4b11a, 0xb89ba4d2, 0xea6ece04, 0x733fee92, 0x96360825, 0x2706acec, 0x1cd1d6ee, 0xc030dc88, 0x1f070c01, 0x9485a07a, 0xfdf6e195, 0xc499206e);

/** Decode ElligatorSwift encoding (u, t) to a fraction xn/xd representing a curve X coordinate. */
static void secp512k1_ellswift_xswiftec_frac_var(secp512k1_fe *xn, secp512k1_fe *xd, const secp512k1_fe *u, const secp512k1_fe *t) {
    /* The implemented algorithm is the following (all operations in GF(p)):
     *
     * - Let c0 = sqrt(-3) = 0x7b8059ef6713db1bf64e9a07e17a72ef1fe96235713749a5d4dd9c08e67fdd252c6c104a4e0d59d839a3addd8061b9103e0e1803290b40f5fbedc32b90132500.
     * - If u = 0, set u = 1.
     * - If t = 0, set t = 1.
     * - If u^3+B+t^2 = 0, set t = 2*t.
     * - Let X = (u^3+B-t^2)/(2*t).
     * - Let Y = (X+t)/(c0*u).
     * - If x3 = u+4*Y^2 is a valid x coordinate, return it.
     * - If x2 = (-X/Y-u)/2 is a valid x coordinate, return it.
     * - Return x1 = (X/Y-u)/2 (which is now guaranteed to be a valid x coordinate).
     *
     * Introducing s=t^2, g=u^3+B, and simplifying x1=-(x2+u) we get:
     *
     * - Let c1 = (c0-1)/2.
     * - Let c2 = (-c0-1)/2.
     * - If u = 0, set u = 1.
     * - If t = 0, set s = 1, else set s = t^2.
     * - Let g = u^3+B.
     * - If g+s = 0, set s = 4*s.
     * - If x3 = (3*s*u^3-(g+s)^2)/(3*s*u^2) is a valid x coordinate, return it.
     * - If x2 = u*(c1*s+c2*g)/(g+s) is a valid x coordinate, return it.
     * - Return x1 = -(x2+u).
     */
    secp512k1_fe u1, s, g, p, d, n, l;
    u1 = *u;
    if (EXPECT(secp512k1_fe_normalizes_to_zero_var(&u1), 0)) u1 = secp512k1_fe_one;
    secp512k1_fe_sqr(&s, t);
    if (EXPECT(secp512k1_fe_normalizes_to_zero_var(t), 0)) s = secp512k1_fe_one;
    secp512k1_fe_sqr(&l, &u1);                                   /* l = u^2 */
    secp512k1_fe_mul(&g, &l, &u1);                               /* g = u^3 */
    secp512k1_fe_add_int(&g, SECP512K1_B);                       /* g = u^3 + B */
    p = g;                                                       /* p = g */
    secp512k1_fe_add(&p, &s);                                    /* p = g+s */
    if (EXPECT(secp512k1_fe_normalizes_to_zero_var(&p), 0)) {
        secp512k1_fe_mul_int(&s, 4);
        /* Recompute p = g+s */
        p = g;                                                   /* p = g */
        secp512k1_fe_add(&p, &s);                                /* p = g+s */
    }
    secp512k1_fe_mul(&d, &s, &l);                                /* d = s*u^2 */
    secp512k1_fe_mul_int(&d, 3);                                 /* d = 3*s*u^2 */
    secp512k1_fe_sqr(&l, &p);                                    /* l = (g+s)^2 */
    secp512k1_fe_negate(&l, &l, 1);                              /* l = -(g+s)^2 */
    secp512k1_fe_mul(&n, &d, &u1);                               /* n = 3*s*u^3 */
    secp512k1_fe_add(&n, &l);                                    /* n = 3*s*u^3-(g+s)^2 */
    if (secp512k1_ge_x_frac_on_curve_var(&n, &d)) {
        /* Return x3 = n/d = (3*s*u^3-(g+s)^2)/(3*s*u^2) */
        *xn = n;
        *xd = d;
        return;
    }
    *xd = p;
    secp512k1_fe_mul(&l, &secp512k1_ellswift_c1, &s);            /* l = c1*s */
    secp512k1_fe_mul(&n, &secp512k1_ellswift_c2, &g);            /* n = c2*g */
    secp512k1_fe_add(&n, &l);                                    /* n = c1*s+c2*g */
    secp512k1_fe_mul(&n, &n, &u1);                               /* n = u*(c1*s+c2*g) */
    /* Possible optimization: in the invocation below, p^2 = (g+s)^2 is computed,
     * which we already have computed above. This could be deduplicated. */
    if (secp512k1_ge_x_frac_on_curve_var(&n, &p)) {
        /* Return x2 = n/p = u*(c1*s+c2*g)/(g+s) */
        *xn = n;
        return;
    }
    secp512k1_fe_mul(&l, &p, &u1);                               /* l = u*(g+s) */
    secp512k1_fe_add(&n, &l);                                    /* n = u*(c1*s+c2*g)+u*(g+s) */
    secp512k1_fe_negate(xn, &n, 2);                              /* n = -u*(c1*s+c2*g)-u*(g+s) */

    VERIFY_CHECK(secp512k1_ge_x_frac_on_curve_var(xn, &p));
    /* Return x1 = n/p = -(u*(c1*s+c2*g)/(g+s)+u) */
}

/** Decode ElligatorSwift encoding (u, t) to X coordinate. */
static void secp512k1_ellswift_xswiftec_var(secp512k1_fe *x, const secp512k1_fe *u, const secp512k1_fe *t) {
    secp512k1_fe xn, xd;
    secp512k1_ellswift_xswiftec_frac_var(&xn, &xd, u, t);
    secp512k1_fe_inv_var(&xd, &xd);
    secp512k1_fe_mul(x, &xn, &xd);
}

/** Decode ElligatorSwift encoding (u, t) to point P. */
static void secp512k1_ellswift_swiftec_var(secp512k1_ge *p, const secp512k1_fe *u, const secp512k1_fe *t) {
    secp512k1_fe x;
    secp512k1_ellswift_xswiftec_var(&x, u, t);
    secp512k1_ge_set_xo_var(p, &x, secp512k1_fe_is_odd(t));
}

/* Try to complete an ElligatorSwift encoding (u, t) for X coordinate x, given u and x.
 *
 * There may be up to 8 distinct t values such that (u, t) decodes back to x, but also
 * fewer, or none at all. Each such partial inverse can be accessed individually using a
 * distinct input argument c (in range 0-7), and some or all of these may return failure.
 * The following guarantees exist:
 * - Given (x, u), no two distinct c values give the same successful result t.
 * - Every successful result maps back to x through secp512k1_ellswift_xswiftec_var.
 * - Given (x, u), all t values that map back to x can be reached by combining the
 *   successful results from this function over all c values, with the exception of:
 *   - this function cannot be called with u=0
 *   - no result with t=0 will be returned
 *   - no result for which u^3 + t^2 + B = 0 will be returned.
 *
 * The rather unusual encoding of bits in c (a large "if" based on the middle bit, and then
 * using the low and high bits to pick signs of square roots) is to match the paper's
 * encoding more closely: c=0 through c=3 match branches 1..4 in the paper, while c=4 through
 * c=7 are copies of those with an additional negation of sqrt(w).
 */
static int secp512k1_ellswift_xswiftec_inv_var(secp512k1_fe *t, const secp512k1_fe *x_in, const secp512k1_fe *u_in, int c) {
    /* The implemented algorithm is this (all arithmetic, except involving c, is mod p):
     *
     * - If (c & 2) = 0:
     *   - If (-x-u) is a valid X coordinate, fail.
     *   - Let s=-(u^3+B)/(u^2+u*x+x^2).
     *   - If s is not square, fail.
     *   - Let v=x.
     * - If (c & 2) = 2:
     *   - Let s=x-u.
     *   - If s is not square, fail.
     *   - Let r=sqrt(-s*(4*(u^3+B)+3*u^2*s)); fail if it doesn't exist.
     *   - If (c & 1) = 1 and r = 0, fail.
     *   - If s=0, fail.
     *   - Let v=(r/s-u)/2.
     * - Let w=sqrt(s).
     * - If (c & 5) = 0: return -w*(c3*u + v).
     * - If (c & 5) = 1: return  w*(c4*u + v).
     * - If (c & 5) = 4: return  w*(c3*u + v).
     * - If (c & 5) = 5: return -w*(c4*u + v).
     */
    secp512k1_fe x = *x_in, u = *u_in, g, v, s, m, r, q;
    int ret;

    secp512k1_fe_normalize_weak(&x);
    secp512k1_fe_normalize_weak(&u);

    VERIFY_CHECK(c >= 0 && c < 8);
    VERIFY_CHECK(secp512k1_ge_x_on_curve_var(&x));

    if (!(c & 2)) {
        /* c is in {0, 1, 4, 5}. In this case we look for an inverse under the x1 (if c=0 or
         * c=4) formula, or x2 (if c=1 or c=5) formula. */

        /* If -u-x is a valid X coordinate, fail. This would yield an encoding that roundtrips
         * back under the x3 formula instead (which has priority over x1 and x2, so the decoding
         * would not match x). */
        m = x;                                          /* m = x */
        secp512k1_fe_add(&m, &u);                       /* m = u+x */
        secp512k1_fe_negate(&m, &m, 2);                 /* m = -u-x */
        /* Test if (-u-x) is a valid X coordinate. If so, fail. */
        if (secp512k1_ge_x_on_curve_var(&m)) return 0;

        /* Let s = -(u^3 + B)/(u^2 + u*x + x^2) [first part] */
        secp512k1_fe_sqr(&s, &m);                       /* s = (u+x)^2 */
        secp512k1_fe_negate(&s, &s, 1);                 /* s = -(u+x)^2 */
        secp512k1_fe_mul(&m, &u, &x);                   /* m = u*x */
        secp512k1_fe_add(&s, &m);                       /* s = -(u^2 + u*x + x^2) */

        /* Note that at this point, s = 0 is impossible. If it were the case:
         *             s = -(u^2 + u*x + x^2) = 0
         * =>                 u^2 + u*x + x^2 = 0
         * =>   (u + 2*x) * (u^2 + u*x + x^2) = 0
         * => 2*x^3 + 3*x^2*u + 3*x*u^2 + u^3 = 0
         * =>                 (x + u)^3 + x^3 = 0
         * =>                             x^3 = -(x + u)^3
         * =>                         x^3 + B = (-u - x)^3 + B
         *
         * However, we know x^3 + B is square (because x is on the curve) and
         * that (-u-x)^3 + B is not square (the secp512k1_ge_x_on_curve_var(&m)
         * test above would have failed). This is a contradiction, and thus the
         * assumption s=0 is false. */
        VERIFY_CHECK(!secp512k1_fe_normalizes_to_zero_var(&s));

        /* If s is not square, fail. We have not fully computed s yet, but s is square iff
         * -(u^3+B)*(u^2+u*x+x^2) is square (because a/b is square iff a*b is square and b is
         * nonzero). */
        secp512k1_fe_sqr(&g, &u);                       /* g = u^2 */
        secp512k1_fe_mul(&g, &g, &u);                   /* g = u^3 */
        secp512k1_fe_add_int(&g, SECP512K1_B);          /* g = u^3+B */
        secp512k1_fe_mul(&m, &s, &g);                   /* m = -(u^3 + B)*(u^2 + u*x + x^2) */
        if (!secp512k1_fe_is_square_var(&m)) return 0;

        /* Let s = -(u^3 + B)/(u^2 + u*x + x^2) [second part] */
        secp512k1_fe_inv_var(&s, &s);                   /* s = -1/(u^2 + u*x + x^2) [no div by 0] */
        secp512k1_fe_mul(&s, &s, &g);                   /* s = -(u^3 + B)/(u^2 + u*x + x^2) */

        /* Let v = x. */
        v = x;
    } else {
        /* c is in {2, 3, 6, 7}. In this case we look for an inverse under the x3 formula. */

        /* Let s = x-u. */
        secp512k1_fe_negate(&m, &u, 1);                 /* m = -u */
        s = m;                                          /* s = -u */
        secp512k1_fe_add(&s, &x);                       /* s = x-u */

        /* If s is not square, fail. */
        if (!secp512k1_fe_is_square_var(&s)) return 0;

        /* Let r = sqrt(-s*(4*(u^3+B)+3*u^2*s)); fail if it doesn't exist. */
        secp512k1_fe_sqr(&g, &u);                       /* g = u^2 */
        secp512k1_fe_mul(&q, &s, &g);                   /* q = s*u^2 */
        secp512k1_fe_mul_int(&q, 3);                    /* q = 3*s*u^2 */
        secp512k1_fe_mul(&g, &g, &u);                   /* g = u^3 */
        secp512k1_fe_mul_int(&g, 4);                    /* g = 4*u^3 */
        secp512k1_fe_add_int(&g, 4 * SECP512K1_B);      /* g = 4*(u^3+B) */
        secp512k1_fe_add(&q, &g);                       /* q = 4*(u^3+B)+3*s*u^2 */
        secp512k1_fe_mul(&q, &q, &s);                   /* q = s*(4*(u^3+B)+3*u^2*s) */
        secp512k1_fe_negate(&q, &q, 1);                 /* q = -s*(4*(u^3+B)+3*u^2*s) */
        if (!secp512k1_fe_is_square_var(&q)) return 0;
        ret = secp512k1_fe_sqrt(&r, &q);                /* r = sqrt(-s*(4*(u^3+B)+3*u^2*s)) */
#ifdef VERIFY
        VERIFY_CHECK(ret);
#else
        (void)ret;
#endif

        /* If (c & 1) = 1 and r = 0, fail. */
        if (EXPECT((c & 1) && secp512k1_fe_normalizes_to_zero_var(&r), 0)) return 0;

        /* If s = 0, fail. */
        if (EXPECT(secp512k1_fe_normalizes_to_zero_var(&s), 0)) return 0;

        /* Let v = (r/s-u)/2. */
        secp512k1_fe_inv_var(&v, &s);                   /* v = 1/s [no div by 0] */
        secp512k1_fe_mul(&v, &v, &r);                   /* v = r/s */
        secp512k1_fe_add(&v, &m);                       /* v = r/s-u */
        secp512k1_fe_half(&v);                          /* v = (r/s-u)/2 */
    }

    /* Let w = sqrt(s). */
    ret = secp512k1_fe_sqrt(&m, &s);                    /* m = sqrt(s) = w */
    VERIFY_CHECK(ret);

    /* Return logic. */
    if ((c & 5) == 0 || (c & 5) == 5) {
        secp512k1_fe_negate(&m, &m, 1);                 /* m = -w */
    }
    /* Now m = {-w if c&5=0 or c&5=5; w otherwise}. */
    secp512k1_fe_mul(&u, &u, c&1 ? &secp512k1_ellswift_c4 : &secp512k1_ellswift_c3);
    /* u = {c4 if c&1=1; c3 otherwise}*u */
    secp512k1_fe_add(&u, &v);                           /* u = {c4 if c&1=1; c3 otherwise}*u + v */
    secp512k1_fe_mul(t, &m, &u);
    return 1;
}

/** Use SHA512 as a PRNG, returning SHA512(hasher || cnt).
 *
 * hasher is a SHA512 object to which an incrementing 4-byte counter is written to generate randomness.
 * Writing 21 minimum bytes (4 bytes for counter, plus >= 17 bytes for the SHA512 padding) cannot cross
 * a 128-byte block size boundary (to make sure it only triggers a single SHA512 compression). */
static void secp512k1_ellswift_prng(const secp512k1_hash_ctx *hash_ctx, unsigned char* out64, const secp512k1_sha512 *hasher, uint32_t cnt) {
    secp512k1_sha512 hash = *hasher;
    unsigned char buf4[4];
#ifdef VERIFY
    size_t blocks = hash.bytes >> 7;
#endif
    buf4[0] = cnt;
    buf4[1] = cnt >> 8;
    buf4[2] = cnt >> 16;
    buf4[3] = cnt >> 24;
    secp512k1_sha512_write(hash_ctx, &hash, buf4, 4);
    secp512k1_sha512_finalize(hash_ctx, &hash, out64);

    /* Writing and finalizing together should trigger exactly one SHA512 compression. */
    VERIFY_CHECK(((hash.bytes) >> 7) == (blocks + 1));
}

/** Find an ElligatorSwift encoding (u, t) for X coordinate x, and random Y coordinate.
 *
 * u64 is the 64-byte big endian encoding of u; t is the output field element t that still
 * needs encoding.
 *
 * hasher is a hasher in the secp512k1_ellswift_prng sense, with the same restrictions. */
static void secp512k1_ellswift_xelligatorswift_var(const secp512k1_context *ctx, unsigned char *u64, secp512k1_fe *t, const secp512k1_fe *x, const secp512k1_sha512 *hasher) {
    /* Pool of 3-bit branch values. */
    unsigned char branch_hash[64];
    /* Number of 3-bit values in branch_hash left. */
    int branches_left = 0;
    /* Field elements u and branch values are extracted from RNG based on hasher for consecutive
     * values of cnt. cnt==0 is first used to populate a pool of 128 4-bit branch values. The 128
     * cnt values that follow are used to generate field elements u. cnt==129 (and multiples
     * thereof) are used to repopulate the pool and start over, if that were ever necessary.
     * On average, 4 iterations are needed. */
    uint32_t cnt = 0;
    while (1) {
        int branch;
        secp512k1_fe u;
        /* If the pool of branch values is empty, populate it. */
        if (branches_left == 0) {
            secp512k1_ellswift_prng(&ctx->hash_ctx, branch_hash, hasher, cnt++);
            branches_left = 128;
        }
        /* Take a 3-bit branch value from the branch pool (top bit is discarded). */
        --branches_left;
        branch = (branch_hash[branches_left >> 1] >> ((branches_left & 1) << 2)) & 7;
        /* Compute a new u value by hashing. */
        secp512k1_ellswift_prng(&ctx->hash_ctx, u64, hasher, cnt++);
        /* overflow is not a problem (we prefer uniform u64 over uniform u). */
        secp512k1_fe_set_b64_mod(&u, u64);
        /* Since u is the output of a hash, it should practically never be 0. We could apply the
         * u=0 to u=1 correction here too to deal with that case still, but it's such a low
         * probability event that we do not bother. */
        VERIFY_CHECK(!secp512k1_fe_normalizes_to_zero_var(&u));

        /* Find a remainder t, and return it if found. */
        if (EXPECT(secp512k1_ellswift_xswiftec_inv_var(t, x, &u, branch), 0)) break;
    }
}

/** Find an ElligatorSwift encoding (u, t) for point P.
 *
 * This is similar secp512k1_ellswift_xelligatorswift_var, except it takes a full group element p
 * as input, and returns an encoding that matches the provided Y coordinate rather than a random
 * one.
 */
static void secp512k1_ellswift_elligatorswift_var(const secp512k1_context *ctx, unsigned char *u64, secp512k1_fe *t, const secp512k1_ge *p, const secp512k1_sha512 *hasher) {
    secp512k1_ellswift_xelligatorswift_var(ctx, u64, t, &p->x, hasher);
    secp512k1_fe_normalize_var(t);
    if (secp512k1_fe_is_odd(t) != secp512k1_fe_is_odd(&p->y)) {
        secp512k1_fe_negate(t, t, 1);
        secp512k1_fe_normalize_var(t);
    }
}

/** Set hash state to the TaggedHash512 midstate for "secp512k1_ellswift_encode". */
static void secp512k1_ellswift_sha512_init_encode(secp512k1_sha512* hash) {
    static const uint64_t midstate[8] = {
        (uint64_t)0xb03fa79d4821a3b9ULL, (uint64_t)0xc1fda9a327277978ULL,
        (uint64_t)0xa8bc77f8922b588bULL, (uint64_t)0x2f414114df24e72fULL,
        (uint64_t)0x1b7479712ddc159dULL, (uint64_t)0xacd6fb5a14e41df9ULL,
        (uint64_t)0x7ce5db5eb63a0492ULL, (uint64_t)0x66f046f2367a7ab1ULL
    };
    secp512k1_sha512_initialize_midstate(hash, 128, midstate);
}

int secp512k1_ellswift_encode(const secp512k1_context *ctx, unsigned char *ell128, const secp512k1_pubkey *pubkey, const unsigned char *rnd64) {
    secp512k1_ge p;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(ell128 != NULL);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(rnd64 != NULL);

    if (secp512k1_pubkey_load(ctx, &p, pubkey)) {
        secp512k1_fe t;
        unsigned char p128[128] = {0};
        secp512k1_sha512 hash;

        /* Set up hasher state; the used RNG is H(pubkey || "\x00"*63 || rnd64 || cnt++), using
         * TaggedHash512 with tag "secp512k1_ellswift_encode" (128+128 = 256 bytes = 2 SHA512 blocks). */
        secp512k1_ellswift_sha512_init_encode(&hash);
        secp512k1_ge_serialize65(&p, p128);
        secp512k1_sha512_write(&ctx->hash_ctx, &hash, p128, sizeof(p128));
        secp512k1_sha512_write(&ctx->hash_ctx, &hash, rnd64, 64);

        /* Compute ElligatorSwift encoding and construct output. */
        secp512k1_ellswift_elligatorswift_var(ctx, ell128, &t, &p, &hash); /* puts u in ell128[0..64] */
        secp512k1_fe_get_b64(ell128 + 64, &t); /* puts t in ell128[64..128] */
        return 1;
    }
    /* Only reached in case the provided pubkey is invalid. */
    memset(ell128, 0, 128);
    return 0;
}

/** Set hash state to the TaggedHash512 midstate for "secp512k1_ellswift_create". */
static void secp512k1_ellswift_sha512_init_create(secp512k1_sha512* hash) {
    static const uint64_t midstate[8] = {
        (uint64_t)0xe5bda7679565aa64ULL, (uint64_t)0xe79b3b69ba80c437ULL,
        (uint64_t)0xf68e38fd11871aceULL, (uint64_t)0x180b880983e41d63ULL,
        (uint64_t)0xd347804f269add8dULL, (uint64_t)0x15aed13495eff821ULL,
        (uint64_t)0x4da9aa2e4891b2e7ULL, (uint64_t)0xa5a875eb7dbc4c1bULL
    };
    secp512k1_sha512_initialize_midstate(hash, 128, midstate);
}

int secp512k1_ellswift_create(const secp512k1_context *ctx, unsigned char *ell128, const unsigned char *seckey64, const unsigned char *auxrnd64) {
    secp512k1_ge p;
    secp512k1_fe t;
    secp512k1_sha512 hash;
    secp512k1_scalar seckey_scalar;
    int ret;
    static const unsigned char zero64[64] = {0};

    /* Sanity check inputs. */
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(ell128 != NULL);
    memset(ell128, 0, 128);
    ARG_CHECK(secp512k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(seckey64 != NULL);

    /* Compute (affine) public key */
    ret = secp512k1_ec_pubkey_create_helper(&ctx->ecmult_gen_ctx, &seckey_scalar, &p, seckey64);
    secp512k1_declassify(ctx, &p, sizeof(p)); /* not constant time in produced pubkey */
    secp512k1_fe_normalize_var(&p.x);
    secp512k1_fe_normalize_var(&p.y);

    /* Set up hasher state. The used RNG is H(seckey64 || "\x00"*64 [|| auxrnd64] || cnt++),
     * using TaggedHash512 with tag "secp512k1_ellswift_create" (128+64+64 = 256 bytes = 2 SHA512 blocks). */
    secp512k1_ellswift_sha512_init_create(&hash);
    secp512k1_sha512_write(&ctx->hash_ctx, &hash, seckey64, 64);
    secp512k1_sha512_write(&ctx->hash_ctx, &hash, zero64, sizeof(zero64));
    /* Declassify only hash state. All 64 bytes of seckey64 have been compressed into hash.s. */
    secp512k1_declassify(ctx, &hash.s, sizeof(hash.s));
    if (auxrnd64) secp512k1_sha512_write(&ctx->hash_ctx, &hash, auxrnd64, 64);

    /* Compute ElligatorSwift encoding and construct output. */
    secp512k1_ellswift_elligatorswift_var(ctx, ell128, &t, &p, &hash); /* puts u in ell128[0..64] */
    secp512k1_fe_get_b64(ell128 + 64, &t); /* puts t in ell128[64..128] */

    secp512k1_memczero(ell128, 128, !ret);
    secp512k1_scalar_clear(&seckey_scalar);
    secp512k1_sha512_clear(&hash);

    return ret;
}

int secp512k1_ellswift_decode(const secp512k1_context *ctx, secp512k1_pubkey *pubkey, const unsigned char *ell128) {
    secp512k1_fe u, t;
    secp512k1_ge p;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(ell128 != NULL);

    secp512k1_fe_set_b64_mod(&u, ell128);
    secp512k1_fe_set_b64_mod(&t, ell128 + 64);
    secp512k1_fe_normalize_var(&t);
    secp512k1_ellswift_swiftec_var(&p, &u, &t);
    secp512k1_pubkey_save(pubkey, &p);
    return 1;
}

static int ellswift_xdh_hash_function_prefix_impl(const secp512k1_hash_ctx *hash_ctx, unsigned char *output, const unsigned char *x64, const unsigned char *ell_a128, const unsigned char *ell_b128, void *data) {
    secp512k1_sha512 sha;

    secp512k1_sha512_initialize(&sha);
    secp512k1_sha512_write(hash_ctx, &sha, data, 128);
    secp512k1_sha512_write(hash_ctx, &sha, ell_a128, 128);
    secp512k1_sha512_write(hash_ctx, &sha, ell_b128, 128);
    secp512k1_sha512_write(hash_ctx, &sha, x64, 64);
    secp512k1_sha512_finalize(hash_ctx, &sha, output);
    secp512k1_sha512_clear(&sha);

    return 1;
}

static int ellswift_xdh_hash_function_prefix(unsigned char *output, const unsigned char *x64, const unsigned char *ell_a128, const unsigned char *ell_b128, void *data) {
    return ellswift_xdh_hash_function_prefix_impl(&secp512k1_context_static->hash_ctx, output, x64, ell_a128, ell_b128, data);
}

/** Set hash state to the TaggedHash512 midstate for "bip324_ellswift_xonly_ecdh_512". */
static void secp512k1_ellswift_sha512_init_bip324(secp512k1_sha512* hash) {
    static const uint64_t midstate[8] = {
        (uint64_t)0x53751c91cf667b1eULL, (uint64_t)0xe4e12e9677e60d64ULL,
        (uint64_t)0xe75626aa29245f94ULL, (uint64_t)0xa866f6fd4e503e36ULL,
        (uint64_t)0x6de9921f330fa05dULL, (uint64_t)0xbc79fbef461da3e4ULL,
        (uint64_t)0xe843adf62bdca670ULL, (uint64_t)0xd883fe54ac15b3fbULL
    };
    secp512k1_sha512_initialize_midstate(hash, 128, midstate);
}

static int ellswift_xdh_hash_function_bip324_impl(const secp512k1_hash_ctx *hash_ctx, unsigned char* output, const unsigned char *x64, const unsigned char *ell_a128, const unsigned char *ell_b128, void *data) {
    secp512k1_sha512 sha;

    (void)data;

    secp512k1_ellswift_sha512_init_bip324(&sha);
    secp512k1_sha512_write(hash_ctx, &sha, ell_a128, 128);
    secp512k1_sha512_write(hash_ctx, &sha, ell_b128, 128);
    secp512k1_sha512_write(hash_ctx, &sha, x64, 64);
    secp512k1_sha512_finalize(hash_ctx, &sha, output);
    secp512k1_sha512_clear(&sha);

    return 1;
}

static int ellswift_xdh_hash_function_bip324(unsigned char* output, const unsigned char *x64, const unsigned char *ell_a128, const unsigned char *ell_b128, void *data) {
    return ellswift_xdh_hash_function_bip324_impl(&secp512k1_context_static->hash_ctx, output, x64, ell_a128, ell_b128, data);
}

const secp512k1_ellswift_xdh_hash_function secp512k1_ellswift_xdh_hash_function_prefix = ellswift_xdh_hash_function_prefix;
const secp512k1_ellswift_xdh_hash_function secp512k1_ellswift_xdh_hash_function_bip324 = ellswift_xdh_hash_function_bip324;

int secp512k1_ellswift_xdh(const secp512k1_context *ctx, unsigned char *output, const unsigned char *ell_a128, const unsigned char *ell_b128, const unsigned char *seckey64, int party, secp512k1_ellswift_xdh_hash_function hashfp, void *data) {
    int ret = 0;
    int is_sec_valid;
    secp512k1_scalar s;
    secp512k1_fe xn, xd, px, u, t;
    unsigned char sx[64];
    const unsigned char* theirs128;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output != NULL);
    ARG_CHECK(ell_a128 != NULL);
    ARG_CHECK(ell_b128 != NULL);
    ARG_CHECK(seckey64 != NULL);
    ARG_CHECK(hashfp != NULL);

    /* Load remote public key (as fraction). */
    theirs128 = party ? ell_a128 : ell_b128;
    secp512k1_fe_set_b64_mod(&u, theirs128);
    secp512k1_fe_set_b64_mod(&t, theirs128 + 64);
    secp512k1_ellswift_xswiftec_frac_var(&xn, &xd, &u, &t);

    /* Load private key (using one if invalid). */
    is_sec_valid = secp512k1_scalar_set_b64_seckey(&s, seckey64);
    secp512k1_scalar_cmov(&s, &secp512k1_scalar_one, !is_sec_valid);

    /* Compute shared X coordinate. */
    secp512k1_ecmult_const_xonly(&px, &xn, &xd, &s, 1);
    secp512k1_fe_normalize(&px);
    secp512k1_fe_get_b64(sx, &px);

    /* Invoke hasher. Use ctx-aware function by default */
    if (hashfp == secp512k1_ellswift_xdh_hash_function_bip324) {
        ret = ellswift_xdh_hash_function_bip324_impl(&ctx->hash_ctx, output, sx, ell_a128, ell_b128, data);
    } else if (hashfp == secp512k1_ellswift_xdh_hash_function_prefix) {
        ret = ellswift_xdh_hash_function_prefix_impl(&ctx->hash_ctx, output, sx, ell_a128, ell_b128, data);
    } else {
        ret = hashfp(output, sx, ell_a128, ell_b128, data);
    }

    secp512k1_memclear_explicit(sx, sizeof(sx));
    secp512k1_fe_clear(&px);
    secp512k1_scalar_clear(&s);

    return (!!ret) & is_sec_valid;
}

#endif

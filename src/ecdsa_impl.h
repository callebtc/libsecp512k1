/***********************************************************************
 * Copyright (c) 2013-2015 Pieter Wuille                               *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/


#ifndef SECP384K1_ECDSA_IMPL_H
#define SECP384K1_ECDSA_IMPL_H

#include "scalar.h"
#include "field.h"
#include "group.h"
#include "ecmult.h"
#include "ecmult_gen.h"
#include "ecdsa.h"

/** Group order for secp512k1:
 *  0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe1b15e6d415349d8b211d4426113d4d10351674f79d6849b3ffe147daf2637909
 */
static const secp384k1_fe secp384k1_ecdsa_const_order_as_fe = SECP384K1_FE_CONST(
    0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xffffffffUL,
    0xffffffffUL, 0xffffffffUL, 0xffffffffUL, 0xfffffffeUL,
    0x1b15e6d4UL, 0x15349d8bUL, 0x211d4426UL, 0x113d4d10UL,
    0x351674f7UL, 0x9d6849b3UL, 0xffe147daUL, 0xf2637909UL
);

/** Difference between field and order (p - n) for secp512k1:
 *  0x1e4ea192beacb6274dee2bbd9eec2b2efcae98b086297b64c001eb82506bba2d2
 */
static const secp384k1_fe secp384k1_ecdsa_const_p_minus_order = SECP384K1_FE_CONST(
    0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL,
    0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000001UL,
    0xe4ea192bUL, 0xeacb6274UL, 0xdee2bbd9UL, 0xeec2b2efUL,
    0xcae98b08UL, 0x6297b64cUL, 0x001eb825UL, 0x06bba2d2UL
);

static int secp384k1_der_read_len(size_t *len, const unsigned char **sigp, const unsigned char *sigend) {
    size_t lenleft;
    unsigned char b1;
    VERIFY_CHECK(len != NULL);
    *len = 0;
    if (*sigp >= sigend) {
        return 0;
    }
    b1 = *((*sigp)++);
    if (b1 == 0xFF) {
        /* X.690-0207 8.1.3.5.c the value 0xFF shall not be used. */
        return 0;
    }
    if ((b1 & 0x80) == 0) {
        /* X.690-0207 8.1.3.4 short form length octets */
        *len = b1;
        return 1;
    }
    if (b1 == 0x80) {
        /* Indefinite length is not allowed in DER. */
        return 0;
    }
    /* X.690-207 8.1.3.5 long form length octets */
    lenleft = b1 & 0x7F; /* lenleft is at least 1 */
    if (lenleft > (size_t)(sigend - *sigp)) {
        return 0;
    }
    if (**sigp == 0) {
        /* Not the shortest possible length encoding. */
        return 0;
    }
    if (lenleft > sizeof(size_t)) {
        /* The resulting length would exceed the range of a size_t, so
         * it is certainly longer than the passed array size. */
        return 0;
    }
    while (lenleft > 0) {
        *len = (*len << 8) | **sigp;
        (*sigp)++;
        lenleft--;
    }
    if (*len > (size_t)(sigend - *sigp)) {
        /* Result exceeds the length of the passed array.
           (Checking this is the responsibility of the caller but it
           can't hurt do it here, too.) */
        return 0;
    }
    if (*len < 128) {
        /* Not the shortest possible length encoding. */
        return 0;
    }
    return 1;
}

static int secp384k1_der_parse_integer(secp384k1_scalar *r, const unsigned char **sig, const unsigned char *sigend) {
    int overflow = 0;
    unsigned char ra[64] = {0};
    size_t rlen;

    if (*sig == sigend || **sig != 0x02) {
        /* Not a primitive integer (X.690-0207 8.3.1). */
        return 0;
    }
    (*sig)++;
    if (secp384k1_der_read_len(&rlen, sig, sigend) == 0) {
        return 0;
    }
    if (rlen == 0 || rlen > (size_t)(sigend - *sig)) {
        /* Exceeds bounds or not at least length 1 (X.690-0207 8.3.1).  */
        return 0;
    }
    if (**sig == 0x00 && rlen > 1 && (((*sig)[1]) & 0x80) == 0x00) {
        /* Excessive 0x00 padding. */
        return 0;
    }
    if (**sig == 0xFF && rlen > 1 && (((*sig)[1]) & 0x80) == 0x80) {
        /* Excessive 0xFF padding. */
        return 0;
    }
    if ((**sig & 0x80) == 0x80) {
        /* Negative. */
        overflow = 1;
    }
    /* There is at most one leading zero byte:
     * if there were two leading zero bytes, we would have failed and returned 0
     * because of excessive 0x00 padding already. */
    if (rlen > 0 && **sig == 0) {
        /* Skip leading zero byte */
        rlen--;
        (*sig)++;
    }
    if (rlen > 64) {
        overflow = 1;
    }
    if (!overflow) {
        if (rlen) memcpy(ra + 64 - rlen, *sig, rlen);
        secp384k1_scalar_set_b64(r, ra, &overflow);
    }
    if (overflow) {
        secp384k1_scalar_set_int(r, 0);
    }
    (*sig) += rlen;
    return 1;
}

static int secp384k1_ecdsa_sig_parse(secp384k1_scalar *rr, secp384k1_scalar *rs, const unsigned char *sig, size_t size) {
    const unsigned char *sigend = sig + size;
    size_t rlen;
    if (sig == sigend || *(sig++) != 0x30) {
        /* The encoding doesn't start with a constructed sequence (X.690-0207 8.9.1). */
        return 0;
    }
    if (secp384k1_der_read_len(&rlen, &sig, sigend) == 0) {
        return 0;
    }
    if (rlen != (size_t)(sigend - sig)) {
        /* Tuple exceeds bounds or garage after tuple. */
        return 0;
    }

    if (!secp384k1_der_parse_integer(rr, &sig, sigend)) {
        return 0;
    }
    if (!secp384k1_der_parse_integer(rs, &sig, sigend)) {
        return 0;
    }

    if (sig != sigend) {
        /* Trailing garbage inside tuple. */
        return 0;
    }

    return 1;
}

static int secp384k1_ecdsa_sig_serialize(unsigned char *sig, size_t *size, const secp384k1_scalar* ar, const secp384k1_scalar* as) {
    unsigned char r[65] = {0}, s[65] = {0};
    unsigned char *rp = r, *sp = s;
    size_t lenR = 65, lenS = 65;
    size_t seqlen, hdrlen;
    secp384k1_scalar_get_b64(&r[1], ar);
    secp384k1_scalar_get_b64(&s[1], as);
    while (lenR > 1 && rp[0] == 0 && rp[1] < 0x80) { lenR--; rp++; }
    while (lenS > 1 && sp[0] == 0 && sp[1] < 0x80) { lenS--; sp++; }
    seqlen = 4 + lenS + lenR;
    hdrlen = (seqlen < 0x80) ? 2 : 3;
    if (*size < hdrlen + seqlen) {
        *size = hdrlen + seqlen;
        return 0;
    }
    *size = hdrlen + seqlen;
    sig[0] = 0x30;
    if (seqlen < 0x80) {
        sig[1] = seqlen;
    } else {
        sig[1] = 0x81;
        sig[2] = seqlen;
    }
    sig[hdrlen] = 0x02;
    sig[hdrlen + 1] = lenR;
    memcpy(sig + hdrlen + 2, rp, lenR);
    sig[hdrlen + 2 + lenR] = 0x02;
    sig[hdrlen + 3 + lenR] = lenS;
    memcpy(sig + hdrlen + 4 + lenR, sp, lenS);
    return 1;
}

static int secp384k1_ecdsa_sig_verify(const secp384k1_scalar *sigr, const secp384k1_scalar *sigs, const secp384k1_ge *pubkey, const secp384k1_scalar *message) {
    unsigned char c[64];
    secp384k1_scalar sn, u1, u2;
#if !defined(EXHAUSTIVE_TEST_ORDER)
    int range;
    secp384k1_fe xr;
#endif
    secp384k1_gej pubkeyj;
    secp384k1_gej pr;

    if (secp384k1_scalar_is_zero(sigr) || secp384k1_scalar_is_zero(sigs)) {
        return 0;
    }

    secp384k1_scalar_inverse_var(&sn, sigs);
    secp384k1_scalar_mul(&u1, &sn, message);
    secp384k1_scalar_mul(&u2, &sn, sigr);
    secp384k1_gej_set_ge(&pubkeyj, pubkey);
    secp384k1_ecmult(&pr, &pubkeyj, &u2, &u1);
    if (secp384k1_gej_is_infinity(&pr)) {
        return 0;
    }

#if defined(EXHAUSTIVE_TEST_ORDER)
{
    secp384k1_scalar computed_r;
    secp384k1_ge pr_ge;
    secp384k1_ge_set_gej(&pr_ge, &pr);
    secp384k1_fe_normalize(&pr_ge.x);

    secp384k1_fe_get_b64(c, &pr_ge.x);
    secp384k1_scalar_set_b64(&computed_r, c, NULL);
    return secp384k1_scalar_eq(sigr, &computed_r);
}
#else

    /* Interpret sigr as a field element xr  */
    secp384k1_scalar_get_b64(c, sigr);
    range = secp384k1_fe_set_b64_limit(&xr, c);
#ifdef VERIFY
    /* We know that c is in range; it comes from a scalar. */
    VERIFY_CHECK(range);
#else
    (void)range;
#endif

    /** We now have the recomputed R point in pr, and its claimed x coordinate (modulo n) in xr.
     *  Naively, we would extract pr's x-coordinate X(pr) (requiring an inversion modulo p), and
     *  check whether the congruence xr === X(pr) (mod n) holds. However, we can do better:
     *
     *        xr === X(pr) (mod n)
     *   <=>  exists h. xr + h * n == X(pr)
     *   [Since 2 * n > p, h can only be 0 or 1:]
     *   <=>  xr == X(pr)  ||  xr + n == X(pr)
     *   [Since X(pr) < p, the second equality implies xr + n < p:]
     *   <=>  xr == X(pr)  ||  (xr + n < p  &&  xr + n == X(pr))
     *   [Both sides of each equality are in [0, p), so it is equivalent to consider the
     *    congruences modulo p instead:]
     *   <=>  xr === X(pr) (mod p)  ||  (xr + n < p  &&  xr + n === X(pr) (mod p))
     *   [In Jacobian coordinates, X(pr) is pr.x / pr.z^2:]
     *   <=>  xr === pr.x / pr.z^2 (mod p))  ||  (xr + n < p  &&  xr + n === pr.x / pr.z^2 (mod p))
     *   [Multiplying both sides of the congruences by pr.z^2 (which is nonzero modulo p because
     *    the point pr is not infinity) gives:]
     *   <=>  xr * pr.z^2 === pr.x (mod p)  ||  (xr + n < p  &&  (xr + n) * pr.z^2 === pr.x (mod p))
     *
     *  Thus, we can avoid the inversion, but we have to check both cases separately.
     *  secp384k1_gej_eq_x implements the (xr * pr.z^2 === pr.x (mod p)) test.
     */
    if (secp384k1_gej_eq_x_var(&xr, &pr)) {
        /* xr * pr.z^2 === pr.x (mod p), so the signature is valid. */
        return 1;
    }
    if (secp384k1_fe_cmp_var(&xr, &secp384k1_ecdsa_const_p_minus_order) >= 0) {
        /* xr + n >= p, so the second case cannot hold. */
        return 0;
    }
    secp384k1_fe_add(&xr, &secp384k1_ecdsa_const_order_as_fe);
    if (secp384k1_gej_eq_x_var(&xr, &pr)) {
        /* (xr + n) * pr.z^2 === pr.x (mod p), so the signature is valid. */
        return 1;
    }
    return 0;
#endif
}

static int secp384k1_ecdsa_sig_sign(const secp384k1_ecmult_gen_context *ecmult_gen_ctx, secp384k1_scalar *sigr, secp384k1_scalar *sigs, const secp384k1_scalar *seckey, const secp384k1_scalar *message, const secp384k1_scalar *nonce, int *recid) {
    unsigned char b[64];
    secp384k1_ge r;
    secp384k1_scalar n;
    int overflow = 0;
    int high;

    secp384k1_ecmult_gen_ge(ecmult_gen_ctx, &r, nonce);
    secp384k1_fe_normalize(&r.x);
    secp384k1_fe_normalize(&r.y);
    secp384k1_fe_get_b64(b, &r.x);
    secp384k1_scalar_set_b64(sigr, b, &overflow);
    if (recid) {
        /* The overflow condition is cryptographically unreachable as hitting it requires finding the discrete log
         * of some P where P.x >= order, and only 1 in about 2^255 points meet this criteria.
         */
        *recid = (overflow << 1) | secp384k1_fe_is_odd(&r.y);
    }
    secp384k1_scalar_mul(&n, sigr, seckey);
    secp384k1_scalar_add(&n, &n, message);
    secp384k1_scalar_inverse(sigs, nonce);
    secp384k1_scalar_mul(sigs, sigs, &n);
    secp384k1_scalar_clear(&n);
    secp384k1_ge_clear(&r);
    high = secp384k1_scalar_is_high(sigs);
    secp384k1_scalar_cond_negate(sigs, high);
    if (recid) {
        *recid ^= high;
    }
    /* P.x = order is on the curve, so technically sig->r could end up being zero, which would be an invalid signature.
     * This is cryptographically unreachable as hitting it requires finding the discrete log of P.x = N.
     */
    return (int)(!secp384k1_scalar_is_zero(sigr)) & (int)(!secp384k1_scalar_is_zero(sigs));
}

#endif /* SECP384K1_ECDSA_IMPL_H */

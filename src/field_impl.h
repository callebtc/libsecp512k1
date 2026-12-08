/***********************************************************************
 * Copyright (c) 2013, 2014 Pieter Wuille                              *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_FIELD_IMPL_H
#define SECP384K1_FIELD_IMPL_H

#include "field.h"
#include "util.h"

#if defined(SECP384K1_WIDEMUL_INT128)
#include "field_10x52_impl.h"
#elif defined(SECP384K1_WIDEMUL_INT64)
#include "field_20x26_impl.h"
#else
#error "Please select wide multiplication implementation"
#endif

SECP384K1_INLINE static void secp384k1_fe_clear(secp384k1_fe *a) {
    secp384k1_memclear_explicit(a, sizeof(secp384k1_fe));
}

SECP384K1_INLINE static int secp384k1_fe_equal(const secp384k1_fe *a, const secp384k1_fe *b) {
    secp384k1_fe na;
    SECP384K1_FE_VERIFY(a);
    SECP384K1_FE_VERIFY(b);
    SECP384K1_FE_VERIFY_MAGNITUDE(a, 1);
    SECP384K1_FE_VERIFY_MAGNITUDE(b, 30);

    secp384k1_fe_negate(&na, a, 1);
    secp384k1_fe_add(&na, b);
    return secp384k1_fe_normalizes_to_zero(&na);
}

static int secp384k1_fe_sqrt(secp384k1_fe * SECP384K1_RESTRICT r, const secp384k1_fe * SECP384K1_RESTRICT a) {
    /** Given that p is congruent to 3 mod 4, we can compute the square root of
     *  a mod p as the (p+1)/4'th power of a.
     *
     *  For p = 2^512 - 115401765, (p + 1)/4 = 2^510 - 28850441 =
     *  0x3fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe47c6f7,
     *  which consists of a 485-bit block of 1s followed by the 25-bit tail
     *  0x47c6f7 = 0b00_1_000_11111_000_11_0_1111_0_111.
     *
     *  All blocks of 1s have lengths in { 1, 2, 3, 4, 5, 485 }. We use an addition
     *  chain to calculate 2^n - 1 for each block:
     *  [1], [2], [3], [4], [5], 10, 20, 30, 60, 120, 240, 480, [485].
     */
    secp384k1_fe x2, x3, x4, x5, x10, x20, x30, x60, x120, x240, x480, x485, t1;
    int j, ret;

    VERIFY_CHECK(r != a);
    SECP384K1_FE_VERIFY(a);
    SECP384K1_FE_VERIFY_MAGNITUDE(a, 8);

    secp384k1_fe_sqr(&x2, a);
    secp384k1_fe_mul(&x2, &x2, a);

    secp384k1_fe_sqr(&x3, &x2);
    secp384k1_fe_mul(&x3, &x3, a);

    secp384k1_fe_sqr(&x4, &x3);
    secp384k1_fe_mul(&x4, &x4, a);

    secp384k1_fe_sqr(&x5, &x4);
    secp384k1_fe_mul(&x5, &x5, a);

    x10 = x5;
    for (j = 0; j < 5; j++) {
        secp384k1_fe_sqr(&x10, &x10);
    }
    secp384k1_fe_mul(&x10, &x10, &x5);

    x20 = x10;
    for (j = 0; j < 10; j++) {
        secp384k1_fe_sqr(&x20, &x20);
    }
    secp384k1_fe_mul(&x20, &x20, &x10);

    x30 = x20;
    for (j = 0; j < 10; j++) {
        secp384k1_fe_sqr(&x30, &x30);
    }
    secp384k1_fe_mul(&x30, &x30, &x10);

    x60 = x30;
    for (j = 0; j < 30; j++) {
        secp384k1_fe_sqr(&x60, &x60);
    }
    secp384k1_fe_mul(&x60, &x60, &x30);

    x120 = x60;
    for (j = 0; j < 60; j++) {
        secp384k1_fe_sqr(&x120, &x120);
    }
    secp384k1_fe_mul(&x120, &x120, &x60);

    x240 = x120;
    for (j = 0; j < 120; j++) {
        secp384k1_fe_sqr(&x240, &x240);
    }
    secp384k1_fe_mul(&x240, &x240, &x120);

    x480 = x240;
    for (j = 0; j < 240; j++) {
        secp384k1_fe_sqr(&x480, &x480);
    }
    secp384k1_fe_mul(&x480, &x480, &x240);

    x485 = x480;
    for (j = 0; j < 5; j++) {
        secp384k1_fe_sqr(&x485, &x485);
    }
    secp384k1_fe_mul(&x485, &x485, &x5);

    /* Assemble the remaining 25 bits: 00_1_000_11111_000_11_0_1111_0_111 */
    t1 = x485;
    for (j = 0; j < 3; j++) {
        secp384k1_fe_sqr(&t1, &t1);
    }
    secp384k1_fe_mul(&t1, &t1, a);
    for (j = 0; j < 8; j++) {
        secp384k1_fe_sqr(&t1, &t1);
    }
    secp384k1_fe_mul(&t1, &t1, &x5);
    for (j = 0; j < 5; j++) {
        secp384k1_fe_sqr(&t1, &t1);
    }
    secp384k1_fe_mul(&t1, &t1, &x2);
    for (j = 0; j < 5; j++) {
        secp384k1_fe_sqr(&t1, &t1);
    }
    secp384k1_fe_mul(&t1, &t1, &x4);
    for (j = 0; j < 4; j++) {
        secp384k1_fe_sqr(&t1, &t1);
    }
    secp384k1_fe_mul(r, &t1, &x3);

    /* Check that a square root was actually calculated */
    secp384k1_fe_sqr(&t1, r);
    ret = secp384k1_fe_equal(&t1, a);

#ifdef VERIFY
    if (!ret) {
        secp384k1_fe_negate(&t1, &t1, 1);
        secp384k1_fe_normalize_var(&t1);
        VERIFY_CHECK(secp384k1_fe_equal(&t1, a));
    }
#endif
    return ret;
}

#ifndef VERIFY
static void secp384k1_fe_verify(const secp384k1_fe *a) { (void)a; }
static void secp384k1_fe_verify_magnitude(const secp384k1_fe *a, int m) { (void)a; (void)m; }
#else
static void secp384k1_fe_impl_verify(const secp384k1_fe *a);
static void secp384k1_fe_verify(const secp384k1_fe *a) {
    /* Magnitude between 0 and 32. */
    SECP384K1_FE_VERIFY_MAGNITUDE(a, 32);
    /* Normalized is 0 or 1. */
    VERIFY_CHECK((a->normalized == 0) || (a->normalized == 1));
    /* If normalized, magnitude must be 0 or 1. */
    if (a->normalized) SECP384K1_FE_VERIFY_MAGNITUDE(a, 1);
    /* Invoke implementation-specific checks. */
    secp384k1_fe_impl_verify(a);
}

static void secp384k1_fe_verify_magnitude(const secp384k1_fe *a, int m) {
    VERIFY_CHECK(m >= 0);
    VERIFY_CHECK(m <= 32);
    VERIFY_CHECK(a->magnitude <= m);
}

static void secp384k1_fe_impl_normalize(secp384k1_fe *r);
SECP384K1_INLINE static void secp384k1_fe_normalize(secp384k1_fe *r) {
    SECP384K1_FE_VERIFY(r);

    secp384k1_fe_impl_normalize(r);
    r->magnitude = 1;
    r->normalized = 1;

    SECP384K1_FE_VERIFY(r);
}

static void secp384k1_fe_impl_normalize_weak(secp384k1_fe *r);
SECP384K1_INLINE static void secp384k1_fe_normalize_weak(secp384k1_fe *r) {
    SECP384K1_FE_VERIFY(r);

    secp384k1_fe_impl_normalize_weak(r);
    r->magnitude = 1;

    SECP384K1_FE_VERIFY(r);
}

static void secp384k1_fe_impl_normalize_var(secp384k1_fe *r);
SECP384K1_INLINE static void secp384k1_fe_normalize_var(secp384k1_fe *r) {
    SECP384K1_FE_VERIFY(r);

    secp384k1_fe_impl_normalize_var(r);
    r->magnitude = 1;
    r->normalized = 1;

    SECP384K1_FE_VERIFY(r);
}

static int secp384k1_fe_impl_normalizes_to_zero(const secp384k1_fe *r);
SECP384K1_INLINE static int secp384k1_fe_normalizes_to_zero(const secp384k1_fe *r) {
    SECP384K1_FE_VERIFY(r);

    return secp384k1_fe_impl_normalizes_to_zero(r);
}

static int secp384k1_fe_impl_normalizes_to_zero_var(const secp384k1_fe *r);
SECP384K1_INLINE static int secp384k1_fe_normalizes_to_zero_var(const secp384k1_fe *r) {
    SECP384K1_FE_VERIFY(r);

    return secp384k1_fe_impl_normalizes_to_zero_var(r);
}

static void secp384k1_fe_impl_set_int_unchecked(secp384k1_fe *r, int a);
SECP384K1_INLINE static void secp384k1_fe_set_int_unchecked(secp384k1_fe *r, int a) {
    VERIFY_CHECK(0 <= a && a <= 0x7FFF);

    secp384k1_fe_impl_set_int_unchecked(r, a);
    r->magnitude = (a != 0);
    r->normalized = 1;

    SECP384K1_FE_VERIFY(r);
}

static void secp384k1_fe_impl_add_int(secp384k1_fe *r, int a);
SECP384K1_INLINE static void secp384k1_fe_add_int(secp384k1_fe *r, int a) {
    VERIFY_CHECK(0 <= a && a <= 0x7FFF);
    SECP384K1_FE_VERIFY(r);

    secp384k1_fe_impl_add_int(r, a);
    r->magnitude += 1;
    r->normalized = 0;

    SECP384K1_FE_VERIFY(r);
}

static int secp384k1_fe_impl_is_zero(const secp384k1_fe *a);
SECP384K1_INLINE static int secp384k1_fe_is_zero(const secp384k1_fe *a) {
    SECP384K1_FE_VERIFY(a);
    VERIFY_CHECK(a->normalized);

    return secp384k1_fe_impl_is_zero(a);
}

static int secp384k1_fe_impl_is_odd(const secp384k1_fe *a);
SECP384K1_INLINE static int secp384k1_fe_is_odd(const secp384k1_fe *a) {
    SECP384K1_FE_VERIFY(a);
    VERIFY_CHECK(a->normalized);

    return secp384k1_fe_impl_is_odd(a);
}

static int secp384k1_fe_impl_cmp_var(const secp384k1_fe *a, const secp384k1_fe *b);
SECP384K1_INLINE static int secp384k1_fe_cmp_var(const secp384k1_fe *a, const secp384k1_fe *b) {
    SECP384K1_FE_VERIFY(a);
    SECP384K1_FE_VERIFY(b);
    VERIFY_CHECK(a->normalized);
    VERIFY_CHECK(b->normalized);

    return secp384k1_fe_impl_cmp_var(a, b);
}

static void secp384k1_fe_impl_set_b64_mod(secp384k1_fe *r, const unsigned char *a);
SECP384K1_INLINE static void secp384k1_fe_set_b64_mod(secp384k1_fe *r, const unsigned char *a) {
    secp384k1_fe_impl_set_b64_mod(r, a);
    r->magnitude = 1;
    r->normalized = 0;

    SECP384K1_FE_VERIFY(r);
}

static int secp384k1_fe_impl_set_b64_limit(secp384k1_fe *r, const unsigned char *a);
SECP384K1_INLINE static int secp384k1_fe_set_b64_limit(secp384k1_fe *r, const unsigned char *a) {
    if (secp384k1_fe_impl_set_b64_limit(r, a)) {
        r->magnitude = 1;
        r->normalized = 1;
        SECP384K1_FE_VERIFY(r);
        return 1;
    } else {
        /* Mark the output field element as invalid. */
        r->magnitude = -1;
        return 0;
    }
}

static void secp384k1_fe_impl_get_b64(unsigned char *r, const secp384k1_fe *a);
SECP384K1_INLINE static void secp384k1_fe_get_b64(unsigned char *r, const secp384k1_fe *a) {
    SECP384K1_FE_VERIFY(a);
    VERIFY_CHECK(a->normalized);

    secp384k1_fe_impl_get_b64(r, a);
}

static void secp384k1_fe_impl_negate_unchecked(secp384k1_fe *r, const secp384k1_fe *a, int m);
SECP384K1_INLINE static void secp384k1_fe_negate_unchecked(secp384k1_fe *r, const secp384k1_fe *a, int m) {
    SECP384K1_FE_VERIFY(a);
    VERIFY_CHECK(m >= 0 && m <= 31);
    SECP384K1_FE_VERIFY_MAGNITUDE(a, m);

    secp384k1_fe_impl_negate_unchecked(r, a, m);
    r->magnitude = m + 1;
    r->normalized = 0;

    SECP384K1_FE_VERIFY(r);
}

static void secp384k1_fe_impl_mul_int_unchecked(secp384k1_fe *r, int a);
SECP384K1_INLINE static void secp384k1_fe_mul_int_unchecked(secp384k1_fe *r, int a) {
    SECP384K1_FE_VERIFY(r);

    VERIFY_CHECK(a >= 0 && a <= 32);
    VERIFY_CHECK(a*r->magnitude <= 32);
    secp384k1_fe_impl_mul_int_unchecked(r, a);
    r->magnitude *= a;
    r->normalized = 0;

    SECP384K1_FE_VERIFY(r);
}

static void secp384k1_fe_impl_add(secp384k1_fe *r, const secp384k1_fe *a);
SECP384K1_INLINE static void secp384k1_fe_add(secp384k1_fe *r, const secp384k1_fe *a) {
    SECP384K1_FE_VERIFY(r);
    SECP384K1_FE_VERIFY(a);
    VERIFY_CHECK(r->magnitude + a->magnitude <= 32);

    secp384k1_fe_impl_add(r, a);
    r->magnitude += a->magnitude;
    r->normalized = 0;

    SECP384K1_FE_VERIFY(r);
}

static void secp384k1_fe_impl_mul(secp384k1_fe *r, const secp384k1_fe *a, const secp384k1_fe * SECP384K1_RESTRICT b);
SECP384K1_INLINE static void secp384k1_fe_mul(secp384k1_fe *r, const secp384k1_fe *a, const secp384k1_fe * SECP384K1_RESTRICT b) {
    SECP384K1_FE_VERIFY(a);
    SECP384K1_FE_VERIFY(b);
    SECP384K1_FE_VERIFY_MAGNITUDE(a, 8);
    SECP384K1_FE_VERIFY_MAGNITUDE(b, 8);
    VERIFY_CHECK(r != b);
    VERIFY_CHECK(a != b);

    secp384k1_fe_impl_mul(r, a, b);
    r->magnitude = 1;
    r->normalized = 0;

    SECP384K1_FE_VERIFY(r);
}

static void secp384k1_fe_impl_sqr(secp384k1_fe *r, const secp384k1_fe *a);
SECP384K1_INLINE static void secp384k1_fe_sqr(secp384k1_fe *r, const secp384k1_fe *a) {
    SECP384K1_FE_VERIFY(a);
    SECP384K1_FE_VERIFY_MAGNITUDE(a, 8);

    secp384k1_fe_impl_sqr(r, a);
    r->magnitude = 1;
    r->normalized = 0;

    SECP384K1_FE_VERIFY(r);
}

static void secp384k1_fe_impl_cmov(secp384k1_fe *r, const secp384k1_fe *a, int flag);
SECP384K1_INLINE static void secp384k1_fe_cmov(secp384k1_fe *r, const secp384k1_fe *a, int flag) {
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP384K1_FE_VERIFY(a);
    SECP384K1_FE_VERIFY(r);

    secp384k1_fe_impl_cmov(r, a, flag);
    if (a->magnitude > r->magnitude) r->magnitude = a->magnitude;
    if (!a->normalized) r->normalized = 0;

    SECP384K1_FE_VERIFY(r);
}

static void secp384k1_fe_impl_to_storage(secp384k1_fe_storage *r, const secp384k1_fe *a);
SECP384K1_INLINE static void secp384k1_fe_to_storage(secp384k1_fe_storage *r, const secp384k1_fe *a) {
    SECP384K1_FE_VERIFY(a);
    VERIFY_CHECK(a->normalized);

    secp384k1_fe_impl_to_storage(r, a);
}

static void secp384k1_fe_impl_from_storage(secp384k1_fe *r, const secp384k1_fe_storage *a);
SECP384K1_INLINE static void secp384k1_fe_from_storage(secp384k1_fe *r, const secp384k1_fe_storage *a) {
    secp384k1_fe_impl_from_storage(r, a);
    r->magnitude = 1;
    r->normalized = 1;

    SECP384K1_FE_VERIFY(r);
}

static void secp384k1_fe_impl_inv(secp384k1_fe *r, const secp384k1_fe *x);
SECP384K1_INLINE static void secp384k1_fe_inv(secp384k1_fe *r, const secp384k1_fe *x) {
    int input_is_zero = secp384k1_fe_normalizes_to_zero(x);
    SECP384K1_FE_VERIFY(x);

    secp384k1_fe_impl_inv(r, x);
    r->magnitude = x->magnitude > 0;
    r->normalized = 1;

    VERIFY_CHECK(secp384k1_fe_normalizes_to_zero(r) == input_is_zero);
    SECP384K1_FE_VERIFY(r);
}

static void secp384k1_fe_impl_inv_var(secp384k1_fe *r, const secp384k1_fe *x);
SECP384K1_INLINE static void secp384k1_fe_inv_var(secp384k1_fe *r, const secp384k1_fe *x) {
    int input_is_zero = secp384k1_fe_normalizes_to_zero(x);
    SECP384K1_FE_VERIFY(x);

    secp384k1_fe_impl_inv_var(r, x);
    r->magnitude = x->magnitude > 0;
    r->normalized = 1;

    VERIFY_CHECK(secp384k1_fe_normalizes_to_zero(r) == input_is_zero);
    SECP384K1_FE_VERIFY(r);
}

static int secp384k1_fe_impl_is_square_var(const secp384k1_fe *x);
SECP384K1_INLINE static int secp384k1_fe_is_square_var(const secp384k1_fe *x) {
    int ret;
    secp384k1_fe tmp = *x, sqrt;
    SECP384K1_FE_VERIFY(x);

    ret = secp384k1_fe_impl_is_square_var(x);
    secp384k1_fe_normalize_weak(&tmp);
    VERIFY_CHECK(ret == secp384k1_fe_sqrt(&sqrt, &tmp));
    return ret;
}

static void secp384k1_fe_impl_get_bounds(secp384k1_fe* r, int m);
SECP384K1_INLINE static void secp384k1_fe_get_bounds(secp384k1_fe* r, int m) {
    VERIFY_CHECK(m >= 0);
    VERIFY_CHECK(m <= 32);

    secp384k1_fe_impl_get_bounds(r, m);
    r->magnitude = m;
    r->normalized = (m == 0);

    SECP384K1_FE_VERIFY(r);
}

static void secp384k1_fe_impl_half(secp384k1_fe *r);
SECP384K1_INLINE static void secp384k1_fe_half(secp384k1_fe *r) {
    SECP384K1_FE_VERIFY(r);
    SECP384K1_FE_VERIFY_MAGNITUDE(r, 31);

    secp384k1_fe_impl_half(r);
    r->magnitude = (r->magnitude >> 1) + 1;
    r->normalized = 0;

    SECP384K1_FE_VERIFY(r);
}

#endif /* defined(VERIFY) */

#endif /* SECP384K1_FIELD_IMPL_H */

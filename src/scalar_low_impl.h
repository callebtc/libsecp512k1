/***********************************************************************
 * Copyright (c) 2015 Andrew Poelstra                                  *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_SCALAR_REPR_IMPL_H
#define SECP512K1_SCALAR_REPR_IMPL_H

#include "checkmem.h"
#include "scalar.h"
#include "util.h"

#include <string.h>

SECP512K1_INLINE static int secp512k1_scalar_is_even(const secp512k1_scalar *a) {
    SECP512K1_SCALAR_VERIFY(a);

    return !(*a & 1);
}

SECP512K1_INLINE static void secp512k1_scalar_set_int(secp512k1_scalar *r, unsigned int v) {
    *r = v % EXHAUSTIVE_TEST_ORDER;

    SECP512K1_SCALAR_VERIFY(r);
}

SECP512K1_INLINE static uint32_t secp512k1_scalar_get_bits_limb32(const secp512k1_scalar *a, unsigned int offset, unsigned int count) {
    SECP512K1_SCALAR_VERIFY(a);
    VERIFY_CHECK(count > 0 && count <= 32);
    VERIFY_CHECK(offset <= 512 - count);
    VERIFY_CHECK((offset + count - 1) >> 5 == offset >> 5);

    if (offset < 32) {
        return (*a >> offset) & (0xFFFFFFFF >> (32 - count));
    } else {
        return 0;
    }
}

SECP512K1_INLINE static uint32_t secp512k1_scalar_get_bits_var(const secp512k1_scalar *a, unsigned int offset, unsigned int count) {
    SECP512K1_SCALAR_VERIFY(a);
    VERIFY_CHECK(count > 0 && count <= 32);
    VERIFY_CHECK(offset <= 512 - count);

    if (offset < 32) {
        return (*a >> offset) & (0xFFFFFFFF >> (32 - count));
    } else {
        return 0;
    }
}

SECP512K1_INLINE static int secp512k1_scalar_check_overflow(const secp512k1_scalar *a) { return *a >= EXHAUSTIVE_TEST_ORDER; }

static int secp512k1_scalar_add(secp512k1_scalar *r, const secp512k1_scalar *a, const secp512k1_scalar *b) {
    SECP512K1_SCALAR_VERIFY(a);
    SECP512K1_SCALAR_VERIFY(b);

    *r = (*a + *b) % EXHAUSTIVE_TEST_ORDER;

    SECP512K1_SCALAR_VERIFY(r);
    return *r < *b;
}

static void secp512k1_scalar_cadd_bit(secp512k1_scalar *r, unsigned int bit, int flag) {
    SECP512K1_SCALAR_VERIFY(r);
    VERIFY_CHECK(flag == 0 || flag == 1);

    if (flag && bit < 32)
        *r += ((uint32_t)1 << bit);

    SECP512K1_SCALAR_VERIFY(r);
    VERIFY_CHECK(bit < 32);
    VERIFY_CHECK(((uint32_t)1 << bit) - 1 <= UINT32_MAX - EXHAUSTIVE_TEST_ORDER);
}

static void secp512k1_scalar_set_b64(secp512k1_scalar *r, const unsigned char *b64, int *overflow) {
    int i;
    int over = 0;
    *r = 0;
    for (i = 0; i < 64; i++) {
        *r = (*r * 0x100) + b64[i];
        if (*r >= EXHAUSTIVE_TEST_ORDER) {
            over = 1;
            *r %= EXHAUSTIVE_TEST_ORDER;
        }
    }
    if (overflow) *overflow = over;

    SECP512K1_SCALAR_VERIFY(r);
}

static void secp512k1_scalar_get_b64(unsigned char *bin, const secp512k1_scalar *a) {
    SECP512K1_SCALAR_VERIFY(a);

    memset(bin, 0, 64);
    bin[60] = *a >> 24; bin[61] = *a >> 16; bin[62] = *a >> 8; bin[63] = *a;
}

SECP512K1_INLINE static int secp512k1_scalar_is_zero(const secp512k1_scalar *a) {
    SECP512K1_SCALAR_VERIFY(a);

    return *a == 0;
}

static void secp512k1_scalar_negate(secp512k1_scalar *r, const secp512k1_scalar *a) {
    SECP512K1_SCALAR_VERIFY(a);

    if (*a == 0) {
        *r = 0;
    } else {
        *r = EXHAUSTIVE_TEST_ORDER - *a;
    }

    SECP512K1_SCALAR_VERIFY(r);
}

SECP512K1_INLINE static int secp512k1_scalar_is_one(const secp512k1_scalar *a) {
    SECP512K1_SCALAR_VERIFY(a);

    return *a == 1;
}

static int secp512k1_scalar_is_high(const secp512k1_scalar *a) {
    SECP512K1_SCALAR_VERIFY(a);

    return *a > EXHAUSTIVE_TEST_ORDER / 2;
}

static int secp512k1_scalar_cond_negate(secp512k1_scalar *r, int flag) {
    SECP512K1_SCALAR_VERIFY(r);
    VERIFY_CHECK(flag == 0 || flag == 1);

    if (flag) secp512k1_scalar_negate(r, r);

    SECP512K1_SCALAR_VERIFY(r);
    return flag ? -1 : 1;
}

static void secp512k1_scalar_mul(secp512k1_scalar *r, const secp512k1_scalar *a, const secp512k1_scalar *b) {
    SECP512K1_SCALAR_VERIFY(a);
    SECP512K1_SCALAR_VERIFY(b);

    *r = (*a * *b) % EXHAUSTIVE_TEST_ORDER;

    SECP512K1_SCALAR_VERIFY(r);
}

static void secp512k1_scalar_split_256(secp512k1_scalar *r1, secp512k1_scalar *r2, const secp512k1_scalar *a) {
    SECP512K1_SCALAR_VERIFY(a);

    *r1 = *a;
    *r2 = 0;

    SECP512K1_SCALAR_VERIFY(r1);
    SECP512K1_SCALAR_VERIFY(r2);
}

SECP512K1_INLINE static int secp512k1_scalar_eq(const secp512k1_scalar *a, const secp512k1_scalar *b) {
    SECP512K1_SCALAR_VERIFY(a);
    SECP512K1_SCALAR_VERIFY(b);

    return *a == *b;
}

static SECP512K1_INLINE void secp512k1_scalar_cmov(secp512k1_scalar *r, const secp512k1_scalar *a, int flag) {
    uint32_t mask0, mask1;
    volatile int vflag = flag;
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP512K1_SCALAR_VERIFY(a);
    SECP512K1_CHECKMEM_CHECK_VERIFY(r, sizeof(*r));

    mask0 = vflag + ~((uint32_t)0);
    mask1 = ~mask0;
    *r = (*r & mask0) | (*a & mask1);

    SECP512K1_SCALAR_VERIFY(r);
}

static void secp512k1_scalar_inverse(secp512k1_scalar *r, const secp512k1_scalar *x) {
    int i;
    uint32_t res = 0;
    SECP512K1_SCALAR_VERIFY(x);

    for (i = 0; i < EXHAUSTIVE_TEST_ORDER; i++) {
        if ((i * *x) % EXHAUSTIVE_TEST_ORDER == 1) {
            res = i;
            break;
        }
    }

    VERIFY_CHECK(res != 0);
    *r = res;

    SECP512K1_SCALAR_VERIFY(r);
}

static void secp512k1_scalar_inverse_var(secp512k1_scalar *r, const secp512k1_scalar *x) {
    SECP512K1_SCALAR_VERIFY(x);

    secp512k1_scalar_inverse(r, x);

    SECP512K1_SCALAR_VERIFY(r);
}

static void secp512k1_scalar_half(secp512k1_scalar *r, const secp512k1_scalar *a) {
    SECP512K1_SCALAR_VERIFY(a);

    *r = (*a + ((-(uint32_t)(*a & 1)) & EXHAUSTIVE_TEST_ORDER)) >> 1;

    SECP512K1_SCALAR_VERIFY(r);
}

#endif /* SECP512K1_SCALAR_REPR_IMPL_H */

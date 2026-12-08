/***********************************************************************
 * Copyright (c) 2013, 2014 Pieter Wuille                              *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_SCALAR_REPR_IMPL_H
#define SECP384K1_SCALAR_REPR_IMPL_H

#include "checkmem.h"
#include "int128.h"
#include "modinv64_impl.h"
#include "util.h"

/* Limbs of the secp512k1 order n. */
#define SECP384K1_N_0 ((uint64_t)0xFFE147DAF2637909ULL)
#define SECP384K1_N_1 ((uint64_t)0x351674F79D6849B3ULL)
#define SECP384K1_N_2 ((uint64_t)0x211D4426113D4D10ULL)
#define SECP384K1_N_3 ((uint64_t)0x1B15E6D415349D8BULL)
#define SECP384K1_N_4 ((uint64_t)0xFFFFFFFFFFFFFFFEULL)
#define SECP384K1_N_5 ((uint64_t)0xFFFFFFFFFFFFFFFFULL)
#define SECP384K1_N_6 ((uint64_t)0xFFFFFFFFFFFFFFFFULL)
#define SECP384K1_N_7 ((uint64_t)0xFFFFFFFFFFFFFFFFULL)

/* Limbs of 2^512 minus the secp512k1 order (257 bits, N_C_4 = 1). */
#define SECP384K1_N_C_0 (~SECP384K1_N_0 + 1)
#define SECP384K1_N_C_1 (~SECP384K1_N_1)
#define SECP384K1_N_C_2 (~SECP384K1_N_2)
#define SECP384K1_N_C_3 (~SECP384K1_N_3)
#define SECP384K1_N_C_4 (1)

/* Limbs of half the secp512k1 order (n // 2). */
#define SECP384K1_N_H_0 ((uint64_t)0xFFF0A3ED7931BC84ULL)
#define SECP384K1_N_H_1 ((uint64_t)0x1A8B3A7BCEB424D9ULL)
#define SECP384K1_N_H_2 ((uint64_t)0x908EA213089EA688ULL)
#define SECP384K1_N_H_3 ((uint64_t)0x0D8AF36A0A9A4EC5ULL)
#define SECP384K1_N_H_4 ((uint64_t)0xFFFFFFFFFFFFFFFFULL)
#define SECP384K1_N_H_5 ((uint64_t)0xFFFFFFFFFFFFFFFFULL)
#define SECP384K1_N_H_6 ((uint64_t)0xFFFFFFFFFFFFFFFFULL)
#define SECP384K1_N_H_7 ((uint64_t)0x7FFFFFFFFFFFFFFFULL)

SECP384K1_INLINE static void secp384k1_scalar_set_int(secp384k1_scalar *r, unsigned int v) {
    r->d[0] = v;
    r->d[1] = 0;
    r->d[2] = 0;
    r->d[3] = 0;
    r->d[4] = 0;
    r->d[5] = 0;
    r->d[6] = 0;
    r->d[7] = 0;

    SECP384K1_SCALAR_VERIFY(r);
}

SECP384K1_INLINE static uint32_t secp384k1_scalar_get_bits_limb32(const secp384k1_scalar *a, unsigned int offset, unsigned int count) {
    SECP384K1_SCALAR_VERIFY(a);
    VERIFY_CHECK(count > 0 && count <= 32);
    VERIFY_CHECK(offset <= 512 - count);
    VERIFY_CHECK((offset + count - 1) >> 5 == offset >> 5);

    return (uint32_t)((a->d[offset >> 6] >> (offset & 0x3F)) & (0xFFFFFFFFU >> (32 - count)));
}

SECP384K1_INLINE static uint32_t secp384k1_scalar_get_bits_var(const secp384k1_scalar *a, unsigned int offset, unsigned int count) {
    SECP384K1_SCALAR_VERIFY(a);
    VERIFY_CHECK(count > 0 && count <= 32);
    VERIFY_CHECK(offset <= 512 - count);

    if ((offset + count - 1) >> 6 == offset >> 6) {
        return (uint32_t)((a->d[offset >> 6] >> (offset & 0x3F)) & (0xFFFFFFFFU >> (32 - count)));
    } else {
        VERIFY_CHECK((offset >> 6) + 1 < 8);
        VERIFY_CHECK((offset & 0x3F) > 0);
        return (uint32_t)(((a->d[offset >> 6] >> (offset & 0x3F)) | (a->d[(offset >> 6) + 1] << (64 - (offset & 0x3F)))) & (0xFFFFFFFFU >> (32 - count)));
    }
}

SECP384K1_INLINE static int secp384k1_scalar_check_overflow(const secp384k1_scalar *a) {
    int yes = 0;
    int no = 0;
    no |= (a->d[7] < SECP384K1_N_7);
    no |= (a->d[6] < SECP384K1_N_6);
    no |= (a->d[5] < SECP384K1_N_5);
    no |= (a->d[4] < SECP384K1_N_4);
    yes |= (a->d[4] > SECP384K1_N_4) & ~no;
    no |= (a->d[3] < SECP384K1_N_3) & ~yes;
    yes |= (a->d[3] > SECP384K1_N_3) & ~no;
    no |= (a->d[2] < SECP384K1_N_2) & ~yes;
    yes |= (a->d[2] > SECP384K1_N_2) & ~no;
    no |= (a->d[1] < SECP384K1_N_1) & ~yes;
    yes |= (a->d[1] > SECP384K1_N_1) & ~no;
    yes |= (a->d[0] >= SECP384K1_N_0) & ~no;
    return yes;
}

SECP384K1_INLINE static int secp384k1_scalar_reduce(secp384k1_scalar *r, unsigned int overflow) {
    secp384k1_uint128 t;
    VERIFY_CHECK(overflow <= 1);

    secp384k1_u128_from_u64(&t, r->d[0]);
    secp384k1_u128_accum_u64(&t, overflow * SECP384K1_N_C_0);
    r->d[0] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[1]);
    secp384k1_u128_accum_u64(&t, overflow * SECP384K1_N_C_1);
    r->d[1] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[2]);
    secp384k1_u128_accum_u64(&t, overflow * SECP384K1_N_C_2);
    r->d[2] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[3]);
    secp384k1_u128_accum_u64(&t, overflow * SECP384K1_N_C_3);
    r->d[3] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[4]);
    secp384k1_u128_accum_u64(&t, overflow * SECP384K1_N_C_4);
    r->d[4] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[5]);
    r->d[5] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[6]);
    r->d[6] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[7]);
    r->d[7] = secp384k1_u128_to_u64(&t);

    SECP384K1_SCALAR_VERIFY(r);
    return overflow;
}

static int secp384k1_scalar_add(secp384k1_scalar *r, const secp384k1_scalar *a, const secp384k1_scalar *b) {
    int overflow;
    secp384k1_uint128 t;
    SECP384K1_SCALAR_VERIFY(a);
    SECP384K1_SCALAR_VERIFY(b);

    secp384k1_u128_from_u64(&t, a->d[0]);
    secp384k1_u128_accum_u64(&t, b->d[0]);
    r->d[0] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, a->d[1]);
    secp384k1_u128_accum_u64(&t, b->d[1]);
    r->d[1] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, a->d[2]);
    secp384k1_u128_accum_u64(&t, b->d[2]);
    r->d[2] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, a->d[3]);
    secp384k1_u128_accum_u64(&t, b->d[3]);
    r->d[3] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, a->d[4]);
    secp384k1_u128_accum_u64(&t, b->d[4]);
    r->d[4] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, a->d[5]);
    secp384k1_u128_accum_u64(&t, b->d[5]);
    r->d[5] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, a->d[6]);
    secp384k1_u128_accum_u64(&t, b->d[6]);
    r->d[6] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, a->d[7]);
    secp384k1_u128_accum_u64(&t, b->d[7]);
    r->d[7] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    overflow = (int)secp384k1_u128_to_u64(&t) + secp384k1_scalar_check_overflow(r);
    VERIFY_CHECK(overflow == 0 || overflow == 1);
    secp384k1_scalar_reduce(r, overflow);

    SECP384K1_SCALAR_VERIFY(r);
    return overflow;
}

static void secp384k1_scalar_cadd_bit(secp384k1_scalar *r, unsigned int bit, int flag) {
    secp384k1_uint128 t;
    volatile int vflag = flag;
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP384K1_SCALAR_VERIFY(r);
    VERIFY_CHECK(bit < 512);

    bit += ((uint32_t)vflag - 1) & 0x400; /* forcing (bit >> 6) > 7 makes this a noop */
    secp384k1_u128_from_u64(&t, r->d[0]);
    secp384k1_u128_accum_u64(&t, ((uint64_t)((bit >> 6) == 0)) << (bit & 0x3F));
    r->d[0] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[1]);
    secp384k1_u128_accum_u64(&t, ((uint64_t)((bit >> 6) == 1)) << (bit & 0x3F));
    r->d[1] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[2]);
    secp384k1_u128_accum_u64(&t, ((uint64_t)((bit >> 6) == 2)) << (bit & 0x3F));
    r->d[2] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[3]);
    secp384k1_u128_accum_u64(&t, ((uint64_t)((bit >> 6) == 3)) << (bit & 0x3F));
    r->d[3] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[4]);
    secp384k1_u128_accum_u64(&t, ((uint64_t)((bit >> 6) == 4)) << (bit & 0x3F));
    r->d[4] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[5]);
    secp384k1_u128_accum_u64(&t, ((uint64_t)((bit >> 6) == 5)) << (bit & 0x3F));
    r->d[5] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[6]);
    secp384k1_u128_accum_u64(&t, ((uint64_t)((bit >> 6) == 6)) << (bit & 0x3F));
    r->d[6] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[7]);
    secp384k1_u128_accum_u64(&t, ((uint64_t)((bit >> 6) == 7)) << (bit & 0x3F));
    r->d[7] = secp384k1_u128_to_u64(&t);

    SECP384K1_SCALAR_VERIFY(r);
    VERIFY_CHECK(secp384k1_u128_hi_u64(&t) == 0);
}

static void secp384k1_scalar_set_b64(secp384k1_scalar *r, const unsigned char *b64, int *overflow) {
    int over;
    r->d[0] = secp384k1_read_be64(&b64[56]);
    r->d[1] = secp384k1_read_be64(&b64[48]);
    r->d[2] = secp384k1_read_be64(&b64[40]);
    r->d[3] = secp384k1_read_be64(&b64[32]);
    r->d[4] = secp384k1_read_be64(&b64[24]);
    r->d[5] = secp384k1_read_be64(&b64[16]);
    r->d[6] = secp384k1_read_be64(&b64[8]);
    r->d[7] = secp384k1_read_be64(&b64[0]);
    over = secp384k1_scalar_reduce(r, secp384k1_scalar_check_overflow(r));
    if (overflow) {
        *overflow = over;
    }

    SECP384K1_SCALAR_VERIFY(r);
}

static void secp384k1_scalar_get_b64(unsigned char *bin, const secp384k1_scalar *a) {
    SECP384K1_SCALAR_VERIFY(a);

    secp384k1_write_be64(&bin[0],  a->d[7]);
    secp384k1_write_be64(&bin[8],  a->d[6]);
    secp384k1_write_be64(&bin[16], a->d[5]);
    secp384k1_write_be64(&bin[24], a->d[4]);
    secp384k1_write_be64(&bin[32], a->d[3]);
    secp384k1_write_be64(&bin[40], a->d[2]);
    secp384k1_write_be64(&bin[48], a->d[1]);
    secp384k1_write_be64(&bin[56], a->d[0]);
}

SECP384K1_INLINE static int secp384k1_scalar_is_zero(const secp384k1_scalar *a) {
    SECP384K1_SCALAR_VERIFY(a);

    return (a->d[0] | a->d[1] | a->d[2] | a->d[3] | a->d[4] | a->d[5] | a->d[6] | a->d[7]) == 0;
}

static void secp384k1_scalar_negate(secp384k1_scalar *r, const secp384k1_scalar *a) {
    uint64_t nonzero = (uint64_t)0xFFFFFFFFFFFFFFFFULL * (secp384k1_scalar_is_zero(a) == 0);
    secp384k1_uint128 t;
    SECP384K1_SCALAR_VERIFY(a);

    secp384k1_u128_from_u64(&t, ~a->d[0]);
    secp384k1_u128_accum_u64(&t, SECP384K1_N_0 + 1);
    r->d[0] = secp384k1_u128_to_u64(&t) & nonzero; secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, ~a->d[1]);
    secp384k1_u128_accum_u64(&t, SECP384K1_N_1);
    r->d[1] = secp384k1_u128_to_u64(&t) & nonzero; secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, ~a->d[2]);
    secp384k1_u128_accum_u64(&t, SECP384K1_N_2);
    r->d[2] = secp384k1_u128_to_u64(&t) & nonzero; secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, ~a->d[3]);
    secp384k1_u128_accum_u64(&t, SECP384K1_N_3);
    r->d[3] = secp384k1_u128_to_u64(&t) & nonzero; secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, ~a->d[4]);
    secp384k1_u128_accum_u64(&t, SECP384K1_N_4);
    r->d[4] = secp384k1_u128_to_u64(&t) & nonzero; secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, ~a->d[5]);
    secp384k1_u128_accum_u64(&t, SECP384K1_N_5);
    r->d[5] = secp384k1_u128_to_u64(&t) & nonzero; secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, ~a->d[6]);
    secp384k1_u128_accum_u64(&t, SECP384K1_N_6);
    r->d[6] = secp384k1_u128_to_u64(&t) & nonzero; secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, ~a->d[7]);
    secp384k1_u128_accum_u64(&t, SECP384K1_N_7);
    r->d[7] = secp384k1_u128_to_u64(&t) & nonzero;

    SECP384K1_SCALAR_VERIFY(r);
}

static void secp384k1_scalar_half(secp384k1_scalar *r, const secp384k1_scalar *a) {
    uint64_t mask = -(uint64_t)(a->d[0] & 1U);
    secp384k1_uint128 t;
    SECP384K1_SCALAR_VERIFY(a);

    secp384k1_u128_from_u64(&t, (a->d[0] >> 1) | (a->d[1] << 63));
    secp384k1_u128_accum_u64(&t, (SECP384K1_N_H_0 + 1U) & mask);
    r->d[0] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, (a->d[1] >> 1) | (a->d[2] << 63));
    secp384k1_u128_accum_u64(&t, SECP384K1_N_H_1 & mask);
    r->d[1] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, (a->d[2] >> 1) | (a->d[3] << 63));
    secp384k1_u128_accum_u64(&t, SECP384K1_N_H_2 & mask);
    r->d[2] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, (a->d[3] >> 1) | (a->d[4] << 63));
    secp384k1_u128_accum_u64(&t, SECP384K1_N_H_3 & mask);
    r->d[3] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, (a->d[4] >> 1) | (a->d[5] << 63));
    secp384k1_u128_accum_u64(&t, SECP384K1_N_H_4 & mask);
    r->d[4] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, (a->d[5] >> 1) | (a->d[6] << 63));
    secp384k1_u128_accum_u64(&t, SECP384K1_N_H_5 & mask);
    r->d[5] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, (a->d[6] >> 1) | (a->d[7] << 63));
    secp384k1_u128_accum_u64(&t, SECP384K1_N_H_6 & mask);
    r->d[6] = secp384k1_u128_to_u64(&t); secp384k1_u128_rshift(&t, 64);
    r->d[7] = secp384k1_u128_to_u64(&t) + (a->d[7] >> 1) + (SECP384K1_N_H_7 & mask);
#ifdef VERIFY
    secp384k1_u128_accum_u64(&t, a->d[7] >> 1);
    secp384k1_u128_accum_u64(&t, SECP384K1_N_H_7 & mask);
    secp384k1_u128_rshift(&t, 64);
    VERIFY_CHECK(secp384k1_u128_to_u64(&t) == 0);

    SECP384K1_SCALAR_VERIFY(r);
#endif
}

SECP384K1_INLINE static int secp384k1_scalar_is_one(const secp384k1_scalar *a) {
    SECP384K1_SCALAR_VERIFY(a);

    return ((a->d[0] ^ 1) | a->d[1] | a->d[2] | a->d[3] | a->d[4] | a->d[5] | a->d[6] | a->d[7]) == 0;
}

static int secp384k1_scalar_is_high(const secp384k1_scalar *a) {
    int yes = 0;
    int no = 0;
    SECP384K1_SCALAR_VERIFY(a);

    no |= (a->d[7] < SECP384K1_N_H_7);
    yes |= (a->d[7] > SECP384K1_N_H_7) & ~no;
    no |= (a->d[6] < SECP384K1_N_H_6) & ~yes;
    no |= (a->d[5] < SECP384K1_N_H_5) & ~yes;
    no |= (a->d[4] < SECP384K1_N_H_4) & ~yes;
    no |= (a->d[3] < SECP384K1_N_H_3) & ~yes;
    yes |= (a->d[3] > SECP384K1_N_H_3) & ~no;
    no |= (a->d[2] < SECP384K1_N_H_2) & ~yes;
    yes |= (a->d[2] > SECP384K1_N_H_2) & ~no;
    no |= (a->d[1] < SECP384K1_N_H_1) & ~yes;
    yes |= (a->d[1] > SECP384K1_N_H_1) & ~no;
    yes |= (a->d[0] > SECP384K1_N_H_0) & ~no;
    return yes;
}

static int secp384k1_scalar_cond_negate(secp384k1_scalar *r, int flag) {
    volatile int vflag = flag;
    uint64_t mask = -(uint64_t)vflag;
    uint64_t nonzero = (uint64_t)(secp384k1_scalar_is_zero(r) != 0) - 1;
    secp384k1_uint128 t;
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP384K1_SCALAR_VERIFY(r);

    secp384k1_u128_from_u64(&t, r->d[0] ^ mask);
    secp384k1_u128_accum_u64(&t, (SECP384K1_N_0 + 1) & mask);
    r->d[0] = secp384k1_u128_to_u64(&t) & nonzero; secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[1] ^ mask);
    secp384k1_u128_accum_u64(&t, SECP384K1_N_1 & mask);
    r->d[1] = secp384k1_u128_to_u64(&t) & nonzero; secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[2] ^ mask);
    secp384k1_u128_accum_u64(&t, SECP384K1_N_2 & mask);
    r->d[2] = secp384k1_u128_to_u64(&t) & nonzero; secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[3] ^ mask);
    secp384k1_u128_accum_u64(&t, SECP384K1_N_3 & mask);
    r->d[3] = secp384k1_u128_to_u64(&t) & nonzero; secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[4] ^ mask);
    secp384k1_u128_accum_u64(&t, SECP384K1_N_4 & mask);
    r->d[4] = secp384k1_u128_to_u64(&t) & nonzero; secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[5] ^ mask);
    secp384k1_u128_accum_u64(&t, SECP384K1_N_5 & mask);
    r->d[5] = secp384k1_u128_to_u64(&t) & nonzero; secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[6] ^ mask);
    secp384k1_u128_accum_u64(&t, SECP384K1_N_6 & mask);
    r->d[6] = secp384k1_u128_to_u64(&t) & nonzero; secp384k1_u128_rshift(&t, 64);
    secp384k1_u128_accum_u64(&t, r->d[7] ^ mask);
    secp384k1_u128_accum_u64(&t, SECP384K1_N_7 & mask);
    r->d[7] = secp384k1_u128_to_u64(&t) & nonzero;

    SECP384K1_SCALAR_VERIFY(r);
    return 2 * (mask == 0) - 1;
}

#define muladd(a,b) { \
    uint64_t tl, th; \
    { \
        secp384k1_uint128 t; \
        secp384k1_u128_mul(&t, a, b); \
        th = secp384k1_u128_hi_u64(&t); \
        tl = secp384k1_u128_to_u64(&t); \
    } \
    c0 += tl; \
    th += (c0 < tl); \
    c1 += th; \
    c2 += (c1 < th); \
    VERIFY_CHECK((c1 >= th) || (c2 != 0)); \
}

#define muladd_fast(a,b) { \
    uint64_t tl, th; \
    { \
        secp384k1_uint128 t; \
        secp384k1_u128_mul(&t, a, b); \
        th = secp384k1_u128_hi_u64(&t); \
        tl = secp384k1_u128_to_u64(&t); \
    } \
    c0 += tl; \
    th += (c0 < tl); \
    c1 += th; \
    VERIFY_CHECK(c1 >= th); \
}

#define sumadd(a) { \
    unsigned int over; \
    c0 += (a); \
    over = (c0 < (a)); \
    c1 += over; \
    c2 += (c1 < over); \
}

#define sumadd_fast(a) { \
    c0 += (a); \
    c1 += (c0 < (a)); \
    VERIFY_CHECK((c1 != 0) | (c0 >= (a))); \
    VERIFY_CHECK(c2 == 0); \
}

#define extract(n) { \
    (n) = c0; \
    c0 = c1; \
    c1 = c2; \
    c2 = 0; \
}

#define extract_fast(n) { \
    (n) = c0; \
    c0 = c1; \
    c1 = 0; \
    VERIFY_CHECK(c2 == 0); \
}

static void secp384k1_scalar_reduce_1024(secp384k1_scalar *r, const uint64_t *l) {
    secp384k1_uint128 c128;
    uint64_t c, c0, c1, c2;
    uint64_t n0 = l[8], n1 = l[9], n2 = l[10], n3 = l[11], n4 = l[12], n5 = l[13], n6 = l[14], n7 = l[15];
    uint64_t m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11;
    uint32_t m12;
    uint64_t p0, p1, p2, p3, p4, p5, p6, p7;
    uint32_t p8;

    /* Reduce 1024 bits into 769: m[0..12] = l[0..7] + n[0..7] * SECP384K1_N_C. */
    c0 = l[0]; c1 = 0; c2 = 0;
    muladd_fast(n0, SECP384K1_N_C_0);
    extract_fast(m0);
    sumadd_fast(l[1]);
    muladd(n1, SECP384K1_N_C_0);
    muladd(n0, SECP384K1_N_C_1);
    extract(m1);
    sumadd(l[2]);
    muladd(n2, SECP384K1_N_C_0);
    muladd(n1, SECP384K1_N_C_1);
    muladd(n0, SECP384K1_N_C_2);
    extract(m2);
    sumadd(l[3]);
    muladd(n3, SECP384K1_N_C_0);
    muladd(n2, SECP384K1_N_C_1);
    muladd(n1, SECP384K1_N_C_2);
    muladd(n0, SECP384K1_N_C_3);
    extract(m3);
    sumadd(l[4]);
    muladd(n4, SECP384K1_N_C_0);
    muladd(n3, SECP384K1_N_C_1);
    muladd(n2, SECP384K1_N_C_2);
    muladd(n1, SECP384K1_N_C_3);
    sumadd(n0);
    extract(m4);
    sumadd(l[5]);
    muladd(n5, SECP384K1_N_C_0);
    muladd(n4, SECP384K1_N_C_1);
    muladd(n3, SECP384K1_N_C_2);
    muladd(n2, SECP384K1_N_C_3);
    sumadd(n1);
    extract(m5);
    sumadd(l[6]);
    muladd(n6, SECP384K1_N_C_0);
    muladd(n5, SECP384K1_N_C_1);
    muladd(n4, SECP384K1_N_C_2);
    muladd(n3, SECP384K1_N_C_3);
    sumadd(n2);
    extract(m6);
    sumadd(l[7]);
    muladd(n7, SECP384K1_N_C_0);
    muladd(n6, SECP384K1_N_C_1);
    muladd(n5, SECP384K1_N_C_2);
    muladd(n4, SECP384K1_N_C_3);
    sumadd(n3);
    extract(m7);
    muladd(n7, SECP384K1_N_C_1);
    muladd(n6, SECP384K1_N_C_2);
    muladd(n5, SECP384K1_N_C_3);
    sumadd(n4);
    extract(m8);
    muladd(n7, SECP384K1_N_C_2);
    muladd(n6, SECP384K1_N_C_3);
    sumadd(n5);
    extract(m9);
    muladd(n7, SECP384K1_N_C_3);
    sumadd(n6);
    extract(m10);
    sumadd_fast(n7);
    extract_fast(m11);
    VERIFY_CHECK(c0 <= 1);
    m12 = (uint32_t)c0;

    /* Reduce 769 bits into 515: p[0..8] = m[0..7] + m[8..12] * SECP384K1_N_C. */
    c0 = m0; c1 = 0; c2 = 0;
    muladd_fast(m8, SECP384K1_N_C_0);
    extract_fast(p0);
    sumadd_fast(m1);
    muladd(m9, SECP384K1_N_C_0);
    muladd(m8, SECP384K1_N_C_1);
    extract(p1);
    sumadd(m2);
    muladd(m10, SECP384K1_N_C_0);
    muladd(m9,  SECP384K1_N_C_1);
    muladd(m8,  SECP384K1_N_C_2);
    extract(p2);
    sumadd(m3);
    muladd(m11, SECP384K1_N_C_0);
    muladd(m10, SECP384K1_N_C_1);
    muladd(m9,  SECP384K1_N_C_2);
    muladd(m8,  SECP384K1_N_C_3);
    extract(p3);
    sumadd(m4);
    muladd(m12, SECP384K1_N_C_0);
    muladd(m11, SECP384K1_N_C_1);
    muladd(m10, SECP384K1_N_C_2);
    muladd(m9,  SECP384K1_N_C_3);
    sumadd(m8);
    extract(p4);
    sumadd(m5);
    muladd(m12, SECP384K1_N_C_1);
    muladd(m11, SECP384K1_N_C_2);
    muladd(m10, SECP384K1_N_C_3);
    sumadd(m9);
    extract(p5);
    sumadd(m6);
    muladd(m12, SECP384K1_N_C_2);
    muladd(m11, SECP384K1_N_C_3);
    sumadd(m10);
    extract(p6);
    sumadd_fast(m7);
    muladd_fast(m12, SECP384K1_N_C_3);
    sumadd_fast(m11);
    extract_fast(p7);
    p8 = (uint32_t)(c0 + m12);
    VERIFY_CHECK(p8 <= 4);

    /* Reduce 515 bits into 512: r[0..7] = p[0..7] + p[8] * SECP384K1_N_C. */
    secp384k1_u128_from_u64(&c128, p0);
    secp384k1_u128_accum_mul(&c128, SECP384K1_N_C_0, p8);
    r->d[0] = secp384k1_u128_to_u64(&c128); secp384k1_u128_rshift(&c128, 64);
    secp384k1_u128_accum_u64(&c128, p1);
    secp384k1_u128_accum_mul(&c128, SECP384K1_N_C_1, p8);
    r->d[1] = secp384k1_u128_to_u64(&c128); secp384k1_u128_rshift(&c128, 64);
    secp384k1_u128_accum_u64(&c128, p2);
    secp384k1_u128_accum_mul(&c128, SECP384K1_N_C_2, p8);
    r->d[2] = secp384k1_u128_to_u64(&c128); secp384k1_u128_rshift(&c128, 64);
    secp384k1_u128_accum_u64(&c128, p3);
    secp384k1_u128_accum_mul(&c128, SECP384K1_N_C_3, p8);
    r->d[3] = secp384k1_u128_to_u64(&c128); secp384k1_u128_rshift(&c128, 64);
    secp384k1_u128_accum_u64(&c128, p4);
    secp384k1_u128_accum_u64(&c128, p8);
    r->d[4] = secp384k1_u128_to_u64(&c128); secp384k1_u128_rshift(&c128, 64);
    secp384k1_u128_accum_u64(&c128, p5);
    r->d[5] = secp384k1_u128_to_u64(&c128); secp384k1_u128_rshift(&c128, 64);
    secp384k1_u128_accum_u64(&c128, p6);
    r->d[6] = secp384k1_u128_to_u64(&c128); secp384k1_u128_rshift(&c128, 64);
    secp384k1_u128_accum_u64(&c128, p7);
    r->d[7] = secp384k1_u128_to_u64(&c128);
    c = secp384k1_u128_hi_u64(&c128);

    secp384k1_scalar_reduce(r, (unsigned int)c + secp384k1_scalar_check_overflow(r));
}

static void secp384k1_scalar_mul_1024(uint64_t *l16, const secp384k1_scalar *a, const secp384k1_scalar *b) {
    uint64_t c0 = 0, c1 = 0;
    uint32_t c2 = 0;
    int k, i;

    muladd_fast(a->d[0], b->d[0]);
    extract_fast(l16[0]);
    for (k = 1; k < 14; k++) {
        int i_min = k > 7 ? k - 7 : 0;
        int i_max = k < 7 ? k : 7;
        for (i = i_min; i <= i_max; i++) {
            muladd(a->d[i], b->d[k - i]);
        }
        extract(l16[k]);
    }
    muladd_fast(a->d[7], b->d[7]);
    extract_fast(l16[14]);
    VERIFY_CHECK(c1 == 0);
    l16[15] = c0;
}

#undef sumadd
#undef sumadd_fast
#undef muladd
#undef muladd_fast
#undef extract
#undef extract_fast

static void secp384k1_scalar_mul(secp384k1_scalar *r, const secp384k1_scalar *a, const secp384k1_scalar *b) {
    uint64_t l[16];
    SECP384K1_SCALAR_VERIFY(a);
    SECP384K1_SCALAR_VERIFY(b);

    secp384k1_scalar_mul_1024(l, a, b);
    secp384k1_scalar_reduce_1024(r, l);

    SECP384K1_SCALAR_VERIFY(r);
}

static void secp384k1_scalar_split_256(secp384k1_scalar *r1, secp384k1_scalar *r2, const secp384k1_scalar *k) {
    SECP384K1_SCALAR_VERIFY(k);

    r1->d[0] = k->d[0];
    r1->d[1] = k->d[1];
    r1->d[2] = k->d[2];
    r1->d[3] = k->d[3];
    r1->d[4] = 0;
    r1->d[5] = 0;
    r1->d[6] = 0;
    r1->d[7] = 0;
    r2->d[0] = k->d[4];
    r2->d[1] = k->d[5];
    r2->d[2] = k->d[6];
    r2->d[3] = k->d[7];
    r2->d[4] = 0;
    r2->d[5] = 0;
    r2->d[6] = 0;
    r2->d[7] = 0;

    SECP384K1_SCALAR_VERIFY(r1);
    SECP384K1_SCALAR_VERIFY(r2);
}

SECP384K1_INLINE static int secp384k1_scalar_eq(const secp384k1_scalar *a, const secp384k1_scalar *b) {
    SECP384K1_SCALAR_VERIFY(a);
    SECP384K1_SCALAR_VERIFY(b);

    return ((a->d[0] ^ b->d[0]) | (a->d[1] ^ b->d[1]) | (a->d[2] ^ b->d[2]) | (a->d[3] ^ b->d[3]) |
            (a->d[4] ^ b->d[4]) | (a->d[5] ^ b->d[5]) | (a->d[6] ^ b->d[6]) | (a->d[7] ^ b->d[7])) == 0;
}

SECP384K1_INLINE static void secp384k1_scalar_mul_shift_var(secp384k1_scalar *r, const secp384k1_scalar *a, const secp384k1_scalar *b, unsigned int shift) {
    uint64_t l[16];
    unsigned int shiftlimbs;
    unsigned int shiftlow;
    unsigned int shifthigh;
    SECP384K1_SCALAR_VERIFY(a);
    SECP384K1_SCALAR_VERIFY(b);
    VERIFY_CHECK(shift >= 512);

    secp384k1_scalar_mul_1024(l, a, b);
    shiftlimbs = shift >> 6;
    shiftlow = shift & 0x3F;
    shifthigh = 64 - shiftlow;
    r->d[0] = shift < 1024 ? (l[0 + shiftlimbs] >> shiftlow | (shift < 960 && shiftlow ? (l[1 + shiftlimbs] << shifthigh) : 0)) : 0;
    r->d[1] = shift < 960  ? (l[1 + shiftlimbs] >> shiftlow | (shift < 896 && shiftlow ? (l[2 + shiftlimbs] << shifthigh) : 0)) : 0;
    r->d[2] = shift < 896  ? (l[2 + shiftlimbs] >> shiftlow | (shift < 832 && shiftlow ? (l[3 + shiftlimbs] << shifthigh) : 0)) : 0;
    r->d[3] = shift < 832  ? (l[3 + shiftlimbs] >> shiftlow | (shift < 768 && shiftlow ? (l[4 + shiftlimbs] << shifthigh) : 0)) : 0;
    r->d[4] = shift < 768  ? (l[4 + shiftlimbs] >> shiftlow | (shift < 704 && shiftlow ? (l[5 + shiftlimbs] << shifthigh) : 0)) : 0;
    r->d[5] = shift < 704  ? (l[5 + shiftlimbs] >> shiftlow | (shift < 640 && shiftlow ? (l[6 + shiftlimbs] << shifthigh) : 0)) : 0;
    r->d[6] = shift < 640  ? (l[6 + shiftlimbs] >> shiftlow | (shift < 576 && shiftlow ? (l[7 + shiftlimbs] << shifthigh) : 0)) : 0;
    r->d[7] = shift < 576  ? (l[7 + shiftlimbs] >> shiftlow) : 0;
    secp384k1_scalar_cadd_bit(r, 0, (l[(shift - 1) >> 6] >> ((shift - 1) & 0x3f)) & 1);

    SECP384K1_SCALAR_VERIFY(r);
}

static SECP384K1_INLINE void secp384k1_scalar_cmov(secp384k1_scalar *r, const secp384k1_scalar *a, int flag) {
    uint64_t mask0, mask1;
    volatile int vflag = flag;
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP384K1_SCALAR_VERIFY(a);
    SECP384K1_CHECKMEM_CHECK_VERIFY(r->d, sizeof(r->d));

    mask0 = vflag + ~((uint64_t)0);
    mask1 = ~mask0;
    r->d[0] = (r->d[0] & mask0) | (a->d[0] & mask1);
    r->d[1] = (r->d[1] & mask0) | (a->d[1] & mask1);
    r->d[2] = (r->d[2] & mask0) | (a->d[2] & mask1);
    r->d[3] = (r->d[3] & mask0) | (a->d[3] & mask1);
    r->d[4] = (r->d[4] & mask0) | (a->d[4] & mask1);
    r->d[5] = (r->d[5] & mask0) | (a->d[5] & mask1);
    r->d[6] = (r->d[6] & mask0) | (a->d[6] & mask1);
    r->d[7] = (r->d[7] & mask0) | (a->d[7] & mask1);

    SECP384K1_SCALAR_VERIFY(r);
}

static void secp384k1_scalar_from_signed62(secp384k1_scalar *r, const secp384k1_modinv64_signed62 *a) {
    const uint64_t a0 = a->v[0], a1 = a->v[1], a2 = a->v[2], a3 = a->v[3],
                   a4 = a->v[4], a5 = a->v[5], a6 = a->v[6], a7 = a->v[7], a8 = a->v[8];

    VERIFY_CHECK(a0 >> 62 == 0);
    VERIFY_CHECK(a1 >> 62 == 0);
    VERIFY_CHECK(a2 >> 62 == 0);
    VERIFY_CHECK(a3 >> 62 == 0);
    VERIFY_CHECK(a4 >> 62 == 0);
    VERIFY_CHECK(a5 >> 62 == 0);
    VERIFY_CHECK(a6 >> 62 == 0);
    VERIFY_CHECK(a7 >> 62 == 0);
    VERIFY_CHECK(a8 >> 16 == 0);

    r->d[0] = a0         | (a1 << 62);
    r->d[1] = (a1 >> 2)  | (a2 << 60);
    r->d[2] = (a2 >> 4)  | (a3 << 58);
    r->d[3] = (a3 >> 6)  | (a4 << 56);
    r->d[4] = (a4 >> 8)  | (a5 << 54);
    r->d[5] = (a5 >> 10) | (a6 << 52);
    r->d[6] = (a6 >> 12) | (a7 << 50);
    r->d[7] = (a7 >> 14) | (a8 << 48);

    SECP384K1_SCALAR_VERIFY(r);
}

static void secp384k1_scalar_to_signed62(secp384k1_modinv64_signed62 *r, const secp384k1_scalar *a) {
    const uint64_t M62 = UINT64_MAX >> 2;
    const uint64_t a0 = a->d[0], a1 = a->d[1], a2 = a->d[2], a3 = a->d[3],
                   a4 = a->d[4], a5 = a->d[5], a6 = a->d[6], a7 = a->d[7];
    SECP384K1_SCALAR_VERIFY(a);

    r->v[0] =  a0                       & M62;
    r->v[1] = ((a0 >> 62) | (a1 << 2))  & M62;
    r->v[2] = ((a1 >> 60) | (a2 << 4))  & M62;
    r->v[3] = ((a2 >> 58) | (a3 << 6))  & M62;
    r->v[4] = ((a3 >> 56) | (a4 << 8))  & M62;
    r->v[5] = ((a4 >> 54) | (a5 << 10)) & M62;
    r->v[6] = ((a5 >> 52) | (a6 << 12)) & M62;
    r->v[7] = ((a6 >> 50) | (a7 << 14)) & M62;
    r->v[8] =  a7 >> 48;
}

static const secp384k1_modinv64_modinfo secp384k1_const_modinfo_scalar = {
    {{(int64_t)0x3FE147DAF2637909ULL, (int64_t)0x1459D3DE75A126CFULL, (int64_t)0x11D4426113D4D103ULL,
      (int64_t)0x0579B5054D2762C8ULL, (int64_t)0x3FFFFFFFFFFFFE1BULL, (int64_t)0x3FFFFFFFFFFFFFFFULL,
      (int64_t)0x3FFFFFFFFFFFFFFFULL, (int64_t)0x3FFFFFFFFFFFFFFFULL, (int64_t)0x000000000000FFFFULL}},
    (uint64_t)0x2B14E5BA162DE539ULL
};

static void secp384k1_scalar_inverse(secp384k1_scalar *r, const secp384k1_scalar *x) {
    secp384k1_modinv64_signed62 s;
#ifdef VERIFY
    int zero_in = secp384k1_scalar_is_zero(x);
#endif
    SECP384K1_SCALAR_VERIFY(x);

    secp384k1_scalar_to_signed62(&s, x);
    secp384k1_modinv64(&s, &secp384k1_const_modinfo_scalar);
    secp384k1_scalar_from_signed62(r, &s);

    SECP384K1_SCALAR_VERIFY(r);
    VERIFY_CHECK(secp384k1_scalar_is_zero(r) == zero_in);
}

static void secp384k1_scalar_inverse_var(secp384k1_scalar *r, const secp384k1_scalar *x) {
    secp384k1_modinv64_signed62 s;
#ifdef VERIFY
    int zero_in = secp384k1_scalar_is_zero(x);
#endif
    SECP384K1_SCALAR_VERIFY(x);

    secp384k1_scalar_to_signed62(&s, x);
    secp384k1_modinv64_var(&s, &secp384k1_const_modinfo_scalar);
    secp384k1_scalar_from_signed62(r, &s);

    SECP384K1_SCALAR_VERIFY(r);
    VERIFY_CHECK(secp384k1_scalar_is_zero(r) == zero_in);
}

SECP384K1_INLINE static int secp384k1_scalar_is_even(const secp384k1_scalar *a) {
    SECP384K1_SCALAR_VERIFY(a);

    return !(a->d[0] & 1);
}

#endif /* SECP384K1_SCALAR_REPR_IMPL_H */

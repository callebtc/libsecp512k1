/***********************************************************************
 * Copyright (c) 2013, 2014 Pieter Wuille                              *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_FIELD_INNER10X52_IMPL_H
#define SECP384K1_FIELD_INNER10X52_IMPL_H

#include <stdint.h>

#include "int128.h"
#include "util.h"

#define VERIFY_BITS(x, n) VERIFY_CHECK(((x) >> (n)) == 0)
#define VERIFY_BITS_128(x, n) VERIFY_CHECK(secp384k1_u128_check_bits((x), (n)))

SECP384K1_FORCE_INLINE static void secp384k1_fe_mul_inner(uint64_t *r, const uint64_t *a, const uint64_t * SECP384K1_RESTRICT b) {
    secp384k1_uint128 c, d;
    uint64_t t8, t9, tx, u0;
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4],
             a5 = a[5], a6 = a[6], a7 = a[7], a8 = a[8], a9 = a[9];
    const uint64_t M = (uint64_t)0xFFFFFFFFFFFFFULL;
    const uint64_t C0 = (uint64_t)0x6E0E425ULL;
    const uint64_t R = C0 << 8; /* 2^(10*52) = 2^520 == 2^8 * C0 (mod p) */

    VERIFY_BITS(a[0], 56);
    VERIFY_BITS(a[1], 56);
    VERIFY_BITS(a[2], 56);
    VERIFY_BITS(a[3], 56);
    VERIFY_BITS(a[4], 56);
    VERIFY_BITS(a[5], 56);
    VERIFY_BITS(a[6], 56);
    VERIFY_BITS(a[7], 56);
    VERIFY_BITS(a[8], 56);
    VERIFY_BITS(a[9], 48);
    VERIFY_BITS(b[0], 56);
    VERIFY_BITS(b[1], 56);
    VERIFY_BITS(b[2], 56);
    VERIFY_BITS(b[3], 56);
    VERIFY_BITS(b[4], 56);
    VERIFY_BITS(b[5], 56);
    VERIFY_BITS(b[6], 56);
    VERIFY_BITS(b[7], 56);
    VERIFY_BITS(b[8], 56);
    VERIFY_BITS(b[9], 48);
    VERIFY_CHECK(r != b);
    VERIFY_CHECK(a != b);

    /* Limb 8 & p18 = a9*b9 */
    secp384k1_u128_mul(&d, a0, b[8]);
    secp384k1_u128_accum_mul(&d, a1, b[7]);
    secp384k1_u128_accum_mul(&d, a2, b[6]);
    secp384k1_u128_accum_mul(&d, a3, b[5]);
    secp384k1_u128_accum_mul(&d, a4, b[4]);
    secp384k1_u128_accum_mul(&d, a5, b[3]);
    secp384k1_u128_accum_mul(&d, a6, b[2]);
    secp384k1_u128_accum_mul(&d, a7, b[1]);
    secp384k1_u128_accum_mul(&d, a8, b[0]);
    VERIFY_BITS_128(&d, 116);
    secp384k1_u128_mul(&c, a9, b[9]);
    VERIFY_BITS_128(&c, 96);
    secp384k1_u128_accum_mul(&d, R, secp384k1_u128_to_u64(&c)); secp384k1_u128_rshift(&c, 64);
    VERIFY_BITS_128(&d, 116);
    VERIFY_BITS_128(&c, 32);
    t8 = secp384k1_u128_to_u64(&d) & M; secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS(t8, 52);
    VERIFY_BITS_128(&d, 64);

    /* Limb 9 & high part of p18 */
    secp384k1_u128_accum_mul(&d, a0, b[9]);
    secp384k1_u128_accum_mul(&d, a1, b[8]);
    secp384k1_u128_accum_mul(&d, a2, b[7]);
    secp384k1_u128_accum_mul(&d, a3, b[6]);
    secp384k1_u128_accum_mul(&d, a4, b[5]);
    secp384k1_u128_accum_mul(&d, a5, b[4]);
    secp384k1_u128_accum_mul(&d, a6, b[3]);
    secp384k1_u128_accum_mul(&d, a7, b[2]);
    secp384k1_u128_accum_mul(&d, a8, b[1]);
    secp384k1_u128_accum_mul(&d, a9, b[0]);
    VERIFY_BITS_128(&d, 116);
    secp384k1_u128_accum_mul(&d, R << 12, secp384k1_u128_to_u64(&c));
    VERIFY_BITS_128(&d, 116);
    t9 = secp384k1_u128_to_u64(&d) & M; secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS(t9, 52);
    VERIFY_BITS_128(&d, 64);
    tx = (t9 >> 44); t9 &= (M >> 8);
    VERIFY_BITS(tx, 8);
    VERIFY_BITS(t9, 44);

    /* Limb 0 & p10 */
    secp384k1_u128_mul(&c, a0, b[0]);
    VERIFY_BITS_128(&c, 112);
    secp384k1_u128_accum_mul(&d, a1, b[9]);
    secp384k1_u128_accum_mul(&d, a2, b[8]);
    secp384k1_u128_accum_mul(&d, a3, b[7]);
    secp384k1_u128_accum_mul(&d, a4, b[6]);
    secp384k1_u128_accum_mul(&d, a5, b[5]);
    secp384k1_u128_accum_mul(&d, a6, b[4]);
    secp384k1_u128_accum_mul(&d, a7, b[3]);
    secp384k1_u128_accum_mul(&d, a8, b[2]);
    secp384k1_u128_accum_mul(&d, a9, b[1]);
    VERIFY_BITS_128(&d, 115);
    u0 = secp384k1_u128_to_u64(&d) & M; secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS(u0, 52);
    VERIFY_BITS_128(&d, 63);
    u0 = (u0 << 8) | tx;
    VERIFY_BITS(u0, 60);
    secp384k1_u128_accum_mul(&c, u0, C0);
    VERIFY_BITS_128(&c, 113);
    r[0] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[0], 52);
    VERIFY_BITS_128(&c, 61);

    /* Limb 1 & p11 */
    secp384k1_u128_accum_mul(&c, a0, b[1]);
    secp384k1_u128_accum_mul(&c, a1, b[0]);
    VERIFY_BITS_128(&c, 113);
    secp384k1_u128_accum_mul(&d, a2, b[9]);
    secp384k1_u128_accum_mul(&d, a3, b[8]);
    secp384k1_u128_accum_mul(&d, a4, b[7]);
    secp384k1_u128_accum_mul(&d, a5, b[6]);
    secp384k1_u128_accum_mul(&d, a6, b[5]);
    secp384k1_u128_accum_mul(&d, a7, b[4]);
    secp384k1_u128_accum_mul(&d, a8, b[3]);
    secp384k1_u128_accum_mul(&d, a9, b[2]);
    VERIFY_BITS_128(&d, 115);
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d) & M, R); secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS_128(&c, 114);
    VERIFY_BITS_128(&d, 63);
    r[1] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[1], 52);
    VERIFY_BITS_128(&c, 62);

    /* Limb 2 & p12 */
    secp384k1_u128_accum_mul(&c, a0, b[2]);
    secp384k1_u128_accum_mul(&c, a1, b[1]);
    secp384k1_u128_accum_mul(&c, a2, b[0]);
    VERIFY_BITS_128(&c, 114);
    secp384k1_u128_accum_mul(&d, a3, b[9]);
    secp384k1_u128_accum_mul(&d, a4, b[8]);
    secp384k1_u128_accum_mul(&d, a5, b[7]);
    secp384k1_u128_accum_mul(&d, a6, b[6]);
    secp384k1_u128_accum_mul(&d, a7, b[5]);
    secp384k1_u128_accum_mul(&d, a8, b[4]);
    secp384k1_u128_accum_mul(&d, a9, b[3]);
    VERIFY_BITS_128(&d, 115);
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d) & M, R); secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS_128(&c, 114);
    VERIFY_BITS_128(&d, 63);
    r[2] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[2], 52);
    VERIFY_BITS_128(&c, 62);

    /* Limb 3 & p13 */
    secp384k1_u128_accum_mul(&c, a0, b[3]);
    secp384k1_u128_accum_mul(&c, a1, b[2]);
    secp384k1_u128_accum_mul(&c, a2, b[1]);
    secp384k1_u128_accum_mul(&c, a3, b[0]);
    VERIFY_BITS_128(&c, 114);
    secp384k1_u128_accum_mul(&d, a4, b[9]);
    secp384k1_u128_accum_mul(&d, a5, b[8]);
    secp384k1_u128_accum_mul(&d, a6, b[7]);
    secp384k1_u128_accum_mul(&d, a7, b[6]);
    secp384k1_u128_accum_mul(&d, a8, b[5]);
    secp384k1_u128_accum_mul(&d, a9, b[4]);
    VERIFY_BITS_128(&d, 115);
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d) & M, R); secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS_128(&c, 115);
    VERIFY_BITS_128(&d, 63);
    r[3] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[3], 52);
    VERIFY_BITS_128(&c, 63);

    /* Limb 4 & p14 */
    secp384k1_u128_accum_mul(&c, a0, b[4]);
    secp384k1_u128_accum_mul(&c, a1, b[3]);
    secp384k1_u128_accum_mul(&c, a2, b[2]);
    secp384k1_u128_accum_mul(&c, a3, b[1]);
    secp384k1_u128_accum_mul(&c, a4, b[0]);
    VERIFY_BITS_128(&c, 115);
    secp384k1_u128_accum_mul(&d, a5, b[9]);
    secp384k1_u128_accum_mul(&d, a6, b[8]);
    secp384k1_u128_accum_mul(&d, a7, b[7]);
    secp384k1_u128_accum_mul(&d, a8, b[6]);
    secp384k1_u128_accum_mul(&d, a9, b[5]);
    VERIFY_BITS_128(&d, 114);
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d) & M, R); secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS_128(&c, 115);
    VERIFY_BITS_128(&d, 62);
    r[4] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[4], 52);
    VERIFY_BITS_128(&c, 63);

    /* Limb 5 & p15 */
    secp384k1_u128_accum_mul(&c, a0, b[5]);
    secp384k1_u128_accum_mul(&c, a1, b[4]);
    secp384k1_u128_accum_mul(&c, a2, b[3]);
    secp384k1_u128_accum_mul(&c, a3, b[2]);
    secp384k1_u128_accum_mul(&c, a4, b[1]);
    secp384k1_u128_accum_mul(&c, a5, b[0]);
    VERIFY_BITS_128(&c, 115);
    secp384k1_u128_accum_mul(&d, a6, b[9]);
    secp384k1_u128_accum_mul(&d, a7, b[8]);
    secp384k1_u128_accum_mul(&d, a8, b[7]);
    secp384k1_u128_accum_mul(&d, a9, b[6]);
    VERIFY_BITS_128(&d, 114);
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d) & M, R); secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS_128(&c, 115);
    VERIFY_BITS_128(&d, 62);
    r[5] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[5], 52);
    VERIFY_BITS_128(&c, 63);

    /* Limb 6 & p16 */
    secp384k1_u128_accum_mul(&c, a0, b[6]);
    secp384k1_u128_accum_mul(&c, a1, b[5]);
    secp384k1_u128_accum_mul(&c, a2, b[4]);
    secp384k1_u128_accum_mul(&c, a3, b[3]);
    secp384k1_u128_accum_mul(&c, a4, b[2]);
    secp384k1_u128_accum_mul(&c, a5, b[1]);
    secp384k1_u128_accum_mul(&c, a6, b[0]);
    VERIFY_BITS_128(&c, 115);
    secp384k1_u128_accum_mul(&d, a7, b[9]);
    secp384k1_u128_accum_mul(&d, a8, b[8]);
    secp384k1_u128_accum_mul(&d, a9, b[7]);
    VERIFY_BITS_128(&d, 113);
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d) & M, R); secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS_128(&c, 115);
    VERIFY_BITS_128(&d, 61);
    r[6] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[6], 52);
    VERIFY_BITS_128(&c, 63);

    /* Limb 7 & p17 */
    secp384k1_u128_accum_mul(&c, a0, b[7]);
    secp384k1_u128_accum_mul(&c, a1, b[6]);
    secp384k1_u128_accum_mul(&c, a2, b[5]);
    secp384k1_u128_accum_mul(&c, a3, b[4]);
    secp384k1_u128_accum_mul(&c, a4, b[3]);
    secp384k1_u128_accum_mul(&c, a5, b[2]);
    secp384k1_u128_accum_mul(&c, a6, b[1]);
    secp384k1_u128_accum_mul(&c, a7, b[0]);
    VERIFY_BITS_128(&c, 115);
    secp384k1_u128_accum_mul(&d, a8, b[9]);
    secp384k1_u128_accum_mul(&d, a9, b[8]);
    VERIFY_BITS_128(&d, 105);
    secp384k1_u128_accum_mul(&c, R, secp384k1_u128_to_u64(&d)); secp384k1_u128_rshift(&d, 64);
    VERIFY_BITS_128(&c, 116);
    VERIFY_BITS_128(&d, 41);
    r[7] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[7], 52);
    VERIFY_BITS_128(&c, 64);

    /* Limbs 8 & 9 */
    secp384k1_u128_accum_mul(&c, R << 12, secp384k1_u128_to_u64(&d));
    secp384k1_u128_accum_u64(&c, t8);
    VERIFY_BITS_128(&c, 88);
    r[8] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[8], 52);
    VERIFY_BITS_128(&c, 36);
    r[9] = secp384k1_u128_to_u64(&c) + t9;
    VERIFY_BITS(r[9], 45);
}

SECP384K1_FORCE_INLINE static void secp384k1_fe_sqr_inner(uint64_t *r, const uint64_t *a) {
    secp384k1_uint128 c, d;
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4],
             a5 = a[5], a6 = a[6], a7 = a[7], a8 = a[8], a9 = a[9];
    uint64_t t8, t9, tx, u0;
    const uint64_t M = (uint64_t)0xFFFFFFFFFFFFFULL;
    const uint64_t C0 = (uint64_t)0x6E0E425ULL;
    const uint64_t R = C0 << 8;

    VERIFY_BITS(a[0], 56);
    VERIFY_BITS(a[1], 56);
    VERIFY_BITS(a[2], 56);
    VERIFY_BITS(a[3], 56);
    VERIFY_BITS(a[4], 56);
    VERIFY_BITS(a[5], 56);
    VERIFY_BITS(a[6], 56);
    VERIFY_BITS(a[7], 56);
    VERIFY_BITS(a[8], 56);
    VERIFY_BITS(a[9], 48);

    /* Limb 8 & p18 = a9*a9 */
    secp384k1_u128_mul(&d, a0 * 2, a8);
    secp384k1_u128_accum_mul(&d, a1 * 2, a7);
    secp384k1_u128_accum_mul(&d, a2 * 2, a6);
    secp384k1_u128_accum_mul(&d, a3 * 2, a5);
    secp384k1_u128_accum_mul(&d, a4, a4);
    VERIFY_BITS_128(&d, 116);
    secp384k1_u128_mul(&c, a9, a9);
    VERIFY_BITS_128(&c, 96);
    secp384k1_u128_accum_mul(&d, R, secp384k1_u128_to_u64(&c)); secp384k1_u128_rshift(&c, 64);
    VERIFY_BITS_128(&d, 116);
    VERIFY_BITS_128(&c, 32);
    t8 = secp384k1_u128_to_u64(&d) & M; secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS(t8, 52);
    VERIFY_BITS_128(&d, 64);

    /* Limb 9 & high part of p18 */
    a9 *= 2;
    secp384k1_u128_accum_mul(&d, a0, a9);
    secp384k1_u128_accum_mul(&d, a1 * 2, a8);
    secp384k1_u128_accum_mul(&d, a2 * 2, a7);
    secp384k1_u128_accum_mul(&d, a3 * 2, a6);
    secp384k1_u128_accum_mul(&d, a4 * 2, a5);
    VERIFY_BITS_128(&d, 116);
    secp384k1_u128_accum_mul(&d, R << 12, secp384k1_u128_to_u64(&c));
    VERIFY_BITS_128(&d, 116);
    t9 = secp384k1_u128_to_u64(&d) & M; secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS(t9, 52);
    VERIFY_BITS_128(&d, 64);
    tx = (t9 >> 44); t9 &= (M >> 8);
    VERIFY_BITS(tx, 8);
    VERIFY_BITS(t9, 44);

    /* Limb 0 & p10 */
    secp384k1_u128_mul(&c, a0, a0);
    VERIFY_BITS_128(&c, 112);
    secp384k1_u128_accum_mul(&d, a1, a9);
    secp384k1_u128_accum_mul(&d, a2 * 2, a8);
    secp384k1_u128_accum_mul(&d, a3 * 2, a7);
    secp384k1_u128_accum_mul(&d, a4 * 2, a6);
    secp384k1_u128_accum_mul(&d, a5, a5);
    VERIFY_BITS_128(&d, 115);
    u0 = secp384k1_u128_to_u64(&d) & M; secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS(u0, 52);
    VERIFY_BITS_128(&d, 63);
    u0 = (u0 << 8) | tx;
    VERIFY_BITS(u0, 60);
    secp384k1_u128_accum_mul(&c, u0, C0);
    VERIFY_BITS_128(&c, 113);
    r[0] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[0], 52);
    VERIFY_BITS_128(&c, 61);

    /* Limb 1 & p11 */
    a0 *= 2;
    secp384k1_u128_accum_mul(&c, a0, a1);
    VERIFY_BITS_128(&c, 113);
    secp384k1_u128_accum_mul(&d, a2, a9);
    secp384k1_u128_accum_mul(&d, a3 * 2, a8);
    secp384k1_u128_accum_mul(&d, a4 * 2, a7);
    secp384k1_u128_accum_mul(&d, a5 * 2, a6);
    VERIFY_BITS_128(&d, 115);
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d) & M, R); secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS_128(&c, 114);
    VERIFY_BITS_128(&d, 63);
    r[1] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[1], 52);
    VERIFY_BITS_128(&c, 62);

    /* Limb 2 & p12 */
    secp384k1_u128_accum_mul(&c, a0, a2);
    secp384k1_u128_accum_mul(&c, a1, a1);
    VERIFY_BITS_128(&c, 114);
    secp384k1_u128_accum_mul(&d, a3, a9);
    secp384k1_u128_accum_mul(&d, a4 * 2, a8);
    secp384k1_u128_accum_mul(&d, a5 * 2, a7);
    secp384k1_u128_accum_mul(&d, a6, a6);
    VERIFY_BITS_128(&d, 115);
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d) & M, R); secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS_128(&c, 114);
    VERIFY_BITS_128(&d, 63);
    r[2] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[2], 52);
    VERIFY_BITS_128(&c, 62);

    /* Limb 3 & p13 */
    a1 *= 2;
    secp384k1_u128_accum_mul(&c, a0, a3);
    secp384k1_u128_accum_mul(&c, a1, a2);
    VERIFY_BITS_128(&c, 114);
    secp384k1_u128_accum_mul(&d, a4, a9);
    secp384k1_u128_accum_mul(&d, a5 * 2, a8);
    secp384k1_u128_accum_mul(&d, a6 * 2, a7);
    VERIFY_BITS_128(&d, 115);
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d) & M, R); secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS_128(&c, 115);
    VERIFY_BITS_128(&d, 63);
    r[3] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[3], 52);
    VERIFY_BITS_128(&c, 63);

    /* Limb 4 & p14 */
    secp384k1_u128_accum_mul(&c, a0, a4);
    secp384k1_u128_accum_mul(&c, a1, a3);
    secp384k1_u128_accum_mul(&c, a2, a2);
    VERIFY_BITS_128(&c, 115);
    secp384k1_u128_accum_mul(&d, a5, a9);
    secp384k1_u128_accum_mul(&d, a6 * 2, a8);
    secp384k1_u128_accum_mul(&d, a7, a7);
    VERIFY_BITS_128(&d, 114);
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d) & M, R); secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS_128(&c, 115);
    VERIFY_BITS_128(&d, 62);
    r[4] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[4], 52);
    VERIFY_BITS_128(&c, 63);

    /* Limb 5 & p15 */
    a2 *= 2;
    secp384k1_u128_accum_mul(&c, a0, a5);
    secp384k1_u128_accum_mul(&c, a1, a4);
    secp384k1_u128_accum_mul(&c, a2, a3);
    VERIFY_BITS_128(&c, 115);
    secp384k1_u128_accum_mul(&d, a6, a9);
    secp384k1_u128_accum_mul(&d, a7 * 2, a8);
    VERIFY_BITS_128(&d, 114);
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d) & M, R); secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS_128(&c, 115);
    VERIFY_BITS_128(&d, 62);
    r[5] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[5], 52);
    VERIFY_BITS_128(&c, 63);

    /* Limb 6 & p16 */
    secp384k1_u128_accum_mul(&c, a0, a6);
    secp384k1_u128_accum_mul(&c, a1, a5);
    secp384k1_u128_accum_mul(&c, a2, a4);
    secp384k1_u128_accum_mul(&c, a3, a3);
    VERIFY_BITS_128(&c, 115);
    secp384k1_u128_accum_mul(&d, a7, a9);
    secp384k1_u128_accum_mul(&d, a8, a8);
    VERIFY_BITS_128(&d, 113);
    secp384k1_u128_accum_mul(&c, secp384k1_u128_to_u64(&d) & M, R); secp384k1_u128_rshift(&d, 52);
    VERIFY_BITS_128(&c, 115);
    VERIFY_BITS_128(&d, 61);
    r[6] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[6], 52);
    VERIFY_BITS_128(&c, 63);

    /* Limb 7 & p17 */
    a3 *= 2;
    secp384k1_u128_accum_mul(&c, a0, a7);
    secp384k1_u128_accum_mul(&c, a1, a6);
    secp384k1_u128_accum_mul(&c, a2, a5);
    secp384k1_u128_accum_mul(&c, a3, a4);
    VERIFY_BITS_128(&c, 115);
    secp384k1_u128_accum_mul(&d, a8, a9);
    VERIFY_BITS_128(&d, 105);
    secp384k1_u128_accum_mul(&c, R, secp384k1_u128_to_u64(&d)); secp384k1_u128_rshift(&d, 64);
    VERIFY_BITS_128(&c, 116);
    VERIFY_BITS_128(&d, 41);
    r[7] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[7], 52);
    VERIFY_BITS_128(&c, 64);

    /* Limbs 8 & 9 */
    secp384k1_u128_accum_mul(&c, R << 12, secp384k1_u128_to_u64(&d));
    secp384k1_u128_accum_u64(&c, t8);
    VERIFY_BITS_128(&c, 88);
    r[8] = secp384k1_u128_to_u64(&c) & M; secp384k1_u128_rshift(&c, 52);
    VERIFY_BITS(r[8], 52);
    VERIFY_BITS_128(&c, 36);
    r[9] = secp384k1_u128_to_u64(&c) + t9;
    VERIFY_BITS(r[9], 45);
}

#undef VERIFY_BITS
#undef VERIFY_BITS_128

#endif /* SECP384K1_FIELD_INNER10X52_IMPL_H */

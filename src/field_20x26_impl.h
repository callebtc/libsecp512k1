/***********************************************************************
 * Copyright (c) 2013, 2014 Pieter Wuille                              *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_FIELD_REPR_IMPL_H
#define SECP512K1_FIELD_REPR_IMPL_H

#include "checkmem.h"
#include "util.h"
#include "field.h"
#include "modinv32_impl.h"

/* p = 2^512 - 0x6E0E425:
 * limb 0 = 0x11F1BDB, limb 1 = 0x3FFFFFE, limbs 2..18 = 0x3FFFFFF, limb 19 = 0x003FFFF */

#ifdef VERIFY
static void secp512k1_fe_impl_verify(const secp512k1_fe *a) {
    const uint32_t *d = a->n;
    int m = a->normalized ? 1 : 2 * a->magnitude;
    int i;
    for (i = 0; i < 19; i++) {
        VERIFY_CHECK(d[i] <= 0x3FFFFFFUL * m);
    }
    VERIFY_CHECK(d[19] <= 0x003FFFFUL * m);
    if (a->normalized) {
        if (d[19] == 0x003FFFFUL) {
            uint32_t mid = d[18] & d[17] & d[16] & d[15] & d[14] & d[13] & d[12] & d[11] & d[10] &
                           d[9] & d[8] & d[7] & d[6] & d[5] & d[4] & d[3] & d[2];
            if (mid == 0x3FFFFFFUL) {
                VERIFY_CHECK(d[1] < 0x3FFFFFEUL || (d[1] == 0x3FFFFFEUL && d[0] < 0x11F1BDBUL));
            }
        }
    }
}
#endif

static void secp512k1_fe_impl_get_bounds(secp512k1_fe *r, int m) {
    int i;
    for (i = 0; i < 19; i++) {
        r->n[i] = 0x3FFFFFFUL * 2 * m;
    }
    r->n[19] = 0x003FFFFUL * 2 * m;
}

static void secp512k1_fe_impl_normalize(secp512k1_fe *r) {
    uint32_t t0 = r->n[0], t1 = r->n[1], t2 = r->n[2], t3 = r->n[3], t4 = r->n[4],
             t5 = r->n[5], t6 = r->n[6], t7 = r->n[7], t8 = r->n[8], t9 = r->n[9],
             t10 = r->n[10], t11 = r->n[11], t12 = r->n[12], t13 = r->n[13], t14 = r->n[14],
             t15 = r->n[15], t16 = r->n[16], t17 = r->n[17], t18 = r->n[18], t19 = r->n[19];
    uint32_t m;
    uint64_t acc;
    uint32_t x = t19 >> 18; t19 &= 0x003FFFFUL;

    acc = (uint64_t)t0 + (uint64_t)x * 0x6E0E425UL;
    t0 = (uint32_t)acc & 0x3FFFFFFUL;
    t1 += (uint32_t)(acc >> 26);
    t2 += (t1 >> 26); t1 &= 0x3FFFFFFUL;
    t3 += (t2 >> 26); t2 &= 0x3FFFFFFUL; m = t2;
    t4 += (t3 >> 26); t3 &= 0x3FFFFFFUL; m &= t3;
    t5 += (t4 >> 26); t4 &= 0x3FFFFFFUL; m &= t4;
    t6 += (t5 >> 26); t5 &= 0x3FFFFFFUL; m &= t5;
    t7 += (t6 >> 26); t6 &= 0x3FFFFFFUL; m &= t6;
    t8 += (t7 >> 26); t7 &= 0x3FFFFFFUL; m &= t7;
    t9 += (t8 >> 26); t8 &= 0x3FFFFFFUL; m &= t8;
    t10 += (t9 >> 26); t9 &= 0x3FFFFFFUL; m &= t9;
    t11 += (t10 >> 26); t10 &= 0x3FFFFFFUL; m &= t10;
    t12 += (t11 >> 26); t11 &= 0x3FFFFFFUL; m &= t11;
    t13 += (t12 >> 26); t12 &= 0x3FFFFFFUL; m &= t12;
    t14 += (t13 >> 26); t13 &= 0x3FFFFFFUL; m &= t13;
    t15 += (t14 >> 26); t14 &= 0x3FFFFFFUL; m &= t14;
    t16 += (t15 >> 26); t15 &= 0x3FFFFFFUL; m &= t15;
    t17 += (t16 >> 26); t16 &= 0x3FFFFFFUL; m &= t16;
    t18 += (t17 >> 26); t17 &= 0x3FFFFFFUL; m &= t17;
    t19 += (t18 >> 26); t18 &= 0x3FFFFFFUL; m &= t18;

    VERIFY_CHECK(t19 >> 19 == 0);

    x = (t19 >> 18) | ((t19 == 0x003FFFFUL) & (m == 0x3FFFFFFUL) &
                       ((t1 == 0x3FFFFFFUL) | ((t1 == 0x3FFFFFEUL) & (t0 >= 0x11F1BDBUL))));

    t0 += x * 0x6E0E425UL;
    t1 += (t0 >> 26); t0 &= 0x3FFFFFFUL;
    t2 += (t1 >> 26); t1 &= 0x3FFFFFFUL;
    t3 += (t2 >> 26); t2 &= 0x3FFFFFFUL;
    t4 += (t3 >> 26); t3 &= 0x3FFFFFFUL;
    t5 += (t4 >> 26); t4 &= 0x3FFFFFFUL;
    t6 += (t5 >> 26); t5 &= 0x3FFFFFFUL;
    t7 += (t6 >> 26); t6 &= 0x3FFFFFFUL;
    t8 += (t7 >> 26); t7 &= 0x3FFFFFFUL;
    t9 += (t8 >> 26); t8 &= 0x3FFFFFFUL;
    t10 += (t9 >> 26); t9 &= 0x3FFFFFFUL;
    t11 += (t10 >> 26); t10 &= 0x3FFFFFFUL;
    t12 += (t11 >> 26); t11 &= 0x3FFFFFFUL;
    t13 += (t12 >> 26); t12 &= 0x3FFFFFFUL;
    t14 += (t13 >> 26); t13 &= 0x3FFFFFFUL;
    t15 += (t14 >> 26); t14 &= 0x3FFFFFFUL;
    t16 += (t15 >> 26); t15 &= 0x3FFFFFFUL;
    t17 += (t16 >> 26); t16 &= 0x3FFFFFFUL;
    t18 += (t17 >> 26); t17 &= 0x3FFFFFFUL;
    t19 += (t18 >> 26); t18 &= 0x3FFFFFFUL;

    VERIFY_CHECK(t19 >> 18 == x);

    t19 &= 0x003FFFFUL;

    r->n[0] = t0; r->n[1] = t1; r->n[2] = t2; r->n[3] = t3; r->n[4] = t4;
    r->n[5] = t5; r->n[6] = t6; r->n[7] = t7; r->n[8] = t8; r->n[9] = t9;
    r->n[10] = t10; r->n[11] = t11; r->n[12] = t12; r->n[13] = t13; r->n[14] = t14;
    r->n[15] = t15; r->n[16] = t16; r->n[17] = t17; r->n[18] = t18; r->n[19] = t19;
}

static void secp512k1_fe_impl_normalize_weak(secp512k1_fe *r) {
    uint32_t t0 = r->n[0], t1 = r->n[1], t2 = r->n[2], t3 = r->n[3], t4 = r->n[4],
             t5 = r->n[5], t6 = r->n[6], t7 = r->n[7], t8 = r->n[8], t9 = r->n[9],
             t10 = r->n[10], t11 = r->n[11], t12 = r->n[12], t13 = r->n[13], t14 = r->n[14],
             t15 = r->n[15], t16 = r->n[16], t17 = r->n[17], t18 = r->n[18], t19 = r->n[19];
    uint64_t acc;
    uint32_t x = t19 >> 18; t19 &= 0x003FFFFUL;

    acc = (uint64_t)t0 + (uint64_t)x * 0x6E0E425UL;
    t0 = (uint32_t)acc & 0x3FFFFFFUL;
    t1 += (uint32_t)(acc >> 26);
    t2 += (t1 >> 26); t1 &= 0x3FFFFFFUL;
    t3 += (t2 >> 26); t2 &= 0x3FFFFFFUL;
    t4 += (t3 >> 26); t3 &= 0x3FFFFFFUL;
    t5 += (t4 >> 26); t4 &= 0x3FFFFFFUL;
    t6 += (t5 >> 26); t5 &= 0x3FFFFFFUL;
    t7 += (t6 >> 26); t6 &= 0x3FFFFFFUL;
    t8 += (t7 >> 26); t7 &= 0x3FFFFFFUL;
    t9 += (t8 >> 26); t8 &= 0x3FFFFFFUL;
    t10 += (t9 >> 26); t9 &= 0x3FFFFFFUL;
    t11 += (t10 >> 26); t10 &= 0x3FFFFFFUL;
    t12 += (t11 >> 26); t11 &= 0x3FFFFFFUL;
    t13 += (t12 >> 26); t12 &= 0x3FFFFFFUL;
    t14 += (t13 >> 26); t13 &= 0x3FFFFFFUL;
    t15 += (t14 >> 26); t14 &= 0x3FFFFFFUL;
    t16 += (t15 >> 26); t15 &= 0x3FFFFFFUL;
    t17 += (t16 >> 26); t16 &= 0x3FFFFFFUL;
    t18 += (t17 >> 26); t17 &= 0x3FFFFFFUL;
    t19 += (t18 >> 26); t18 &= 0x3FFFFFFUL;

    VERIFY_CHECK(t19 >> 19 == 0);

    r->n[0] = t0; r->n[1] = t1; r->n[2] = t2; r->n[3] = t3; r->n[4] = t4;
    r->n[5] = t5; r->n[6] = t6; r->n[7] = t7; r->n[8] = t8; r->n[9] = t9;
    r->n[10] = t10; r->n[11] = t11; r->n[12] = t12; r->n[13] = t13; r->n[14] = t14;
    r->n[15] = t15; r->n[16] = t16; r->n[17] = t17; r->n[18] = t18; r->n[19] = t19;
}

static void secp512k1_fe_impl_normalize_var(secp512k1_fe *r) {
    uint32_t t0 = r->n[0], t1 = r->n[1], t2 = r->n[2], t3 = r->n[3], t4 = r->n[4],
             t5 = r->n[5], t6 = r->n[6], t7 = r->n[7], t8 = r->n[8], t9 = r->n[9],
             t10 = r->n[10], t11 = r->n[11], t12 = r->n[12], t13 = r->n[13], t14 = r->n[14],
             t15 = r->n[15], t16 = r->n[16], t17 = r->n[17], t18 = r->n[18], t19 = r->n[19];
    uint32_t m;
    uint64_t acc;
    uint32_t x = t19 >> 18; t19 &= 0x003FFFFUL;

    acc = (uint64_t)t0 + (uint64_t)x * 0x6E0E425UL;
    t0 = (uint32_t)acc & 0x3FFFFFFUL;
    t1 += (uint32_t)(acc >> 26);
    t2 += (t1 >> 26); t1 &= 0x3FFFFFFUL;
    t3 += (t2 >> 26); t2 &= 0x3FFFFFFUL; m = t2;
    t4 += (t3 >> 26); t3 &= 0x3FFFFFFUL; m &= t3;
    t5 += (t4 >> 26); t4 &= 0x3FFFFFFUL; m &= t4;
    t6 += (t5 >> 26); t5 &= 0x3FFFFFFUL; m &= t5;
    t7 += (t6 >> 26); t6 &= 0x3FFFFFFUL; m &= t6;
    t8 += (t7 >> 26); t7 &= 0x3FFFFFFUL; m &= t7;
    t9 += (t8 >> 26); t8 &= 0x3FFFFFFUL; m &= t8;
    t10 += (t9 >> 26); t9 &= 0x3FFFFFFUL; m &= t9;
    t11 += (t10 >> 26); t10 &= 0x3FFFFFFUL; m &= t10;
    t12 += (t11 >> 26); t11 &= 0x3FFFFFFUL; m &= t11;
    t13 += (t12 >> 26); t12 &= 0x3FFFFFFUL; m &= t12;
    t14 += (t13 >> 26); t13 &= 0x3FFFFFFUL; m &= t13;
    t15 += (t14 >> 26); t14 &= 0x3FFFFFFUL; m &= t14;
    t16 += (t15 >> 26); t15 &= 0x3FFFFFFUL; m &= t15;
    t17 += (t16 >> 26); t16 &= 0x3FFFFFFUL; m &= t16;
    t18 += (t17 >> 26); t17 &= 0x3FFFFFFUL; m &= t17;
    t19 += (t18 >> 26); t18 &= 0x3FFFFFFUL; m &= t18;

    VERIFY_CHECK(t19 >> 19 == 0);

    x = (t19 >> 18) | ((t19 == 0x003FFFFUL) & (m == 0x3FFFFFFUL) &
                       ((t1 == 0x3FFFFFFUL) | ((t1 == 0x3FFFFFEUL) & (t0 >= 0x11F1BDBUL))));

    if (x) {
        t0 += 0x6E0E425UL;
        t1 += (t0 >> 26); t0 &= 0x3FFFFFFUL;
        t2 += (t1 >> 26); t1 &= 0x3FFFFFFUL;
        t3 += (t2 >> 26); t2 &= 0x3FFFFFFUL;
        t4 += (t3 >> 26); t3 &= 0x3FFFFFFUL;
        t5 += (t4 >> 26); t4 &= 0x3FFFFFFUL;
        t6 += (t5 >> 26); t5 &= 0x3FFFFFFUL;
        t7 += (t6 >> 26); t6 &= 0x3FFFFFFUL;
        t8 += (t7 >> 26); t7 &= 0x3FFFFFFUL;
        t9 += (t8 >> 26); t8 &= 0x3FFFFFFUL;
        t10 += (t9 >> 26); t9 &= 0x3FFFFFFUL;
        t11 += (t10 >> 26); t10 &= 0x3FFFFFFUL;
        t12 += (t11 >> 26); t11 &= 0x3FFFFFFUL;
        t13 += (t12 >> 26); t12 &= 0x3FFFFFFUL;
        t14 += (t13 >> 26); t13 &= 0x3FFFFFFUL;
        t15 += (t14 >> 26); t14 &= 0x3FFFFFFUL;
        t16 += (t15 >> 26); t15 &= 0x3FFFFFFUL;
        t17 += (t16 >> 26); t16 &= 0x3FFFFFFUL;
        t18 += (t17 >> 26); t17 &= 0x3FFFFFFUL;
        t19 += (t18 >> 26); t18 &= 0x3FFFFFFUL;

        VERIFY_CHECK(t19 >> 18 == x);

        t19 &= 0x003FFFFUL;
    }

    r->n[0] = t0; r->n[1] = t1; r->n[2] = t2; r->n[3] = t3; r->n[4] = t4;
    r->n[5] = t5; r->n[6] = t6; r->n[7] = t7; r->n[8] = t8; r->n[9] = t9;
    r->n[10] = t10; r->n[11] = t11; r->n[12] = t12; r->n[13] = t13; r->n[14] = t14;
    r->n[15] = t15; r->n[16] = t16; r->n[17] = t17; r->n[18] = t18; r->n[19] = t19;
}

static int secp512k1_fe_impl_normalizes_to_zero(const secp512k1_fe *r) {
    uint32_t t0 = r->n[0], t1 = r->n[1], t2 = r->n[2], t3 = r->n[3], t4 = r->n[4],
             t5 = r->n[5], t6 = r->n[6], t7 = r->n[7], t8 = r->n[8], t9 = r->n[9],
             t10 = r->n[10], t11 = r->n[11], t12 = r->n[12], t13 = r->n[13], t14 = r->n[14],
             t15 = r->n[15], t16 = r->n[16], t17 = r->n[17], t18 = r->n[18], t19 = r->n[19];
    uint32_t z0, z1;
    uint64_t acc;
    uint32_t x = t19 >> 18; t19 &= 0x003FFFFUL;

    acc = (uint64_t)t0 + (uint64_t)x * 0x6E0E425UL;
    t0 = (uint32_t)acc & 0x3FFFFFFUL; z0 = t0; z1 = t0 ^ 0x2E0E424UL;
    t1 += (uint32_t)(acc >> 26);
    t2 += (t1 >> 26); t1 &= 0x3FFFFFFUL; z0 |= t1; z1 &= t1 ^ 0x1UL;
    t3 += (t2 >> 26); t2 &= 0x3FFFFFFUL; z0 |= t2; z1 &= t2;
    t4 += (t3 >> 26); t3 &= 0x3FFFFFFUL; z0 |= t3; z1 &= t3;
    t5 += (t4 >> 26); t4 &= 0x3FFFFFFUL; z0 |= t4; z1 &= t4;
    t6 += (t5 >> 26); t5 &= 0x3FFFFFFUL; z0 |= t5; z1 &= t5;
    t7 += (t6 >> 26); t6 &= 0x3FFFFFFUL; z0 |= t6; z1 &= t6;
    t8 += (t7 >> 26); t7 &= 0x3FFFFFFUL; z0 |= t7; z1 &= t7;
    t9 += (t8 >> 26); t8 &= 0x3FFFFFFUL; z0 |= t8; z1 &= t8;
    t10 += (t9 >> 26); t9 &= 0x3FFFFFFUL; z0 |= t9; z1 &= t9;
    t11 += (t10 >> 26); t10 &= 0x3FFFFFFUL; z0 |= t10; z1 &= t10;
    t12 += (t11 >> 26); t11 &= 0x3FFFFFFUL; z0 |= t11; z1 &= t11;
    t13 += (t12 >> 26); t12 &= 0x3FFFFFFUL; z0 |= t12; z1 &= t12;
    t14 += (t13 >> 26); t13 &= 0x3FFFFFFUL; z0 |= t13; z1 &= t13;
    t15 += (t14 >> 26); t14 &= 0x3FFFFFFUL; z0 |= t14; z1 &= t14;
    t16 += (t15 >> 26); t15 &= 0x3FFFFFFUL; z0 |= t15; z1 &= t15;
    t17 += (t16 >> 26); t16 &= 0x3FFFFFFUL; z0 |= t16; z1 &= t16;
    t18 += (t17 >> 26); t17 &= 0x3FFFFFFUL; z0 |= t17; z1 &= t17;
    t19 += (t18 >> 26); t18 &= 0x3FFFFFFUL; z0 |= t18; z1 &= t18;
                                             z0 |= t19; z1 &= t19 ^ 0x3FC0000UL;

    VERIFY_CHECK(t19 >> 19 == 0);

    return (z0 == 0) | (z1 == 0x3FFFFFFUL);
}

static int secp512k1_fe_impl_normalizes_to_zero_var(const secp512k1_fe *r) {
    uint32_t t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11, t12, t13, t14, t15, t16, t17, t18, t19;
    uint32_t z0, z1;
    uint32_t x;
    uint64_t acc;

    t0 = r->n[0];
    t19 = r->n[19];

    x = t19 >> 18;
    acc = (uint64_t)t0 + (uint64_t)x * 0x6E0E425UL;

    z0 = (uint32_t)acc & 0x3FFFFFFUL;
    z1 = z0 ^ 0x2E0E424UL;

    if ((z0 != 0UL) & (z1 != 0x3FFFFFFUL)) {
        return 0;
    }

    t1 = r->n[1]; t2 = r->n[2]; t3 = r->n[3]; t4 = r->n[4];
    t5 = r->n[5]; t6 = r->n[6]; t7 = r->n[7]; t8 = r->n[8];
    t9 = r->n[9]; t10 = r->n[10]; t11 = r->n[11]; t12 = r->n[12];
    t13 = r->n[13]; t14 = r->n[14]; t15 = r->n[15]; t16 = r->n[16];
    t17 = r->n[17]; t18 = r->n[18];

    t19 &= 0x003FFFFUL;

    t1 += (uint32_t)(acc >> 26);
    t2 += (t1 >> 26); t1 &= 0x3FFFFFFUL; z0 |= t1; z1 &= t1 ^ 0x1UL;
    t3 += (t2 >> 26); t2 &= 0x3FFFFFFUL; z0 |= t2; z1 &= t2;
    t4 += (t3 >> 26); t3 &= 0x3FFFFFFUL; z0 |= t3; z1 &= t3;
    t5 += (t4 >> 26); t4 &= 0x3FFFFFFUL; z0 |= t4; z1 &= t4;
    t6 += (t5 >> 26); t5 &= 0x3FFFFFFUL; z0 |= t5; z1 &= t5;
    t7 += (t6 >> 26); t6 &= 0x3FFFFFFUL; z0 |= t6; z1 &= t6;
    t8 += (t7 >> 26); t7 &= 0x3FFFFFFUL; z0 |= t7; z1 &= t7;
    t9 += (t8 >> 26); t8 &= 0x3FFFFFFUL; z0 |= t8; z1 &= t8;
    t10 += (t9 >> 26); t9 &= 0x3FFFFFFUL; z0 |= t9; z1 &= t9;
    t11 += (t10 >> 26); t10 &= 0x3FFFFFFUL; z0 |= t10; z1 &= t10;
    t12 += (t11 >> 26); t11 &= 0x3FFFFFFUL; z0 |= t11; z1 &= t11;
    t13 += (t12 >> 26); t12 &= 0x3FFFFFFUL; z0 |= t12; z1 &= t12;
    t14 += (t13 >> 26); t13 &= 0x3FFFFFFUL; z0 |= t13; z1 &= t13;
    t15 += (t14 >> 26); t14 &= 0x3FFFFFFUL; z0 |= t14; z1 &= t14;
    t16 += (t15 >> 26); t15 &= 0x3FFFFFFUL; z0 |= t15; z1 &= t15;
    t17 += (t16 >> 26); t16 &= 0x3FFFFFFUL; z0 |= t16; z1 &= t16;
    t18 += (t17 >> 26); t17 &= 0x3FFFFFFUL; z0 |= t17; z1 &= t17;
    t19 += (t18 >> 26); t18 &= 0x3FFFFFFUL; z0 |= t18; z1 &= t18;
                                             z0 |= t19; z1 &= t19 ^ 0x3FC0000UL;

    VERIFY_CHECK(t19 >> 19 == 0);

    return (z0 == 0) | (z1 == 0x3FFFFFFUL);
}

SECP512K1_INLINE static void secp512k1_fe_impl_set_int_unchecked(secp512k1_fe *r, int a) {
    int i;
    r->n[0] = a;
    for (i = 1; i < 20; i++) {
        r->n[i] = 0;
    }
}

SECP512K1_INLINE static int secp512k1_fe_impl_is_zero(const secp512k1_fe *a) {
    const uint32_t *t = a->n;
    return (t[0] | t[1] | t[2] | t[3] | t[4] | t[5] | t[6] | t[7] | t[8] | t[9] |
            t[10] | t[11] | t[12] | t[13] | t[14] | t[15] | t[16] | t[17] | t[18] | t[19]) == 0;
}

SECP512K1_INLINE static int secp512k1_fe_impl_is_odd(const secp512k1_fe *a) {
    return a->n[0] & 1;
}

static int secp512k1_fe_impl_cmp_var(const secp512k1_fe *a, const secp512k1_fe *b) {
    int i;
    for (i = 19; i >= 0; i--) {
        if (a->n[i] > b->n[i]) {
            return 1;
        }
        if (a->n[i] < b->n[i]) {
            return -1;
        }
    }
    return 0;
}

static void secp512k1_fe_impl_set_b64_mod(secp512k1_fe *r, const unsigned char *a) {
    r->n[0]  = (uint32_t)a[63] | ((uint32_t)a[62] << 8) | ((uint32_t)a[61] << 16) | ((uint32_t)(a[60] & 0x3) << 24);
    r->n[1]  = (uint32_t)((a[60] >> 2) & 0x3f) | ((uint32_t)a[59] << 6) | ((uint32_t)a[58] << 14) | ((uint32_t)(a[57] & 0xf) << 22);
    r->n[2]  = (uint32_t)((a[57] >> 4) & 0xf) | ((uint32_t)a[56] << 4) | ((uint32_t)a[55] << 12) | ((uint32_t)(a[54] & 0x3f) << 20);
    r->n[3]  = (uint32_t)((a[54] >> 6) & 0x3) | ((uint32_t)a[53] << 2) | ((uint32_t)a[52] << 10) | ((uint32_t)a[51] << 18);

    r->n[4]  = (uint32_t)a[50] | ((uint32_t)a[49] << 8) | ((uint32_t)a[48] << 16) | ((uint32_t)(a[47] & 0x3) << 24);
    r->n[5]  = (uint32_t)((a[47] >> 2) & 0x3f) | ((uint32_t)a[46] << 6) | ((uint32_t)a[45] << 14) | ((uint32_t)(a[44] & 0xf) << 22);
    r->n[6]  = (uint32_t)((a[44] >> 4) & 0xf) | ((uint32_t)a[43] << 4) | ((uint32_t)a[42] << 12) | ((uint32_t)(a[41] & 0x3f) << 20);
    r->n[7]  = (uint32_t)((a[41] >> 6) & 0x3) | ((uint32_t)a[40] << 2) | ((uint32_t)a[39] << 10) | ((uint32_t)a[38] << 18);

    r->n[8]  = (uint32_t)a[37] | ((uint32_t)a[36] << 8) | ((uint32_t)a[35] << 16) | ((uint32_t)(a[34] & 0x3) << 24);
    r->n[9]  = (uint32_t)((a[34] >> 2) & 0x3f) | ((uint32_t)a[33] << 6) | ((uint32_t)a[32] << 14) | ((uint32_t)(a[31] & 0xf) << 22);
    r->n[10] = (uint32_t)((a[31] >> 4) & 0xf) | ((uint32_t)a[30] << 4) | ((uint32_t)a[29] << 12) | ((uint32_t)(a[28] & 0x3f) << 20);
    r->n[11] = (uint32_t)((a[28] >> 6) & 0x3) | ((uint32_t)a[27] << 2) | ((uint32_t)a[26] << 10) | ((uint32_t)a[25] << 18);

    r->n[12] = (uint32_t)a[24] | ((uint32_t)a[23] << 8) | ((uint32_t)a[22] << 16) | ((uint32_t)(a[21] & 0x3) << 24);
    r->n[13] = (uint32_t)((a[21] >> 2) & 0x3f) | ((uint32_t)a[20] << 6) | ((uint32_t)a[19] << 14) | ((uint32_t)(a[18] & 0xf) << 22);
    r->n[14] = (uint32_t)((a[18] >> 4) & 0xf) | ((uint32_t)a[17] << 4) | ((uint32_t)a[16] << 12) | ((uint32_t)(a[15] & 0x3f) << 20);
    r->n[15] = (uint32_t)((a[15] >> 6) & 0x3) | ((uint32_t)a[14] << 2) | ((uint32_t)a[13] << 10) | ((uint32_t)a[12] << 18);

    r->n[16] = (uint32_t)a[11] | ((uint32_t)a[10] << 8) | ((uint32_t)a[9] << 16) | ((uint32_t)(a[8] & 0x3) << 24);
    r->n[17] = (uint32_t)((a[8] >> 2) & 0x3f) | ((uint32_t)a[7] << 6) | ((uint32_t)a[6] << 14) | ((uint32_t)(a[5] & 0xf) << 22);
    r->n[18] = (uint32_t)((a[5] >> 4) & 0xf) | ((uint32_t)a[4] << 4) | ((uint32_t)a[3] << 12) | ((uint32_t)(a[2] & 0x3f) << 20);
    r->n[19] = (uint32_t)((a[2] >> 6) & 0x3) | ((uint32_t)a[1] << 2) | ((uint32_t)a[0] << 10);
}

static int secp512k1_fe_impl_set_b64_limit(secp512k1_fe *r, const unsigned char *a) {
    secp512k1_fe_impl_set_b64_mod(r, a);
    return !((r->n[19] == 0x003FFFFUL) &
             ((r->n[18] & r->n[17] & r->n[16] & r->n[15] & r->n[14] & r->n[13] & r->n[12] & r->n[11] & r->n[10] &
               r->n[9] & r->n[8] & r->n[7] & r->n[6] & r->n[5] & r->n[4] & r->n[3] & r->n[2]) == 0x3FFFFFFUL) &
             ((r->n[1] == 0x3FFFFFFUL) | ((r->n[1] == 0x3FFFFFEUL) & (r->n[0] >= 0x11F1BDBUL))));
}

static void secp512k1_fe_impl_get_b64(unsigned char *r, const secp512k1_fe *a) {
    secp512k1_write_be32(&r[0],  (a->n[19] << 14) | (a->n[18] >> 12));
    secp512k1_write_be32(&r[4],  (a->n[18] << 20) | (a->n[17] >> 6));
    secp512k1_write_be32(&r[8],  (a->n[17] << 26) | a->n[16]);
    secp512k1_write_be32(&r[12], (a->n[15] << 6)  | (a->n[14] >> 20));
    secp512k1_write_be32(&r[16], (a->n[14] << 12) | (a->n[13] >> 14));
    secp512k1_write_be32(&r[20], (a->n[13] << 18) | (a->n[12] >> 8));
    secp512k1_write_be32(&r[24], (a->n[12] << 24) | (a->n[11] >> 2));
    secp512k1_write_be32(&r[28], (a->n[11] << 30) | (a->n[10] << 4) | (a->n[9] >> 22));
    secp512k1_write_be32(&r[32], (a->n[9]  << 10) | (a->n[8]  >> 16));
    secp512k1_write_be32(&r[36], (a->n[8]  << 16) | (a->n[7]  >> 10));
    secp512k1_write_be32(&r[40], (a->n[7]  << 22) | (a->n[6]  >> 4));
    secp512k1_write_be32(&r[44], (a->n[6]  << 28) | (a->n[5]  << 2) | (a->n[4] >> 24));
    secp512k1_write_be32(&r[48], (a->n[4]  << 8)  | (a->n[3]  >> 18));
    secp512k1_write_be32(&r[52], (a->n[3]  << 14) | (a->n[2]  >> 12));
    secp512k1_write_be32(&r[56], (a->n[2]  << 20) | (a->n[1]  >> 6));
    secp512k1_write_be32(&r[60], (a->n[1]  << 26) | a->n[0]);
}

SECP512K1_INLINE static void secp512k1_fe_impl_negate_unchecked(secp512k1_fe *r, const secp512k1_fe *a, int m) {
    /* Represent 2 * (m + 1) * p borrowing b1 = (23 * m + 16) >> 4 from limb 1 into limb 0
     * so every limb minuend lies in [2 * m * M_i, 2 * (m + 1) * M_i] for all m in [0..31]. */
    const uint32_t b1 = (uint32_t)(23 * m + 16) >> 4;
    const uint32_t B0 = 0x11F1BDBUL * 2 * (uint32_t)(m + 1) + (b1 << 26);
    const uint32_t B1 = 0x3FFFFFEUL * 2 * (uint32_t)(m + 1) - b1;
    const uint32_t BM = 0x3FFFFFFUL * 2 * (uint32_t)(m + 1);
    const uint32_t BT = 0x003FFFFUL * 2 * (uint32_t)(m + 1);
    int i;

    VERIFY_CHECK(B0 >= 0x3FFFFFFUL * 2 * (uint32_t)m && B0 <= BM);
    VERIFY_CHECK(B1 >= 0x3FFFFFFUL * 2 * (uint32_t)m && B1 <= BM);

    r->n[0] = B0 - a->n[0];
    r->n[1] = B1 - a->n[1];
    for (i = 2; i < 19; i++) {
        r->n[i] = BM - a->n[i];
    }
    r->n[19] = BT - a->n[19];
}

SECP512K1_INLINE static void secp512k1_fe_impl_mul_int_unchecked(secp512k1_fe *r, int a) {
    int i;
    for (i = 0; i < 20; i++) {
        r->n[i] *= a;
    }
}

SECP512K1_INLINE static void secp512k1_fe_impl_add(secp512k1_fe *r, const secp512k1_fe *a) {
    int i;
    for (i = 0; i < 20; i++) {
        r->n[i] += a->n[i];
    }
}

SECP512K1_INLINE static void secp512k1_fe_impl_add_int(secp512k1_fe *r, int a) {
    r->n[0] += a;
}

#define VERIFY_BITS(x, n) VERIFY_CHECK(((x) >> (n)) == 0)

SECP512K1_INLINE static void secp512k1_fe_mul_inner(uint32_t *r, const uint32_t *a, const uint32_t * SECP512K1_RESTRICT b) {
    uint64_t c, d, hi;
    uint64_t u;
    uint32_t t19, t[18];
    const uint32_t M = 0x3FFFFFFUL;
    const uint32_t C0 = 0x6E0E425UL;
    const uint32_t R0 = 0x0E42500UL; /* (C0 << 8) & M */
    const uint32_t R1 = 0x1B8UL;     /* (C0 << 8) >> 26 */
    int i;

    for (i = 0; i < 19; i++) {
        VERIFY_BITS(a[i], 30);
        VERIFY_BITS(b[i], 30);
    }
    VERIFY_BITS(a[19], 22);
    VERIFY_BITS(b[19], 22);

    /* Column 19 (20 products, split at 12 to avoid uint64_t overflow at magnitude 8) */
    d  = (uint64_t)a[0] * b[19] + (uint64_t)a[1] * b[18] + (uint64_t)a[2] * b[17]
       + (uint64_t)a[3] * b[16] + (uint64_t)a[4] * b[15] + (uint64_t)a[5] * b[14]
       + (uint64_t)a[6] * b[13] + (uint64_t)a[7] * b[12] + (uint64_t)a[8] * b[11]
       + (uint64_t)a[9] * b[10] + (uint64_t)a[10] * b[9] + (uint64_t)a[11] * b[8];
    hi = d >> 26; d &= M;
    d += (uint64_t)a[12] * b[7] + (uint64_t)a[13] * b[6] + (uint64_t)a[14] * b[5]
       + (uint64_t)a[15] * b[4] + (uint64_t)a[16] * b[3] + (uint64_t)a[17] * b[2]
       + (uint64_t)a[18] * b[1] + (uint64_t)a[19] * b[0];
    t19 = (uint32_t)d & M; d = (d >> 26) + hi;

    /* Columns k = 0..17 & high columns 20..37 */
    c = (uint64_t)a[0] * b[0];
    d += (uint64_t)a[1] * b[19] + (uint64_t)a[2] * b[18] + (uint64_t)a[3] * b[17]
       + (uint64_t)a[4] * b[16] + (uint64_t)a[5] * b[15] + (uint64_t)a[6] * b[14]
       + (uint64_t)a[7] * b[13] + (uint64_t)a[8] * b[12] + (uint64_t)a[9] * b[11]
       + (uint64_t)a[10] * b[10] + (uint64_t)a[11] * b[9] + (uint64_t)a[12] * b[8];
    hi = d >> 26; d &= M;
    d += (uint64_t)a[13] * b[7] + (uint64_t)a[14] * b[6] + (uint64_t)a[15] * b[5]
       + (uint64_t)a[16] * b[4] + (uint64_t)a[17] * b[3] + (uint64_t)a[18] * b[2]
       + (uint64_t)a[19] * b[1];
    u = d & M; d = (d >> 26) + hi; c += u * R0;
    t[0] = (uint32_t)c & M; c = (c >> 26) + u * R1;

    for (i = 1; i < 18; i++) {
        int j, cnt = 0;
        hi = 0;
        for (j = i + 1; j < 20; j++) {
            if (cnt == 12) {
                hi += d >> 26;
                d &= M;
                cnt = 0;
            }
            d += (uint64_t)a[j] * b[20 + i - j];
            cnt++;
        }
        u = d & M; d = (d >> 26) + hi;

        hi = 0;
        cnt = 0;
        for (j = 0; j <= i; j++) {
            if (cnt == 12) {
                hi += c >> 26;
                c &= M;
                cnt = 0;
            }
            c += (uint64_t)a[j] * b[i - j];
            cnt++;
        }
        if (cnt == 12) {
            hi += c >> 26;
            c &= M;
        }
        c += u * R0;
        t[i] = (uint32_t)c & M;
        c = (c >> 26) + hi + u * R1;
    }

    /* Column 18 & column 38 = a[19]*b[19] */
    d += (uint64_t)a[19] * b[19];
    u = d & M; d >>= 26;

    c += (uint64_t)a[0] * b[18] + (uint64_t)a[1] * b[17] + (uint64_t)a[2] * b[16]
       + (uint64_t)a[3] * b[15] + (uint64_t)a[4] * b[14] + (uint64_t)a[5] * b[13]
       + (uint64_t)a[6] * b[12] + (uint64_t)a[7] * b[11] + (uint64_t)a[8] * b[10]
       + (uint64_t)a[9] * b[9]  + (uint64_t)a[10] * b[8] + (uint64_t)a[11] * b[7];
    hi = c >> 26; c &= M;
    c += (uint64_t)a[12] * b[6] + (uint64_t)a[13] * b[5] + (uint64_t)a[14] * b[4]
       + (uint64_t)a[15] * b[3] + (uint64_t)a[16] * b[2] + (uint64_t)a[17] * b[1]
       + (uint64_t)a[18] * b[0] + u * R0;

    for (i = 3; i < 18; i++) {
        r[i] = t[i];
    }

    r[18] = (uint32_t)c & M; c = (c >> 26) + hi + u * R1;
    VERIFY_BITS(c, 40);
    c += d * R0 + t19;
    VERIFY_BITS(c, 48);
    r[19] = (uint32_t)c & (M >> 8); c >>= 18; c += d * (R1 << 8);
    VERIFY_BITS(r[19], 18);
    VERIFY_BITS(c, 35);

    d = c * C0 + t[0];
    VERIFY_BITS(d, 62);
    r[0] = (uint32_t)d & M; d >>= 26;
    d += t[1];
    VERIFY_BITS(d, 36);
    r[1] = (uint32_t)d & M; d >>= 26;
    d += t[2];
    VERIFY_CHECK(d <= 0x40002F5ULL);
    r[2] = (uint32_t)d;
}

SECP512K1_INLINE static void secp512k1_fe_sqr_inner(uint32_t *r, const uint32_t *a) {
    secp512k1_fe_mul_inner(r, a, a);
}

#undef VERIFY_BITS

SECP512K1_INLINE static void secp512k1_fe_impl_mul(secp512k1_fe *r, const secp512k1_fe *a, const secp512k1_fe * SECP512K1_RESTRICT b) {
    secp512k1_fe_mul_inner(r->n, a->n, b->n);
}

SECP512K1_INLINE static void secp512k1_fe_impl_sqr(secp512k1_fe *r, const secp512k1_fe *a) {
    uint32_t tmp[20];
    int i;
    for (i = 0; i < 20; i++) {
        tmp[i] = a->n[i];
    }
    secp512k1_fe_mul_inner(r->n, a->n, tmp);
}

SECP512K1_INLINE static void secp512k1_fe_impl_cmov(secp512k1_fe *r, const secp512k1_fe *a, int flag) {
    uint32_t mask0, mask1;
    volatile int vflag = flag;
    int i;
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP512K1_CHECKMEM_CHECK_VERIFY(r->n, sizeof(r->n));
    mask0 = vflag + ~((uint32_t)0);
    mask1 = ~mask0;
    for (i = 0; i < 20; i++) {
        r->n[i] = (r->n[i] & mask0) | (a->n[i] & mask1);
    }
}

static SECP512K1_INLINE void secp512k1_fe_impl_half(secp512k1_fe *r) {
    uint32_t t[20];
    uint32_t one = (uint32_t)1;
    uint32_t mask;
    int i;

    for (i = 0; i < 20; i++) {
        t[i] = r->n[i];
    }
    mask = -(t[0] & one) >> 6;

    t[0] += 0x11F1BDBUL & mask;
    t[1] += 0x3FFFFFEUL & mask;
    for (i = 2; i < 19; i++) {
        t[i] += mask;
    }
    t[19] += mask >> 8;

    VERIFY_CHECK((t[0] & one) == 0);

    for (i = 0; i < 19; i++) {
        r->n[i] = (t[i] >> 1) + ((t[i + 1] & one) << 25);
    }
    r->n[19] = (t[19] >> 1);
}

static SECP512K1_INLINE void secp512k1_fe_storage_cmov(secp512k1_fe_storage *r, const secp512k1_fe_storage *a, int flag) {
    uint32_t mask0, mask1;
    volatile int vflag = flag;
    int i;
    VERIFY_CHECK(flag == 0 || flag == 1);
    SECP512K1_CHECKMEM_CHECK_VERIFY(r->n, sizeof(r->n));
    mask0 = vflag + ~((uint32_t)0);
    mask1 = ~mask0;
    for (i = 0; i < 16; i++) {
        r->n[i] = (r->n[i] & mask0) | (a->n[i] & mask1);
    }
}

static void secp512k1_fe_impl_to_storage(secp512k1_fe_storage *r, const secp512k1_fe *a) {
    r->n[0]  = a->n[0] | (a->n[1] << 26);
    r->n[1]  = (a->n[1] >> 6) | (a->n[2] << 20);
    r->n[2]  = (a->n[2] >> 12) | (a->n[3] << 14);
    r->n[3]  = (a->n[3] >> 18) | (a->n[4] << 8);
    r->n[4]  = (a->n[4] >> 24) | (a->n[5] << 2) | (a->n[6] << 28);
    r->n[5]  = (a->n[6] >> 4) | (a->n[7] << 22);
    r->n[6]  = (a->n[7] >> 10) | (a->n[8] << 16);
    r->n[7]  = (a->n[8] >> 16) | (a->n[9] << 10);
    r->n[8]  = (a->n[9] >> 22) | (a->n[10] << 4) | (a->n[11] << 30);
    r->n[9]  = (a->n[11] >> 2) | (a->n[12] << 24);
    r->n[10] = (a->n[12] >> 8) | (a->n[13] << 18);
    r->n[11] = (a->n[13] >> 14) | (a->n[14] << 12);
    r->n[12] = (a->n[14] >> 20) | (a->n[15] << 6);
    r->n[13] = a->n[16] | (a->n[17] << 26);
    r->n[14] = (a->n[17] >> 6) | (a->n[18] << 20);
    r->n[15] = (a->n[18] >> 12) | (a->n[19] << 14);
}

static SECP512K1_INLINE void secp512k1_fe_impl_from_storage(secp512k1_fe *r, const secp512k1_fe_storage *a) {
    r->n[0]  = a->n[0] & 0x3FFFFFFUL;
    r->n[1]  = (a->n[0] >> 26) | ((a->n[1] << 6) & 0x3FFFFFFUL);
    r->n[2]  = (a->n[1] >> 20) | ((a->n[2] << 12) & 0x3FFFFFFUL);
    r->n[3]  = (a->n[2] >> 14) | ((a->n[3] << 18) & 0x3FFFFFFUL);
    r->n[4]  = (a->n[3] >> 8) | ((a->n[4] << 24) & 0x3FFFFFFUL);
    r->n[5]  = (a->n[4] >> 2) & 0x3FFFFFFUL;
    r->n[6]  = (a->n[4] >> 28) | ((a->n[5] << 4) & 0x3FFFFFFUL);
    r->n[7]  = (a->n[5] >> 22) | ((a->n[6] << 10) & 0x3FFFFFFUL);
    r->n[8]  = (a->n[6] >> 16) | ((a->n[7] << 16) & 0x3FFFFFFUL);
    r->n[9]  = (a->n[7] >> 10) | ((a->n[8] << 22) & 0x3FFFFFFUL);
    r->n[10] = (a->n[8] >> 4) & 0x3FFFFFFUL;
    r->n[11] = (a->n[8] >> 30) | ((a->n[9] << 2) & 0x3FFFFFFUL);
    r->n[12] = (a->n[9] >> 24) | ((a->n[10] << 8) & 0x3FFFFFFUL);
    r->n[13] = (a->n[10] >> 18) | ((a->n[11] << 14) & 0x3FFFFFFUL);
    r->n[14] = (a->n[11] >> 12) | ((a->n[12] << 20) & 0x3FFFFFFUL);
    r->n[15] = a->n[12] >> 6;
    r->n[16] = a->n[13] & 0x3FFFFFFUL;
    r->n[17] = (a->n[13] >> 26) | ((a->n[14] << 6) & 0x3FFFFFFUL);
    r->n[18] = (a->n[14] >> 20) | ((a->n[15] << 12) & 0x3FFFFFFUL);
    r->n[19] = a->n[15] >> 14;
}

static void secp512k1_fe_from_signed30(secp512k1_fe *r, const secp512k1_modinv32_signed30 *a) {
    const uint32_t M26 = UINT32_MAX >> 6;
    const uint32_t a0 = a->v[0], a1 = a->v[1], a2 = a->v[2], a3 = a->v[3], a4 = a->v[4],
                   a5 = a->v[5], a6 = a->v[6], a7 = a->v[7], a8 = a->v[8], a9 = a->v[9],
                   a10 = a->v[10], a11 = a->v[11], a12 = a->v[12], a13 = a->v[13],
                   a14 = a->v[14], a15 = a->v[15], a16 = a->v[16], a17 = a->v[17];
    int i;

    for (i = 0; i < 17; i++) {
        VERIFY_CHECK(((uint32_t)a->v[i] >> 30) == 0);
    }
    VERIFY_CHECK((a17 >> 2) == 0);

    r->n[0]  =  a0                      & M26;
    r->n[1]  = (a0 >> 26 | a1 <<  4)    & M26;
    r->n[2]  = (a1 >> 22 | a2 <<  8)    & M26;
    r->n[3]  = (a2 >> 18 | a3 << 12)    & M26;
    r->n[4]  = (a3 >> 14 | a4 << 16)    & M26;
    r->n[5]  = (a4 >> 10 | a5 << 20)    & M26;
    r->n[6]  = (a5 >>  6 | a6 << 24)    & M26;
    r->n[7]  = (a6 >>  2)               & M26;
    r->n[8]  = (a6 >> 28 | a7 <<  2)    & M26;
    r->n[9]  = (a7 >> 24 | a8 <<  6)    & M26;
    r->n[10] = (a8 >> 20 | a9 << 10)    & M26;
    r->n[11] = (a9 >> 16 | a10 << 14)   & M26;
    r->n[12] = (a10 >> 12 | a11 << 18)  & M26;
    r->n[13] = (a11 >> 8 | a12 << 22)   & M26;
    r->n[14] = (a12 >> 4)               & M26;
    r->n[15] =  a13                     & M26;
    r->n[16] = (a13 >> 26 | a14 <<  4)  & M26;
    r->n[17] = (a14 >> 22 | a15 <<  8)  & M26;
    r->n[18] = (a15 >> 18 | a16 << 12)  & M26;
    r->n[19] = (a16 >> 14 | a17 << 16);
}

static void secp512k1_fe_to_signed30(secp512k1_modinv32_signed30 *r, const secp512k1_fe *a) {
    const uint32_t M30 = UINT32_MAX >> 2;
    const uint32_t a0 = a->n[0], a1 = a->n[1], a2 = a->n[2], a3 = a->n[3], a4 = a->n[4],
                   a5 = a->n[5], a6 = a->n[6], a7 = a->n[7], a8 = a->n[8], a9 = a->n[9],
                   a10 = a->n[10], a11 = a->n[11], a12 = a->n[12], a13 = a->n[13], a14 = a->n[14],
                   a15 = a->n[15], a16 = a->n[16], a17 = a->n[17], a18 = a->n[18], a19 = a->n[19];

    r->v[0]  = (a0        | a1 << 26)              & M30;
    r->v[1]  = (a1 >>  4  | a2 << 22)              & M30;
    r->v[2]  = (a2 >>  8  | a3 << 18)              & M30;
    r->v[3]  = (a3 >> 12  | a4 << 14)              & M30;
    r->v[4]  = (a4 >> 16  | a5 << 10)              & M30;
    r->v[5]  = (a5 >> 20  | a6 <<  6)              & M30;
    r->v[6]  = (a6 >> 24  | a7 <<  2 | a8 << 28)   & M30;
    r->v[7]  = (a8 >>  2  | a9 << 24)              & M30;
    r->v[8]  = (a9 >>  6  | a10 << 20)             & M30;
    r->v[9]  = (a10 >> 10 | a11 << 16)             & M30;
    r->v[10] = (a11 >> 14 | a12 << 12)             & M30;
    r->v[11] = (a12 >> 18 | a13 <<  8)             & M30;
    r->v[12] = (a13 >> 22 | a14 <<  4)             & M30;
    r->v[13] = (a15       | a16 << 26)             & M30;
    r->v[14] = (a16 >>  4 | a17 << 22)             & M30;
    r->v[15] = (a17 >>  8 | a18 << 18)             & M30;
    r->v[16] = (a18 >> 12 | a19 << 14)             & M30;
    r->v[17] = (a19 >> 16);
}

static const secp512k1_modinv32_modinfo secp512k1_const_modinfo_fe = {
    {{-0x6E0E425L, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4L}},
    0x0E9B6853UL
};

static void secp512k1_fe_impl_inv(secp512k1_fe *r, const secp512k1_fe *x) {
    secp512k1_fe tmp = *x;
    secp512k1_modinv32_signed30 s;

    secp512k1_fe_normalize(&tmp);
    secp512k1_fe_to_signed30(&s, &tmp);
    secp512k1_modinv32(&s, &secp512k1_const_modinfo_fe);
    secp512k1_fe_from_signed30(r, &s);
}

static void secp512k1_fe_impl_inv_var(secp512k1_fe *r, const secp512k1_fe *x) {
    secp512k1_fe tmp = *x;
    secp512k1_modinv32_signed30 s;

    secp512k1_fe_normalize_var(&tmp);
    secp512k1_fe_to_signed30(&s, &tmp);
    secp512k1_modinv32_var(&s, &secp512k1_const_modinfo_fe);
    secp512k1_fe_from_signed30(r, &s);
}

static int secp512k1_fe_impl_is_square_var(const secp512k1_fe *x) {
    secp512k1_fe tmp;
    secp512k1_modinv32_signed30 s;
    int jac, ret;

    tmp = *x;
    secp512k1_fe_normalize_var(&tmp);
    if (secp512k1_fe_is_zero(&tmp)) return 1;
    secp512k1_fe_to_signed30(&s, &tmp);
    jac = secp512k1_jacobi32_maybe_var(&s, &secp512k1_const_modinfo_fe);
    if (jac == 0) {
        secp512k1_fe dummy;
        ret = secp512k1_fe_sqrt(&dummy, &tmp);
    } else {
        ret = jac >= 0;
    }
    return ret;
}

#endif /* SECP512K1_FIELD_REPR_IMPL_H */

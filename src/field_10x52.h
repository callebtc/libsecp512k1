/***********************************************************************
 * Copyright (c) 2013, 2014 Pieter Wuille                              *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_FIELD_REPR_H
#define SECP512K1_FIELD_REPR_H

#include <stdint.h>

/** This field implementation represents the value as 10 uint64_t limbs in base
 *  2^52 (9 * 52 + 44 = 512 bits). */
typedef struct {
    /* A field element f represents the sum(i=0..9, f.n[i] << (i*52)) mod p,
     * where p is the field modulus, 2^512 - 115401765.
     *
     * Magnitude m requires:
     *     n[i] <= 2 * m * (2^52 - 1) for i=0..8
     *     n[9] <= 2 * m * (2^44 - 1)
     *
     * Normalized requires:
     *     n[i] <= (2^52 - 1) for i=0..8
     *     sum(i=0..9, n[i] << (i*52)) < p
     *     (together these imply n[9] <= 2^44 - 1)
     */
    uint64_t n[10];
    SECP512K1_FE_VERIFY_FIELDS
} secp512k1_fe;

/* Unpacks a 512-bit constant (16 uint32_t words) into 10 52-bit limbs. */
#define SECP512K1_FE_CONST_INNER(d15, d14, d13, d12, d11, d10, d9, d8, d7, d6, d5, d4, d3, d2, d1, d0) { \
    (uint64_t)(d0) | (((uint64_t)(d1) & 0xFFFFFUL) << 32), \
    ((uint64_t)(d1) >> 20) | (((uint64_t)(d2)) << 12) | (((uint64_t)(d3) & 0xFFUL) << 44), \
    ((uint64_t)(d3) >> 8) | (((uint64_t)(d4) & 0xFFFFFFFUL) << 24), \
    ((uint64_t)(d4) >> 28) | (((uint64_t)(d5)) << 4) | (((uint64_t)(d6) & 0xFFFFUL) << 36), \
    ((uint64_t)(d6) >> 16) | (((uint64_t)(d7)) << 16) | (((uint64_t)(d8) & 0xFUL) << 48), \
    ((uint64_t)(d8) >> 4) | (((uint64_t)(d9) & 0xFFFFFFUL) << 28), \
    ((uint64_t)(d9) >> 24) | (((uint64_t)(d10)) << 8) | (((uint64_t)(d11) & 0xFFFUL) << 40), \
    ((uint64_t)(d11) >> 12) | (((uint64_t)(d12)) << 20), \
    (uint64_t)(d13) | (((uint64_t)(d14) & 0xFFFFFUL) << 32), \
    ((uint64_t)(d14) >> 20) | (((uint64_t)(d15)) << 12) \
}

typedef struct {
    uint64_t n[8];
} secp512k1_fe_storage;

#define SECP512K1_FE_STORAGE_CONST(d15, d14, d13, d12, d11, d10, d9, d8, d7, d6, d5, d4, d3, d2, d1, d0) {{ \
    (uint64_t)(d0) | (((uint64_t)(d1)) << 32), \
    (uint64_t)(d2) | (((uint64_t)(d3)) << 32), \
    (uint64_t)(d4) | (((uint64_t)(d5)) << 32), \
    (uint64_t)(d6) | (((uint64_t)(d7)) << 32), \
    (uint64_t)(d8) | (((uint64_t)(d9)) << 32), \
    (uint64_t)(d10) | (((uint64_t)(d11)) << 32), \
    (uint64_t)(d12) | (((uint64_t)(d13)) << 32), \
    (uint64_t)(d14) | (((uint64_t)(d15)) << 32) \
}}

#define SECP512K1_FE_STORAGE_CONST_GET(d) \
    (uint32_t)((d).n[7] >> 32), (uint32_t)(d).n[7], \
    (uint32_t)((d).n[6] >> 32), (uint32_t)(d).n[6], \
    (uint32_t)((d).n[5] >> 32), (uint32_t)(d).n[5], \
    (uint32_t)((d).n[4] >> 32), (uint32_t)(d).n[4], \
    (uint32_t)((d).n[3] >> 32), (uint32_t)(d).n[3], \
    (uint32_t)((d).n[2] >> 32), (uint32_t)(d).n[2], \
    (uint32_t)((d).n[1] >> 32), (uint32_t)(d).n[1], \
    (uint32_t)((d).n[0] >> 32), (uint32_t)(d).n[0]

#endif /* SECP512K1_FIELD_REPR_H */

/***********************************************************************
 * Copyright (c) 2013, 2014 Pieter Wuille                              *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_FIELD_REPR_H
#define SECP512K1_FIELD_REPR_H

#include <stdint.h>

/** This field implementation represents the value as 20 uint32_t limbs in base
 *  2^26 (19 * 26 + 18 = 512 bits). */
typedef struct {
    /* A field element f represents the sum(i=0..19, f.n[i] << (i*26)) mod p,
     * where p is the field modulus, 2^512 - 115401765.
     *
     * Magnitude m requires:
     *     n[i] <= 2 * m * (2^26 - 1) for i=0..18
     *     n[19] <= 2 * m * (2^18 - 1)
     *
     * Normalized requires:
     *     n[i] <= (2^26 - 1) for i=0..18
     *     sum(i=0..19, n[i] << (i*26)) < p
     *     (together these imply n[19] <= 2^18 - 1)
     */
    uint32_t n[20];
    SECP512K1_FE_VERIFY_FIELDS
} secp512k1_fe;

/* Unpacks a 512-bit constant (16 uint32_t words) into 20 26-bit limbs. */
#define SECP512K1_FE_CONST_INNER(d15, d14, d13, d12, d11, d10, d9, d8, d7, d6, d5, d4, d3, d2, d1, d0) { \
    ((uint32_t)(d0)) & 0x3FFFFFFUL, \
    (((uint32_t)(d0)) >> 26) | (((uint32_t)(d1) & 0xFFFFFUL) << 6), \
    (((uint32_t)(d1)) >> 20) | (((uint32_t)(d2) & 0x3FFFUL) << 12), \
    (((uint32_t)(d2)) >> 14) | (((uint32_t)(d3) & 0xFFUL) << 18), \
    (((uint32_t)(d3)) >> 8) | (((uint32_t)(d4) & 0x3UL) << 24), \
    (((uint32_t)(d4)) >> 2) & 0x3FFFFFFUL, \
    (((uint32_t)(d4)) >> 28) | (((uint32_t)(d5) & 0x3FFFFFUL) << 4), \
    (((uint32_t)(d5)) >> 22) | (((uint32_t)(d6) & 0xFFFFUL) << 10), \
    (((uint32_t)(d6)) >> 16) | (((uint32_t)(d7) & 0x3FFUL) << 16), \
    (((uint32_t)(d7)) >> 10) | (((uint32_t)(d8) & 0xFUL) << 22), \
    (((uint32_t)(d8)) >> 4) & 0x3FFFFFFUL, \
    (((uint32_t)(d8)) >> 30) | (((uint32_t)(d9) & 0xFFFFFFUL) << 2), \
    (((uint32_t)(d9)) >> 24) | (((uint32_t)(d10) & 0x3FFFFUL) << 8), \
    (((uint32_t)(d10)) >> 18) | (((uint32_t)(d11) & 0xFFFUL) << 14), \
    (((uint32_t)(d11)) >> 12) | (((uint32_t)(d12) & 0x3FUL) << 20), \
    (((uint32_t)(d12)) >> 6), \
    ((uint32_t)(d13)) & 0x3FFFFFFUL, \
    (((uint32_t)(d13)) >> 26) | (((uint32_t)(d14) & 0xFFFFFUL) << 6), \
    (((uint32_t)(d14)) >> 20) | (((uint32_t)(d15) & 0x3FFFUL) << 12), \
    (((uint32_t)(d15)) >> 14) \
}

typedef struct {
    uint32_t n[16];
} secp512k1_fe_storage;

#define SECP512K1_FE_STORAGE_CONST(d15, d14, d13, d12, d11, d10, d9, d8, d7, d6, d5, d4, d3, d2, d1, d0) {{ \
    (d0), (d1), (d2), (d3), (d4), (d5), (d6), (d7), \
    (d8), (d9), (d10), (d11), (d12), (d13), (d14), (d15) \
}}

#define SECP512K1_FE_STORAGE_CONST_GET(d) \
    (d).n[15], (d).n[14], (d).n[13], (d).n[12], (d).n[11], (d).n[10], (d).n[9], (d).n[8], \
    (d).n[7], (d).n[6], (d).n[5], (d).n[4], (d).n[3], (d).n[2], (d).n[1], (d).n[0]

#endif /* SECP512K1_FIELD_REPR_H */

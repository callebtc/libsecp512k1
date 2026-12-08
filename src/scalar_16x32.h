/***********************************************************************
 * Copyright (c) 2014 Pieter Wuille                                    *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_SCALAR_REPR_H
#define SECP512K1_SCALAR_REPR_H

#include <stdint.h>

/** A scalar modulo the group order of the secp512k1 curve. */
typedef struct {
    uint32_t d[16];
} secp512k1_scalar;

#define SECP512K1_SCALAR_CONST(d15, d14, d13, d12, d11, d10, d9, d8, d7, d6, d5, d4, d3, d2, d1, d0) {{ \
    (d0), (d1), (d2), (d3), (d4), (d5), (d6), (d7), \
    (d8), (d9), (d10), (d11), (d12), (d13), (d14), (d15) \
}}

#endif /* SECP512K1_SCALAR_REPR_H */

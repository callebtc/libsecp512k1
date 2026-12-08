/***********************************************************************
 * Copyright (c) 2015 Andrew Poelstra                                  *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_ECMULT_CONST_H
#define SECP512K1_ECMULT_CONST_H

#include "scalar.h"
#include "group.h"

/**
 * Multiply: R = q*A (in constant-time for q)
 */
static void secp512k1_ecmult_const_gej(secp512k1_gej *r, const secp512k1_ge *a, const secp512k1_scalar *q);
static void secp512k1_ecmult_const_ge(secp512k1_ge *r, const secp512k1_ge *a, const secp512k1_scalar *q);

/**
 * Same as secp512k1_ecmult_const_gej, but takes in an x coordinate of the base point
 * only, specified as fraction n/d (numerator/denominator). Only the x coordinate of the result is
 * returned.
 *
 * If known_on_curve is 0, a verification is performed that n/d is a valid X
 * coordinate, and 0 is returned if not. Otherwise, 1 is returned.
 *
 * d being NULL is interpreted as d=1. If non-NULL, d must not be zero. q must not be zero.
 *
 * Constant time in the value of q, but not any other inputs.
 */
static int secp512k1_ecmult_const_xonly(
    secp512k1_fe *r,
    const secp512k1_fe *n,
    const secp512k1_fe *d,
    const secp512k1_scalar *q,
    int known_on_curve
);

#endif /* SECP512K1_ECMULT_CONST_H */

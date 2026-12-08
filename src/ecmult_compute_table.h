/*****************************************************************************************************
 * Copyright (c) 2013, 2014, 2017, 2021 Pieter Wuille, Andrew Poelstra, Jonas Nick, Russell O'Connor *
 * Distributed under the MIT software license, see the accompanying                                  *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.                              *
 *****************************************************************************************************/

#ifndef SECP512K1_ECMULT_COMPUTE_TABLE_H
#define SECP512K1_ECMULT_COMPUTE_TABLE_H

/* Construct table of all odd multiples of gen in range 1..(2**(window_g-1)-1). */
static void secp512k1_ecmult_compute_table(secp512k1_ge_storage* table, int window_g, const secp512k1_gej* gen);

/* Like secp512k1_ecmult_compute_table, but one for both gen and gen*2^256. */
static void secp512k1_ecmult_compute_two_tables(secp512k1_ge_storage* table, secp512k1_ge_storage* table_256, int window_g, const secp512k1_ge* gen);

#endif /* SECP512K1_ECMULT_COMPUTE_TABLE_H */

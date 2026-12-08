/*****************************************************************************************************
 * Copyright (c) 2013, 2014, 2017, 2021 Pieter Wuille, Andrew Poelstra, Jonas Nick, Russell O'Connor *
 * Distributed under the MIT software license, see the accompanying                                  *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.                              *
 *****************************************************************************************************/

#ifndef SECP512K1_ECMULT_COMPUTE_TABLE_IMPL_H
#define SECP512K1_ECMULT_COMPUTE_TABLE_IMPL_H

#include "ecmult_compute_table.h"
#include "group_impl.h"
#include "field_impl.h"
#include "ecmult.h"
#include "util.h"

static void secp512k1_ecmult_compute_table(secp512k1_ge_storage* table, int window_g, const secp512k1_gej* gen) {
    secp512k1_gej gj;
    secp512k1_ge ge, dgen;
    size_t j;

    gj = *gen;
    secp512k1_ge_set_gej_var(&ge, &gj);
    secp512k1_ge_to_storage(&table[0], &ge);

    secp512k1_gej_double_var(&gj, gen, NULL);
    secp512k1_ge_set_gej_var(&dgen, &gj);

    for (j = 1; j < ECMULT_TABLE_SIZE(window_g); ++j) {
        secp512k1_gej_set_ge(&gj, &ge);
        secp512k1_gej_add_ge_var(&gj, &gj, &dgen, NULL);
        secp512k1_ge_set_gej_var(&ge, &gj);
        secp512k1_ge_to_storage(&table[j], &ge);
    }
}

/* Like secp512k1_ecmult_compute_table, but one for both gen and gen*2^256. */
static void secp512k1_ecmult_compute_two_tables(secp512k1_ge_storage* table, secp512k1_ge_storage* table_256, int window_g, const secp512k1_ge* gen) {
    secp512k1_gej gj;
    int i;

    secp512k1_gej_set_ge(&gj, gen);
    secp512k1_ecmult_compute_table(table, window_g, &gj);
    for (i = 0; i < 256; ++i) {
        secp512k1_gej_double_var(&gj, &gj, NULL);
    }
    secp512k1_ecmult_compute_table(table_256, window_g, &gj);
}

#endif /* SECP512K1_ECMULT_COMPUTE_TABLE_IMPL_H */

/***********************************************************************
 * Copyright (c) 2013, 2014 Pieter Wuille                              *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_ECKEY_IMPL_H
#define SECP512K1_ECKEY_IMPL_H

#include "eckey.h"

#include "util.h"
#include "scalar.h"
#include "field.h"
#include "group.h"
#include "ecmult_gen.h"

static int secp512k1_eckey_seckey_tweak_add(secp512k1_scalar *key, const secp512k1_scalar *tweak) {
    secp512k1_scalar_add(key, key, tweak);
    return !secp512k1_scalar_is_zero(key);
}

static int secp512k1_eckey_pubkey_tweak_add(secp512k1_ge *key, const secp512k1_scalar *tweak) {
    secp512k1_gej pt;
    secp512k1_gej_set_ge(&pt, key);
    secp512k1_ecmult(&pt, &pt, &secp512k1_scalar_one, tweak);

    if (secp512k1_gej_is_infinity(&pt)) {
        return 0;
    }
    secp512k1_ge_set_gej(key, &pt);
    return 1;
}

static int secp512k1_eckey_seckey_tweak_mul(secp512k1_scalar *key, const secp512k1_scalar *tweak) {
    int ret;
    ret = !secp512k1_scalar_is_zero(tweak);

    secp512k1_scalar_mul(key, key, tweak);
    return ret;
}

static int secp512k1_eckey_pubkey_tweak_mul(secp512k1_ge *key, const secp512k1_scalar *tweak) {
    secp512k1_gej pt;
    if (secp512k1_scalar_is_zero(tweak)) {
        return 0;
    }

    secp512k1_gej_set_ge(&pt, key);
    secp512k1_ecmult(&pt, &pt, tweak, NULL);
    secp512k1_ge_set_gej(key, &pt);
    return 1;
}

#endif /* SECP512K1_ECKEY_IMPL_H */

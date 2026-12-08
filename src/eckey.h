/***********************************************************************
 * Copyright (c) 2013, 2014 Pieter Wuille                              *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_ECKEY_H
#define SECP512K1_ECKEY_H

#include <stddef.h>

#include "group.h"
#include "scalar.h"
#include "ecmult.h"
#include "ecmult_gen.h"

static int secp512k1_eckey_seckey_tweak_add(secp512k1_scalar *key, const secp512k1_scalar *tweak);
static int secp512k1_eckey_pubkey_tweak_add(secp512k1_ge *key, const secp512k1_scalar *tweak);
static int secp512k1_eckey_seckey_tweak_mul(secp512k1_scalar *key, const secp512k1_scalar *tweak);
static int secp512k1_eckey_pubkey_tweak_mul(secp512k1_ge *key, const secp512k1_scalar *tweak);

#endif /* SECP512K1_ECKEY_H */

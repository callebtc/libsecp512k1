/***********************************************************************
 * Copyright (c) 2013, 2014 Pieter Wuille                              *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_ECDSA_H
#define SECP512K1_ECDSA_H

#include <stddef.h>

#include "scalar.h"
#include "group.h"
#include "ecmult.h"

static int secp512k1_ecdsa_sig_parse(secp512k1_scalar *r, secp512k1_scalar *s, const unsigned char *sig, size_t size);
static int secp512k1_ecdsa_sig_serialize(unsigned char *sig, size_t *size, const secp512k1_scalar *r, const secp512k1_scalar *s);
static int secp512k1_ecdsa_sig_verify(const secp512k1_scalar* r, const secp512k1_scalar* s, const secp512k1_ge *pubkey, const secp512k1_scalar *message);
static int secp512k1_ecdsa_sig_sign(const secp512k1_ecmult_gen_context *ecmult_gen_ctx, secp512k1_scalar *r, secp512k1_scalar *s, const secp512k1_scalar *seckey, const secp512k1_scalar *message, const secp512k1_scalar *nonce, int *recid);

#endif /* SECP512K1_ECDSA_H */

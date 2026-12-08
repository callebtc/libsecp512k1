/***********************************************************************
 * Copyright (c) 2015 Andrew Poelstra                                  *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_MODULE_ECDH_MAIN_H
#define SECP512K1_MODULE_ECDH_MAIN_H

#include "../../../include/secp512k1_ecdh.h"
#include "../../ecmult_const_impl.h"

static int ecdh_hash_function_sha512_impl(const secp512k1_hash_ctx *hash_ctx, unsigned char *output, const unsigned char *x64, const unsigned char *y64, void *data) {
    unsigned char version = (y64[63] & 0x01) | 0x02;
    secp512k1_sha512 sha;
    (void)data;

    secp512k1_sha512_initialize(&sha);
    secp512k1_sha512_write(hash_ctx, &sha, &version, 1);
    secp512k1_sha512_write(hash_ctx, &sha, x64, 64);
    secp512k1_sha512_finalize(hash_ctx, &sha, output);
    secp512k1_sha512_clear(&sha);

    return 1;
}

static int ecdh_hash_function_sha512(unsigned char *output, const unsigned char *x64, const unsigned char *y64, void *data) {
    return ecdh_hash_function_sha512_impl(&secp512k1_context_static->hash_ctx, output, x64, y64, data);
}

const secp512k1_ecdh_hash_function secp512k1_ecdh_hash_function_sha512 = ecdh_hash_function_sha512;
const secp512k1_ecdh_hash_function secp512k1_ecdh_hash_function_default = ecdh_hash_function_sha512;

int secp512k1_ecdh(const secp512k1_context* ctx, unsigned char *output, const secp512k1_pubkey *point, const unsigned char *scalar, secp512k1_ecdh_hash_function hashfp, void *data) {
    int ret = 0;
    int is_sec_valid;
    secp512k1_ge pt;
    secp512k1_scalar s;
    unsigned char x[64];
    unsigned char y[64];

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output != NULL);
    ARG_CHECK(point != NULL);
    ARG_CHECK(scalar != NULL);

    secp512k1_pubkey_load(ctx, &pt, point);
    is_sec_valid = secp512k1_scalar_set_b64_seckey(&s, scalar);
    secp512k1_scalar_cmov(&s, &secp512k1_scalar_one, !is_sec_valid);

    secp512k1_ecmult_const_ge(&pt, &pt, &s);

    /* Compute a hash of the point */
    secp512k1_fe_normalize(&pt.x);
    secp512k1_fe_normalize(&pt.y);
    secp512k1_fe_get_b64(x, &pt.x);
    secp512k1_fe_get_b64(y, &pt.y);

    if (hashfp == NULL || hashfp == secp512k1_ecdh_hash_function_sha512) {
        /* Use ctx-aware function by default */
        ret = ecdh_hash_function_sha512_impl(&ctx->hash_ctx, output, x, y, data);
    } else {
        ret = hashfp(output, x, y, data);
    }

    secp512k1_memclear_explicit(x, sizeof(x));
    secp512k1_memclear_explicit(y, sizeof(y));
    secp512k1_scalar_clear(&s);
    secp512k1_ge_clear(&pt);

    return (!!ret) & is_sec_valid;
}

#endif /* SECP512K1_MODULE_ECDH_MAIN_H */

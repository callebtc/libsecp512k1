/***********************************************************************
 * Copyright (c) 2013-2015 Pieter Wuille                               *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_MODULE_RECOVERY_MAIN_H
#define SECP384K1_MODULE_RECOVERY_MAIN_H

#include "../../../include/secp384k1_recovery.h"

static void secp384k1_ecdsa_recoverable_signature_load(const secp384k1_context* ctx, secp384k1_scalar* r, secp384k1_scalar* s, int* recid, const secp384k1_ecdsa_recoverable_signature* sig) {
    (void)ctx;
    if (sizeof(secp384k1_scalar) == 64) {
        /* When the secp384k1_scalar type is exactly 64 byte, use its
         * representation inside secp384k1_ecdsa_signature, as conversion is very fast.
         * Note that secp384k1_ecdsa_signature_save must use the same representation. */
        memcpy(r, &sig->data[0], 64);
        memcpy(s, &sig->data[64], 64);
    } else {
        secp384k1_scalar_set_b64(r, &sig->data[0], NULL);
        secp384k1_scalar_set_b64(s, &sig->data[64], NULL);
    }
    *recid = sig->data[128];
}

static void secp384k1_ecdsa_recoverable_signature_save(secp384k1_ecdsa_recoverable_signature* sig, const secp384k1_scalar* r, const secp384k1_scalar* s, int recid) {
    if (sizeof(secp384k1_scalar) == 64) {
        memcpy(&sig->data[0], r, 64);
        memcpy(&sig->data[64], s, 64);
    } else {
        secp384k1_scalar_get_b64(&sig->data[0], r);
        secp384k1_scalar_get_b64(&sig->data[64], s);
    }
    sig->data[128] = recid;
}

int secp384k1_ecdsa_recoverable_signature_parse_compact(const secp384k1_context* ctx, secp384k1_ecdsa_recoverable_signature* sig, const unsigned char *input128, int recid) {
    secp384k1_scalar r, s;
    int ret = 1;
    int overflow = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(input128 != NULL);
    ARG_CHECK(recid >= 0 && recid <= 3);

    secp384k1_scalar_set_b64(&r, &input128[0], &overflow);
    ret &= !overflow;
    secp384k1_scalar_set_b64(&s, &input128[64], &overflow);
    ret &= !overflow;
    if (ret) {
        secp384k1_ecdsa_recoverable_signature_save(sig, &r, &s, recid);
    } else {
        memset(sig, 0, sizeof(*sig));
    }
    return ret;
}

int secp384k1_ecdsa_recoverable_signature_serialize_compact(const secp384k1_context* ctx, unsigned char *output128, int *recid, const secp384k1_ecdsa_recoverable_signature* sig) {
    secp384k1_scalar r, s;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output128 != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(recid != NULL);

    secp384k1_ecdsa_recoverable_signature_load(ctx, &r, &s, recid, sig);
    secp384k1_scalar_get_b64(&output128[0], &r);
    secp384k1_scalar_get_b64(&output128[64], &s);
    return 1;
}

int secp384k1_ecdsa_recoverable_signature_convert(const secp384k1_context* ctx, secp384k1_ecdsa_signature* sig, const secp384k1_ecdsa_recoverable_signature* sigin) {
    secp384k1_scalar r, s;
    int recid;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(sigin != NULL);

    secp384k1_ecdsa_recoverable_signature_load(ctx, &r, &s, &recid, sigin);
    secp384k1_ecdsa_signature_save(sig, &r, &s);
    return 1;
}

static int secp384k1_ecdsa_sig_recover(const secp384k1_scalar *sigr, const secp384k1_scalar* sigs, secp384k1_ge *pubkey, const secp384k1_scalar *message, int recid) {
    unsigned char brx[64];
    secp384k1_fe fx;
    secp384k1_ge x;
    secp384k1_gej xj;
    secp384k1_scalar rn, u1, u2;
    secp384k1_gej qj;
    int r;

    if (secp384k1_scalar_is_zero(sigr) || secp384k1_scalar_is_zero(sigs)) {
        return 0;
    }

    secp384k1_scalar_get_b64(brx, sigr);
    r = secp384k1_fe_set_b64_limit(&fx, brx);
    (void)r;
    VERIFY_CHECK(r); /* brx comes from a scalar, so is less than the order; certainly less than p */
    if (recid & 2) {
        if (secp384k1_fe_cmp_var(&fx, &secp384k1_ecdsa_const_p_minus_order) >= 0) {
            return 0;
        }
        secp384k1_fe_add(&fx, &secp384k1_ecdsa_const_order_as_fe);
    }
    if (!secp384k1_ge_set_xo_var(&x, &fx, recid & 1)) {
        return 0;
    }
    secp384k1_gej_set_ge(&xj, &x);
    secp384k1_scalar_inverse_var(&rn, sigr);
    secp384k1_scalar_mul(&u1, &rn, message);
    secp384k1_scalar_negate(&u1, &u1);
    secp384k1_scalar_mul(&u2, &rn, sigs);
    secp384k1_ecmult(&qj, &xj, &u2, &u1);
    secp384k1_ge_set_gej_var(pubkey, &qj);
    return !secp384k1_gej_is_infinity(&qj);
}

int secp384k1_ecdsa_sign_recoverable(const secp384k1_context* ctx, secp384k1_ecdsa_recoverable_signature *signature, const unsigned char *msghash64, const unsigned char *seckey, secp384k1_nonce_function noncefp, const void* noncedata) {
    secp384k1_scalar r, s;
    int ret, recid;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp384k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(msghash64 != NULL);
    ARG_CHECK(signature != NULL);
    ARG_CHECK(seckey != NULL);

    ret = secp384k1_ecdsa_sign_inner(ctx, &r, &s, &recid, msghash64, seckey, noncefp, noncedata);
    secp384k1_ecdsa_recoverable_signature_save(signature, &r, &s, recid);
    return ret;
}

int secp384k1_ecdsa_recover(const secp384k1_context* ctx, secp384k1_pubkey *pubkey, const secp384k1_ecdsa_recoverable_signature *signature, const unsigned char *msghash64) {
    secp384k1_ge q;
    secp384k1_scalar r, s;
    secp384k1_scalar m;
    int recid;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(msghash64 != NULL);
    ARG_CHECK(signature != NULL);
    ARG_CHECK(pubkey != NULL);

    secp384k1_ecdsa_recoverable_signature_load(ctx, &r, &s, &recid, signature);
    VERIFY_CHECK(recid >= 0 && recid < 4);  /* should have been caught in parse_compact */
    secp384k1_scalar_set_b64(&m, msghash64, NULL);
    if (secp384k1_ecdsa_sig_recover(&r, &s, &q, &m, recid)) {
        secp384k1_pubkey_save(pubkey, &q);
        return 1;
    } else {
        memset(pubkey, 0, sizeof(*pubkey));
        return 0;
    }
}

#endif /* SECP384K1_MODULE_RECOVERY_MAIN_H */

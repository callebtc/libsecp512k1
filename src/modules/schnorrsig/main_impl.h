/***********************************************************************
 * Copyright (c) 2018-2020 Andrew Poelstra, Jonas Nick                 *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_MODULE_SCHNORRSIG_MAIN_H
#define SECP512K1_MODULE_SCHNORRSIG_MAIN_H

#include "../../../include/secp512k1.h"
#include "../../../include/secp512k1_schnorrsig.h"
#include "../../hash.h"

/* Initializes SHA512 with fixed midstate for 128-byte block SHA512("BIP0340-512/nonce")||SHA512("BIP0340-512/nonce"). */
static void secp512k1_nonce_function_bip340_sha512_tagged(secp512k1_sha512 *sha) {
    static const uint64_t midstate[8] = {
        (uint64_t)0x3d8b85cc18e2a2a9ULL, (uint64_t)0xaecb1943fc5e4050ULL,
        (uint64_t)0xda08c95d965aa0feULL, (uint64_t)0x59c6cdfaeb36faccULL,
        (uint64_t)0x9a9f39caa58bc21aULL, (uint64_t)0x1f57bbcfef5c7e4eULL,
        (uint64_t)0x403bc3b45d3cd814ULL, (uint64_t)0x7fa05943d318303dULL
    };
    secp512k1_sha512_initialize_midstate(sha, 128, midstate);
}

/* Initializes SHA512 with fixed midstate for 128-byte block SHA512("BIP0340-512/aux")||SHA512("BIP0340-512/aux"). */
static void secp512k1_nonce_function_bip340_sha512_tagged_aux(secp512k1_sha512 *sha) {
    static const uint64_t midstate[8] = {
        (uint64_t)0x1dfb509d87c06933ULL, (uint64_t)0xf4969c88411c86bdULL,
        (uint64_t)0x616b3cd5b10b57e8ULL, (uint64_t)0x3163b1a7ff0c776bULL,
        (uint64_t)0x3f59e7a5f402333fULL, (uint64_t)0x72567eb820e7c3a0ULL,
        (uint64_t)0xf51c4b61b0294a7cULL, (uint64_t)0x695c54f448854f46ULL
    };
    secp512k1_sha512_initialize_midstate(sha, 128, midstate);
}

/* algo argument for nonce_function_bip340 ("BIP0340-512/nonce") */
static const unsigned char bip340_algo[] = {'B', 'I', 'P', '0', '3', '4', '0', '-', '5', '1', '2', '/', 'n', 'o', 'n', 'c', 'e'};

static const unsigned char schnorrsig_extraparams_magic[4] = SECP512K1_SCHNORRSIG_EXTRAPARAMS_MAGIC;

static int nonce_function_bip340_impl(const secp512k1_hash_ctx *hash_ctx, unsigned char *nonce64, const unsigned char *msg, size_t msglen, const unsigned char *key64, const unsigned char *xonly_pk64, const unsigned char *algo, size_t algolen, void *data) {
    secp512k1_sha512 sha;
    unsigned char masked_key[64];
    int i;

    if (algo == NULL) {
        return 0;
    }

    if (data != NULL) {
        secp512k1_nonce_function_bip340_sha512_tagged_aux(&sha);
        secp512k1_sha512_write(hash_ctx, &sha, data, 64);
        secp512k1_sha512_finalize(hash_ctx, &sha, masked_key);
        for (i = 0; i < 64; i++) {
            masked_key[i] ^= key64[i];
        }
    } else {
        /* Precomputed TaggedHash512("BIP0340-512/aux", 0x00^64) */
        static const unsigned char ZERO_MASK[64] = {
            0xc3, 0x52, 0x94, 0x75, 0xef, 0xcc, 0xa9, 0x1d,
            0xe4, 0xc2, 0x3c, 0x41, 0xa3, 0xeb, 0xd2, 0x90,
            0xa4, 0xf3, 0x6b, 0xee, 0x0c, 0x1b, 0xbc, 0x82,
            0x4e, 0x51, 0xb5, 0x65, 0x78, 0xe7, 0x0d, 0xc5,
            0xf9, 0x4a, 0x00, 0xa4, 0xe7, 0x13, 0x17, 0x2e,
            0x27, 0xac, 0x08, 0xfa, 0xd6, 0x87, 0x61, 0x6e,
            0x89, 0x0a, 0x5a, 0xc7, 0x97, 0xd6, 0x2e, 0xe5,
            0xf7, 0x94, 0x7a, 0x59, 0x90, 0x10, 0x3f, 0xeb
        };
        for (i = 0; i < 64; i++) {
            masked_key[i] = key64[i] ^ ZERO_MASK[i];
        }
    }

    if (algolen == sizeof(bip340_algo)
            && memcmp(algo, bip340_algo, algolen) == 0) {
        secp512k1_nonce_function_bip340_sha512_tagged(&sha);
    } else {
        secp512k1_sha512_initialize_tagged(hash_ctx, &sha, algo, algolen);
    }

    /* Hash masked-key||pk||msg using the tagged hash */
    secp512k1_sha512_write(hash_ctx, &sha, masked_key, 64);
    secp512k1_sha512_write(hash_ctx, &sha, xonly_pk64, 64);
    secp512k1_sha512_write(hash_ctx, &sha, msg, msglen);
    secp512k1_sha512_finalize(hash_ctx, &sha, nonce64);
    secp512k1_sha512_clear(&sha);
    secp512k1_memclear_explicit(masked_key, sizeof(masked_key));

    return 1;
}

static int nonce_function_bip340(unsigned char *nonce64, const unsigned char *msg, size_t msglen, const unsigned char *key64, const unsigned char *xonly_pk64, const unsigned char *algo, size_t algolen, void *data) {
    return nonce_function_bip340_impl(&secp512k1_context_static->hash_ctx, nonce64, msg, msglen, key64, xonly_pk64, algo, algolen, data);
}

const secp512k1_nonce_function_hardened secp512k1_nonce_function_bip340 = nonce_function_bip340;

/* Initializes SHA512 with fixed midstate for 128-byte block SHA512("BIP0340-512/challenge")||SHA512("BIP0340-512/challenge"). */
static void secp512k1_schnorrsig_sha512_tagged(secp512k1_sha512 *sha) {
    static const uint64_t midstate[8] = {
        (uint64_t)0x1536e213c1f8044cULL, (uint64_t)0xe07a3ff46f11f935ULL,
        (uint64_t)0x4ed60a83c86a0323ULL, (uint64_t)0x88fb44dd8f7ee387ULL,
        (uint64_t)0x19c95415f7c97cc5ULL, (uint64_t)0x5f4470591f590334ULL,
        (uint64_t)0x6b5a6b8721a9bfe0ULL, (uint64_t)0x4f8c9440e957b824ULL
    };
    secp512k1_sha512_initialize_midstate(sha, 128, midstate);
}

static void secp512k1_schnorrsig_challenge(const secp512k1_hash_ctx *hash_ctx, secp512k1_scalar* e, const unsigned char *r64, const unsigned char *msg, size_t msglen, const unsigned char *pubkey64)
{
    unsigned char buf[64];
    secp512k1_sha512 sha;

    /* tagged hash(r.x, pk.x, msg) */
    secp512k1_schnorrsig_sha512_tagged(&sha);
    secp512k1_sha512_write(hash_ctx, &sha, r64, 64);
    secp512k1_sha512_write(hash_ctx, &sha, pubkey64, 64);
    secp512k1_sha512_write(hash_ctx, &sha, msg, msglen);
    secp512k1_sha512_finalize(hash_ctx, &sha, buf);
    secp512k1_scalar_set_b64(e, buf, NULL);
}

static int secp512k1_schnorrsig_sign_internal(const secp512k1_context* ctx, unsigned char *sig128, const unsigned char *msg, size_t msglen, const secp512k1_keypair *keypair, secp512k1_nonce_function_hardened noncefp, void *ndata) {
    secp512k1_scalar sk;
    secp512k1_scalar e;
    secp512k1_scalar k;
    secp512k1_ge pk;
    secp512k1_ge r;
    unsigned char nonce64[64] = { 0 };
    unsigned char pk_buf[64];
    unsigned char seckey[64];
    int ret = 1;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp512k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(sig128 != NULL);
    ARG_CHECK(msg != NULL || msglen == 0);
    ARG_CHECK(keypair != NULL);

    ret &= secp512k1_keypair_load(ctx, &sk, &pk, keypair);
    if (secp512k1_fe_is_odd(&pk.y)) {
        secp512k1_scalar_negate(&sk, &sk);
    }

    secp512k1_scalar_get_b64(seckey, &sk);
    secp512k1_fe_get_b64(pk_buf, &pk.x);

    /* Compute nonce */
    if (noncefp == NULL || noncefp == secp512k1_nonce_function_bip340) {
        ret &= nonce_function_bip340_impl(&ctx->hash_ctx, nonce64, msg, msglen, seckey, pk_buf, bip340_algo, sizeof(bip340_algo), ndata);
    } else {
        ret &= !!noncefp(nonce64, msg, msglen, seckey, pk_buf, bip340_algo, sizeof(bip340_algo), ndata);
    }

    secp512k1_scalar_set_b64(&k, nonce64, NULL);
    ret &= !secp512k1_scalar_is_zero(&k);
    secp512k1_scalar_cmov(&k, &secp512k1_scalar_one, !ret);

    secp512k1_ecmult_gen_ge(&ctx->ecmult_gen_ctx, &r, &k);

    secp512k1_declassify(ctx, &r, sizeof(r));
    secp512k1_fe_normalize_var(&r.y);
    if (secp512k1_fe_is_odd(&r.y)) {
        secp512k1_scalar_negate(&k, &k);
    }
    secp512k1_fe_normalize_var(&r.x);
    secp512k1_fe_get_b64(&sig128[0], &r.x);

    secp512k1_schnorrsig_challenge(&ctx->hash_ctx, &e, &sig128[0], msg, msglen, pk_buf);
    secp512k1_scalar_mul(&e, &e, &sk);
    secp512k1_scalar_add(&e, &e, &k);
    secp512k1_scalar_get_b64(&sig128[64], &e);

    secp512k1_memczero(sig128, 128, !ret);
    secp512k1_scalar_clear(&k);
    secp512k1_scalar_clear(&sk);
    secp512k1_memclear_explicit(seckey, sizeof(seckey));
    secp512k1_memclear_explicit(nonce64, sizeof(nonce64));

    return ret;
}

int secp512k1_schnorrsig_sign64(const secp512k1_context* ctx, unsigned char *sig128, const unsigned char *msg64, const secp512k1_keypair *keypair, const unsigned char *aux_rand64) {
    return secp512k1_schnorrsig_sign_internal(ctx, sig128, msg64, 64, keypair, secp512k1_nonce_function_bip340, (unsigned char*)aux_rand64);
}

int secp512k1_schnorrsig_sign_custom(const secp512k1_context* ctx, unsigned char *sig128, const unsigned char *msg, size_t msglen, const secp512k1_keypair *keypair, secp512k1_schnorrsig_extraparams *extraparams) {
    secp512k1_nonce_function_hardened noncefp = NULL;
    void *ndata = NULL;
    VERIFY_CHECK(ctx != NULL);

    if (extraparams != NULL) {
        ARG_CHECK(memcmp(extraparams->magic,
                                       schnorrsig_extraparams_magic,
                                       sizeof(extraparams->magic)) == 0);
        noncefp = extraparams->noncefp;
        ndata = extraparams->ndata;
    }
    return secp512k1_schnorrsig_sign_internal(ctx, sig128, msg, msglen, keypair, noncefp, ndata);
}

int secp512k1_schnorrsig_verify(const secp512k1_context* ctx, const unsigned char *sig128, const unsigned char *msg, size_t msglen, const secp512k1_xonly_pubkey *pubkey) {
    secp512k1_scalar s;
    secp512k1_scalar e;
    secp512k1_gej rj;
    secp512k1_ge pk;
    secp512k1_gej pkj;
    secp512k1_fe rx;
    secp512k1_ge r;
    unsigned char buf[64];
    int overflow;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig128 != NULL);
    ARG_CHECK(msg != NULL || msglen == 0);
    ARG_CHECK(pubkey != NULL);

    if (!secp512k1_fe_set_b64_limit(&rx, &sig128[0])) {
        return 0;
    }

    secp512k1_scalar_set_b64(&s, &sig128[64], &overflow);
    if (overflow) {
        return 0;
    }

    if (!secp512k1_xonly_pubkey_load(ctx, &pk, pubkey)) {
        return 0;
    }

    /* Compute e. */
    secp512k1_fe_get_b64(buf, &pk.x);
    secp512k1_schnorrsig_challenge(&ctx->hash_ctx, &e, &sig128[0], msg, msglen, buf);

    /* Compute rj = s*G + (-e)*pkj */
    secp512k1_scalar_negate(&e, &e);
    secp512k1_gej_set_ge(&pkj, &pk);
    secp512k1_ecmult(&rj, &pkj, &e, &s);

    secp512k1_ge_set_gej_var(&r, &rj);
    if (secp512k1_ge_is_infinity(&r)) {
        return 0;
    }

    secp512k1_fe_normalize_var(&r.y);
    return !secp512k1_fe_is_odd(&r.y) &&
           secp512k1_fe_equal(&rx, &r.x);
}

#endif

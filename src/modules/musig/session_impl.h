/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_MODULE_MUSIG_SESSION_IMPL_H
#define SECP512K1_MODULE_MUSIG_SESSION_IMPL_H

#include <string.h>

#include "../../../include/secp512k1.h"
#include "../../../include/secp512k1_extrakeys.h"
#include "../../../include/secp512k1_musig.h"

#include "keyagg.h"
#include "session.h"
#include "../../eckey.h"
#include "../../hash.h"
#include "../../scalar.h"
#include "../../util.h"

static const unsigned char secp512k1_musig_secnonce_magic[4] = { 0x22, 0x0e, 0xdc, 0xf1 };

static void secp512k1_musig_secnonce_save(secp512k1_musig_secnonce *secnonce, const secp512k1_scalar *k, const secp512k1_ge *pk) {
    memcpy(&secnonce->data[0], secp512k1_musig_secnonce_magic, 4);
    secp512k1_scalar_get_b64(&secnonce->data[4], &k[0]);
    secp512k1_scalar_get_b64(&secnonce->data[68], &k[1]);
    secp512k1_ge_to_bytes(&secnonce->data[132], pk);
}

static int secp512k1_musig_secnonce_load(const secp512k1_context* ctx, secp512k1_scalar *k, secp512k1_ge *pk, const secp512k1_musig_secnonce *secnonce) {
    int is_zero;
    ARG_CHECK(memcmp(&secnonce->data[0], secp512k1_musig_secnonce_magic, 4) == 0);
    /* We make very sure that the nonce isn't invalidated by checking the values
     * in addition to the magic. */
    is_zero = secp512k1_is_zero_array(&secnonce->data[4], 2 * 64);
    secp512k1_declassify(ctx, &is_zero, sizeof(is_zero));
    ARG_CHECK(!is_zero);

    secp512k1_scalar_set_b64(&k[0], &secnonce->data[4], NULL);
    secp512k1_scalar_set_b64(&k[1], &secnonce->data[68], NULL);
    secp512k1_ge_from_bytes(pk, &secnonce->data[132]);
    return 1;
}

/* If flag is 1, invalidate the secnonce; if flag is 0, leave it.
 * Constant-time. Flag must be 0 or 1. */
static void secp512k1_musig_secnonce_invalidate(const secp512k1_context* ctx, secp512k1_musig_secnonce *secnonce, int flag) {
    secp512k1_memczero(secnonce->data, sizeof(secnonce->data), flag);
    /* The flag argument is usually classified. So, the line above makes the
     * magic and public key classified. However, we need both to be
     * declassified. Note that we don't declassify the entire object, because if
     * flag is 0, then k[0] and k[1] have not been zeroed. */
    secp512k1_declassify(ctx, secnonce->data, sizeof(secp512k1_musig_secnonce_magic));
    secp512k1_declassify(ctx, &secnonce->data[132], 128);
}

static const unsigned char secp512k1_musig_pubnonce_magic[4] = { 0xf5, 0x7a, 0x3d, 0xa0 };

/* Saves two group elements into a pubnonce. Requires that none of the provided
 * group elements is infinity. */
static void secp512k1_musig_pubnonce_save(secp512k1_musig_pubnonce* nonce, const secp512k1_ge* ges) {
    int i;
    memcpy(&nonce->data[0], secp512k1_musig_pubnonce_magic, 4);
    for (i = 0; i < 2; i++) {
        secp512k1_ge_to_bytes(nonce->data + 4 + 128*i, &ges[i]);
    }
}

/* Loads two group elements from a pubnonce. Returns 1 unless the nonce wasn't
 * properly initialized */
static int secp512k1_musig_pubnonce_load(const secp512k1_context* ctx, secp512k1_ge* ges, const secp512k1_musig_pubnonce* nonce) {
    int i;

    ARG_CHECK(memcmp(&nonce->data[0], secp512k1_musig_pubnonce_magic, 4) == 0);
    for (i = 0; i < 2; i++) {
        secp512k1_ge_from_bytes(&ges[i], nonce->data + 4 + 128*i);
    }
    return 1;
}

static const unsigned char secp512k1_musig_aggnonce_magic[4] = { 0xa8, 0xb7, 0xe4, 0x67 };

static void secp512k1_musig_aggnonce_save(secp512k1_musig_aggnonce* nonce, const secp512k1_ge* ges) {
    int i;
    memcpy(&nonce->data[0], secp512k1_musig_aggnonce_magic, 4);
    for (i = 0; i < 2; i++) {
        secp512k1_ge_to_bytes_ext(&nonce->data[4 + 128*i], &ges[i]);
    }
}

static int secp512k1_musig_aggnonce_load(const secp512k1_context* ctx, secp512k1_ge* ges, const secp512k1_musig_aggnonce* nonce) {
    int i;

    ARG_CHECK(memcmp(&nonce->data[0], secp512k1_musig_aggnonce_magic, 4) == 0);
    for (i = 0; i < 2; i++) {
        secp512k1_ge_from_bytes_ext(&ges[i], &nonce->data[4 + 128*i]);
    }
    return 1;
}

static const unsigned char secp512k1_musig_session_cache_magic[4] = { 0x9d, 0xed, 0xe9, 0x17 };

/* A session consists of
 * - 4 byte session cache magic
 * - 1 byte the parity of the final nonce
 * - 64 byte serialized x-only final nonce
 * - 64 byte nonce coefficient b
 * - 64 byte signature challenge hash e
 * - 64 byte scalar s that is added to the partial signatures of the signers
 */
static void secp512k1_musig_session_save(secp512k1_musig_session *session, const secp512k1_musig_session_internal *session_i) {
    unsigned char *ptr = session->data;

    memcpy(ptr, secp512k1_musig_session_cache_magic, 4);
    ptr += 4;
    *ptr = session_i->fin_nonce_parity;
    ptr += 1;
    memcpy(ptr, session_i->fin_nonce, 64);
    ptr += 64;
    secp512k1_scalar_get_b64(ptr, &session_i->noncecoef);
    ptr += 64;
    secp512k1_scalar_get_b64(ptr, &session_i->challenge);
    ptr += 64;
    secp512k1_scalar_get_b64(ptr, &session_i->s_part);
}

static int secp512k1_musig_session_load(const secp512k1_context* ctx, secp512k1_musig_session_internal *session_i, const secp512k1_musig_session *session) {
    const unsigned char *ptr = session->data;

    ARG_CHECK(memcmp(ptr, secp512k1_musig_session_cache_magic, 4) == 0);
    ptr += 4;
    session_i->fin_nonce_parity = *ptr;
    ptr += 1;
    memcpy(session_i->fin_nonce, ptr, 64);
    ptr += 64;
    secp512k1_scalar_set_b64(&session_i->noncecoef, ptr, NULL);
    ptr += 64;
    secp512k1_scalar_set_b64(&session_i->challenge, ptr, NULL);
    ptr += 64;
    secp512k1_scalar_set_b64(&session_i->s_part, ptr, NULL);
    return 1;
}

static const unsigned char secp512k1_musig_partial_sig_magic[4] = { 0xeb, 0xfb, 0x1a, 0x32 };

static void secp512k1_musig_partial_sig_save(secp512k1_musig_partial_sig* sig, secp512k1_scalar *s) {
    memcpy(&sig->data[0], secp512k1_musig_partial_sig_magic, 4);
    secp512k1_scalar_get_b64(&sig->data[4], s);
}

static int secp512k1_musig_partial_sig_load(const secp512k1_context* ctx, secp512k1_scalar *s, const secp512k1_musig_partial_sig* sig) {
    int overflow;

    ARG_CHECK(memcmp(&sig->data[0], secp512k1_musig_partial_sig_magic, 4) == 0);
    secp512k1_scalar_set_b64(s, &sig->data[4], &overflow);
    /* Parsed signatures can not overflow */
    VERIFY_CHECK(!overflow);
    return 1;
}

int secp512k1_musig_pubnonce_parse(const secp512k1_context* ctx, secp512k1_musig_pubnonce* nonce, const unsigned char *in130) {
    secp512k1_ge ges[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(nonce != NULL);
    ARG_CHECK(in130 != NULL);

    for (i = 0; i < 2; i++) {
        if (!secp512k1_ge_parse65(&ges[i], &in130[65*i])) {
            return 0;
        }
        if (!secp512k1_ge_is_in_correct_subgroup(&ges[i])) {
            return 0;
        }
    }
    secp512k1_musig_pubnonce_save(nonce, ges);
    return 1;
}

int secp512k1_musig_pubnonce_serialize(const secp512k1_context* ctx, unsigned char *out130, const secp512k1_musig_pubnonce* nonce) {
    secp512k1_ge ges[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out130 != NULL);
    memset(out130, 0, 130);
    ARG_CHECK(nonce != NULL);

    if (!secp512k1_musig_pubnonce_load(ctx, ges, nonce)) {
        return 0;
    }
    for (i = 0; i < 2; i++) {
        /* serialize must succeed because the point was just loaded */
        secp512k1_ge_serialize65(&ges[i], &out130[65*i]);
    }
    return 1;
}

int secp512k1_musig_aggnonce_parse(const secp512k1_context* ctx, secp512k1_musig_aggnonce* nonce, const unsigned char *in130) {
    secp512k1_ge ges[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(nonce != NULL);
    ARG_CHECK(in130 != NULL);

    for (i = 0; i < 2; i++) {
        if (!secp512k1_ge_parse_ext65(&ges[i], &in130[65*i])) {
            return 0;
        }
    }
    secp512k1_musig_aggnonce_save(nonce, ges);
    return 1;
}

int secp512k1_musig_aggnonce_serialize(const secp512k1_context* ctx, unsigned char *out130, const secp512k1_musig_aggnonce* nonce) {
    secp512k1_ge ges[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out130 != NULL);
    memset(out130, 0, 130);
    ARG_CHECK(nonce != NULL);

    if (!secp512k1_musig_aggnonce_load(ctx, ges, nonce)) {
        return 0;
    }
    for (i = 0; i < 2; i++) {
        secp512k1_ge_serialize_ext65(&out130[65*i], &ges[i]);
    }
    return 1;
}

int secp512k1_musig_partial_sig_parse(const secp512k1_context* ctx, secp512k1_musig_partial_sig* sig, const unsigned char *in64) {
    secp512k1_scalar tmp;
    int overflow;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(in64 != NULL);

    /* Ensure that using the signature will fail if parsing fails (and the user
     * doesn't check the return value). */
    memset(sig, 0, sizeof(*sig));

    secp512k1_scalar_set_b64(&tmp, in64, &overflow);
    if (overflow) {
        return 0;
    }
    secp512k1_musig_partial_sig_save(sig, &tmp);
    return 1;
}

int secp512k1_musig_partial_sig_serialize(const secp512k1_context* ctx, unsigned char *out64, const secp512k1_musig_partial_sig* sig) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(out64 != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(memcmp(&sig->data[0], secp512k1_musig_partial_sig_magic, 4) == 0);

    memcpy(out64, &sig->data[4], 64);
    return 1;
}

/* Write optional inputs into the hash */
static void secp512k1_nonce_function_musig_helper(const secp512k1_hash_ctx *hash_ctx, secp512k1_sha512 *sha, unsigned int prefix_size, const unsigned char *data, unsigned char len) {
    unsigned char zero[7] = { 0 };
    /* The spec requires length prefixes to be between 1 and 8 bytes
     * (inclusive) */
    VERIFY_CHECK(prefix_size >= 1 && prefix_size <= 8);
    /* Since the length of all input data fits in a byte, we can always pad the
     * length prefix with prefix_size - 1 zero bytes. */
    secp512k1_sha512_write(hash_ctx, sha, zero, prefix_size - 1);
    if (data != NULL) {
        secp512k1_sha512_write(hash_ctx, sha, &len, 1);
        secp512k1_sha512_write(hash_ctx, sha, data, len);
    } else {
        len = 0;
        secp512k1_sha512_write(hash_ctx, sha, &len, 1);
    }
}

/* Initializes SHA512 with fixed midstate for "MuSig-512/aux". */
static void secp512k1_nonce_function_musig_sha512_tagged_aux(secp512k1_sha512 *sha) {
    static const uint64_t midstate[8] = {
        (uint64_t)0x47fb9205ebb27e87ULL, (uint64_t)0xc825a04eb6deec2cULL,
        (uint64_t)0x3f0ff89969dc0550ULL, (uint64_t)0x41709d8c7fbf5f44ULL,
        (uint64_t)0x65261dccce747970ULL, (uint64_t)0xb93d264c6ca8053cULL,
        (uint64_t)0xce84383ec544a798ULL, (uint64_t)0xf2fa26677333610eULL
    };
    secp512k1_sha512_initialize_midstate(sha, 128, midstate);
}

/* Initializes SHA512 with fixed midstate for "MuSig-512/nonce". */
static void secp512k1_nonce_function_musig_sha512_tagged(secp512k1_sha512 *sha) {
    static const uint64_t midstate[8] = {
        (uint64_t)0x7f39dfdd027ad0dfULL, (uint64_t)0x0abf974d498566b7ULL,
        (uint64_t)0x7c20e107b86e1bc1ULL, (uint64_t)0xd790b493389e3f90ULL,
        (uint64_t)0x8065fc04585be97eULL, (uint64_t)0x85e9b5220f40bdcdULL,
        (uint64_t)0xf04714cee51deabaULL, (uint64_t)0x7f4941ab513a3ae9ULL
    };
    secp512k1_sha512_initialize_midstate(sha, 128, midstate);
}

static void secp512k1_nonce_function_musig(const secp512k1_hash_ctx *hash_ctx, secp512k1_scalar *k, const unsigned char *session_secrand, const unsigned char *msg64, const unsigned char *seckey64, const unsigned char *pk65, const unsigned char *agg_pk64, const unsigned char *extra_input64) {
    secp512k1_sha512 sha;
    unsigned char rand[64];
    unsigned char i;
    unsigned char msg_present;

    if (seckey64 != NULL) {
        secp512k1_nonce_function_musig_sha512_tagged_aux(&sha);
        secp512k1_sha512_write(hash_ctx, &sha, session_secrand, 64);
        secp512k1_sha512_finalize(hash_ctx, &sha, rand);
        for (i = 0; i < 64; i++) {
            rand[i] ^= seckey64[i];
        }
    } else {
        memcpy(rand, session_secrand, sizeof(rand));
    }

    secp512k1_nonce_function_musig_sha512_tagged(&sha);
    secp512k1_sha512_write(hash_ctx, &sha, rand, sizeof(rand));
    secp512k1_nonce_function_musig_helper(hash_ctx, &sha, 1, pk65, 65);
    secp512k1_nonce_function_musig_helper(hash_ctx, &sha, 1, agg_pk64, 64);
    msg_present = msg64 != NULL;
    secp512k1_sha512_write(hash_ctx, &sha, &msg_present, 1);
    if (msg_present) {
        secp512k1_nonce_function_musig_helper(hash_ctx, &sha, 8, msg64, 64);
    }
    secp512k1_nonce_function_musig_helper(hash_ctx, &sha, 4, extra_input64, 64);

    for (i = 0; i < 2; i++) {
        unsigned char buf[64];
        secp512k1_sha512 sha_tmp = sha;
        secp512k1_sha512_write(hash_ctx, &sha_tmp, &i, 1);
        secp512k1_sha512_finalize(hash_ctx, &sha_tmp, buf);
        secp512k1_scalar_set_b64(&k[i], buf, NULL);

        /* Attempt to erase secret data */
        secp512k1_memclear_explicit(buf, sizeof(buf));
        secp512k1_sha512_clear(&sha_tmp);
    }
    secp512k1_memclear_explicit(rand, sizeof(rand));
    secp512k1_sha512_clear(&sha);
}

static int secp512k1_musig_nonce_gen_internal(const secp512k1_context* ctx, secp512k1_musig_secnonce *secnonce, secp512k1_musig_pubnonce *pubnonce, const unsigned char *input_nonce, const unsigned char *seckey, const secp512k1_pubkey *pubkey, const unsigned char *msg64, const secp512k1_musig_keyagg_cache *keyagg_cache, const unsigned char *extra_input64) {
    secp512k1_scalar k[2];
    secp512k1_ge nonce_pts[2];
    secp512k1_gej nonce_ptj[2];
    int i;
    unsigned char pk_ser[65];
    unsigned char aggpk_ser[64];
    unsigned char *aggpk_ser_ptr = NULL;
    secp512k1_ge pk;
    int ret = 1;

    ARG_CHECK(pubnonce != NULL);
    memset(pubnonce, 0, sizeof(*pubnonce));
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(secp512k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));

    /* Check that the seckey is valid to be able to sign for it later. */
    if (seckey != NULL) {
        secp512k1_scalar sk;
        ret &= secp512k1_scalar_set_b64_seckey(&sk, seckey);
        secp512k1_scalar_clear(&sk);
    }

    if (keyagg_cache != NULL) {
        secp512k1_keyagg_cache_internal cache_i;
        if (!secp512k1_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
            return 0;
        }
        /* The loaded point cache_i.pk can not be the point at infinity. */
        secp512k1_fe_get_b64(aggpk_ser, &cache_i.pk.x);
        aggpk_ser_ptr = aggpk_ser;
    }
    if (!secp512k1_pubkey_load(ctx, &pk, pubkey)) {
        return 0;
    }
    /* A pubkey cannot be the point at infinity */
    secp512k1_ge_serialize65(&pk, pk_ser);

    secp512k1_nonce_function_musig(&ctx->hash_ctx, k, input_nonce, msg64, seckey, pk_ser, aggpk_ser_ptr, extra_input64);
    VERIFY_CHECK(!secp512k1_scalar_is_zero(&k[0]));
    VERIFY_CHECK(!secp512k1_scalar_is_zero(&k[1]));
    secp512k1_musig_secnonce_save(secnonce, k, &pk);
    secp512k1_musig_secnonce_invalidate(ctx, secnonce, !ret);

    /* Compute pubnonce as two gejs */
    for (i = 0; i < 2; i++) {
        secp512k1_ecmult_gen_gej(&ctx->ecmult_gen_ctx, &nonce_ptj[i], &k[i]);
        secp512k1_scalar_clear(&k[i]);
    }

    /* Batch convert to two public ges */
    secp512k1_ge_set_all_gej(nonce_pts, nonce_ptj, 2);
    for (i = 0; i < 2; i++) {
        secp512k1_gej_clear(&nonce_ptj[i]);
    }

    for (i = 0; i < 2; i++) {
        secp512k1_declassify(ctx, &nonce_pts[i], sizeof(nonce_pts[i]));
    }
    /* None of the nonce_pts will be infinity because k != 0 with overwhelming
     * probability */
    secp512k1_musig_pubnonce_save(pubnonce, nonce_pts);
    return ret;
}

int secp512k1_musig_nonce_gen(const secp512k1_context* ctx, secp512k1_musig_secnonce *secnonce, secp512k1_musig_pubnonce *pubnonce, unsigned char *session_secrand64, const unsigned char *seckey, const secp512k1_pubkey *pubkey, const unsigned char *msg64, const secp512k1_musig_keyagg_cache *keyagg_cache, const unsigned char *extra_input64) {
    int ret = 1;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secnonce != NULL);
    memset(secnonce, 0, sizeof(*secnonce));
    ARG_CHECK(session_secrand64 != NULL);

    /* Check in constant time that the session_secrand64 is not 0 as a
     * defense-in-depth measure that may protect against a faulty RNG. */
    ret &= !secp512k1_is_zero_array(session_secrand64, 64);

    /* We can declassify because branching on ret is only relevant when this
     * function called with an invalid session_secrand64 argument */
    secp512k1_declassify(ctx, &ret, sizeof(ret));
    if (ret == 0) {
        secp512k1_musig_secnonce_invalidate(ctx, secnonce, 1);
        return 0;
    }

    ret &= secp512k1_musig_nonce_gen_internal(ctx, secnonce, pubnonce, session_secrand64, seckey, pubkey, msg64, keyagg_cache, extra_input64);

    /* Set the session_secrand64 buffer to zero to prevent the caller from using
     * nonce_gen multiple times with the same buffer. */
    secp512k1_memczero(session_secrand64, 64, ret);
    return ret;
}

int secp512k1_musig_nonce_gen_counter(const secp512k1_context* ctx, secp512k1_musig_secnonce *secnonce, secp512k1_musig_pubnonce *pubnonce, uint64_t nonrepeating_cnt, const secp512k1_keypair *keypair, const unsigned char *msg64, const secp512k1_musig_keyagg_cache *keyagg_cache, const unsigned char *extra_input64) {
    unsigned char buf[64] = { 0 };
    unsigned char seckey[64];
    secp512k1_pubkey pubkey;
    int ret;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secnonce != NULL);
    memset(secnonce, 0, sizeof(*secnonce));
    ARG_CHECK(keypair != NULL);

    secp512k1_write_be64(buf, nonrepeating_cnt);
    /* keypair_sec and keypair_pub do not fail if the arguments are not NULL */
    ret = secp512k1_keypair_sec(ctx, seckey, keypair);
    VERIFY_CHECK(ret);
    ret = secp512k1_keypair_pub(ctx, &pubkey, keypair);
    VERIFY_CHECK(ret);
#ifndef VERIFY
    (void) ret;
#endif
    /* Need to declassify the pubkey because pubkey_load ARG_CHECKs if it's
     * invalid. */
    secp512k1_declassify(ctx, &pubkey, sizeof(pubkey));

    ret = secp512k1_musig_nonce_gen_internal(ctx, secnonce, pubnonce, buf, seckey, &pubkey, msg64, keyagg_cache, extra_input64);
    secp512k1_memclear_explicit(seckey, sizeof(seckey));
    return ret;
}

static int secp512k1_musig_sum_pubnonces(const secp512k1_context* ctx, secp512k1_gej *summed_pubnonces, const secp512k1_musig_pubnonce * const* pubnonces, size_t n_pubnonces) {
    size_t i;
    int j;

    secp512k1_gej_set_infinity(&summed_pubnonces[0]);
    secp512k1_gej_set_infinity(&summed_pubnonces[1]);

    for (i = 0; i < n_pubnonces; i++) {
        secp512k1_ge nonce_pts[2];
        if (!secp512k1_musig_pubnonce_load(ctx, nonce_pts, pubnonces[i])) {
            return 0;
        }
        for (j = 0; j < 2; j++) {
            secp512k1_gej_add_ge_var(&summed_pubnonces[j], &summed_pubnonces[j], &nonce_pts[j], NULL);
        }
    }
    return 1;
}

int secp512k1_musig_nonce_agg(const secp512k1_context* ctx, secp512k1_musig_aggnonce *aggnonce, const secp512k1_musig_pubnonce * const* pubnonces, size_t n_pubnonces) {
    secp512k1_gej aggnonce_ptsj[2];
    secp512k1_ge aggnonce_pts[2];
    size_t i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(aggnonce != NULL);
    ARG_CHECK(pubnonces != NULL);
    ARG_CHECK(n_pubnonces > 0);
    for (i = 0; i < n_pubnonces; i++) {
        ARG_CHECK(pubnonces[i] != NULL);
    }

    if (!secp512k1_musig_sum_pubnonces(ctx, aggnonce_ptsj, pubnonces, n_pubnonces)) {
        return 0;
    }
    secp512k1_ge_set_all_gej_var(aggnonce_pts, aggnonce_ptsj, 2);
    secp512k1_musig_aggnonce_save(aggnonce, aggnonce_pts);
    return 1;
}

/* Initializes SHA512 with fixed midstate for "MuSig-512/noncecoef". */
static void secp512k1_musig_compute_noncehash_sha512_tagged(secp512k1_sha512 *sha) {
    static const uint64_t midstate[8] = {
        (uint64_t)0x5bfbf7792b6a454fULL, (uint64_t)0x8c3d0e274d12d0c2ULL,
        (uint64_t)0xa4fdaa5bba2c2126ULL, (uint64_t)0x47cb49a10fe0050fULL,
        (uint64_t)0x3be5c5a3a7e6c8f8ULL, (uint64_t)0xe9d9e852fa9c7e3cULL,
        (uint64_t)0xa9e1288e09b92f32ULL, (uint64_t)0xc93c03750c96f518ULL
    };
    secp512k1_sha512_initialize_midstate(sha, 128, midstate);
}

/* tagged_hash(aggnonce[0], aggnonce[1], agg_pk, msg) */
static void secp512k1_musig_compute_noncehash(const secp512k1_hash_ctx *hash_ctx, unsigned char *noncehash, secp512k1_ge *aggnonce, const unsigned char *agg_pk64, const unsigned char *msg) {
    unsigned char buf[65];
    secp512k1_sha512 sha;
    int i;

    secp512k1_musig_compute_noncehash_sha512_tagged(&sha);
    for (i = 0; i < 2; i++) {
        secp512k1_ge_serialize_ext65(buf, &aggnonce[i]);
        secp512k1_sha512_write(hash_ctx, &sha, buf, sizeof(buf));
    }
    secp512k1_sha512_write(hash_ctx, &sha, agg_pk64, 64);
    secp512k1_sha512_write(hash_ctx, &sha, msg, 64);
    secp512k1_sha512_finalize(hash_ctx, &sha, noncehash);
}

/* out_nonce = nonce_pts[0] + b*nonce_pts[1] */
static void secp512k1_effective_nonce(secp512k1_gej *out_nonce, const secp512k1_ge *nonce_pts, const secp512k1_scalar *b) {
    secp512k1_gej tmp;

    secp512k1_gej_set_ge(&tmp, &nonce_pts[1]);
    secp512k1_ecmult(out_nonce, &tmp, b, NULL);
    secp512k1_gej_add_ge_var(out_nonce, out_nonce, &nonce_pts[0], NULL);
}

static void secp512k1_musig_nonce_process_internal(const secp512k1_context *ctx, int *fin_nonce_parity, unsigned char *fin_nonce, secp512k1_scalar *b, secp512k1_ge *aggnonce_pts, const unsigned char *agg_pk64, const unsigned char *msg) {
    unsigned char noncehash[64];
    secp512k1_ge fin_nonce_pt;
    secp512k1_gej fin_nonce_ptj;

    secp512k1_musig_compute_noncehash(&ctx->hash_ctx, noncehash, aggnonce_pts, agg_pk64, msg);
    secp512k1_scalar_set_b64(b, noncehash, NULL);
    /* fin_nonce = aggnonce_pts[0] + b*aggnonce_pts[1] */
    secp512k1_effective_nonce(&fin_nonce_ptj, aggnonce_pts, b);
    secp512k1_ge_set_gej(&fin_nonce_pt, &fin_nonce_ptj);
    if (secp512k1_ge_is_infinity(&fin_nonce_pt)) {
        fin_nonce_pt = secp512k1_ge_const_g;
    }
    /* fin_nonce_pt is not the point at infinity */
    secp512k1_fe_normalize_var(&fin_nonce_pt.x);
    secp512k1_fe_get_b64(fin_nonce, &fin_nonce_pt.x);
    secp512k1_fe_normalize_var(&fin_nonce_pt.y);
    *fin_nonce_parity = secp512k1_fe_is_odd(&fin_nonce_pt.y);
}

int secp512k1_musig_nonce_process(const secp512k1_context* ctx, secp512k1_musig_session *session, const secp512k1_musig_aggnonce *aggnonce, const unsigned char *msg64, const secp512k1_musig_keyagg_cache *keyagg_cache) {
    secp512k1_keyagg_cache_internal cache_i;
    secp512k1_ge aggnonce_pts[2];
    unsigned char fin_nonce[64];
    secp512k1_musig_session_internal session_i;
    unsigned char agg_pk64[64];

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(session != NULL);
    ARG_CHECK(aggnonce != NULL);
    ARG_CHECK(msg64 != NULL);
    ARG_CHECK(keyagg_cache != NULL);

    if (!secp512k1_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
        return 0;
    }
    secp512k1_fe_get_b64(agg_pk64, &cache_i.pk.x);

    if (!secp512k1_musig_aggnonce_load(ctx, aggnonce_pts, aggnonce)) {
        return 0;
    }

    secp512k1_musig_nonce_process_internal(ctx, &session_i.fin_nonce_parity, fin_nonce, &session_i.noncecoef, aggnonce_pts, agg_pk64, msg64);
    secp512k1_schnorrsig_challenge(&ctx->hash_ctx, &session_i.challenge, fin_nonce, msg64, 64, agg_pk64);

    /* If there is a tweak then set `challenge` times `tweak` to the `s`-part.*/
    secp512k1_scalar_set_int(&session_i.s_part, 0);
    if (!secp512k1_scalar_is_zero(&cache_i.tweak)) {
        secp512k1_scalar e_tmp;
        secp512k1_scalar_mul(&e_tmp, &session_i.challenge, &cache_i.tweak);
        if (secp512k1_fe_is_odd(&cache_i.pk.y)) {
            secp512k1_scalar_negate(&e_tmp, &e_tmp);
        }
        session_i.s_part = e_tmp;
    }
    memcpy(session_i.fin_nonce, fin_nonce, sizeof(session_i.fin_nonce));
    secp512k1_musig_session_save(session, &session_i);
    return 1;
}

static void secp512k1_musig_partial_sign_clear(secp512k1_scalar *sk, secp512k1_scalar *k) {
    secp512k1_scalar_clear(sk);
    secp512k1_scalar_clear(&k[0]);
    secp512k1_scalar_clear(&k[1]);
}

int secp512k1_musig_partial_sign(const secp512k1_context* ctx, secp512k1_musig_partial_sig *partial_sig, secp512k1_musig_secnonce *secnonce, const secp512k1_keypair *keypair, const secp512k1_musig_keyagg_cache *keyagg_cache, const secp512k1_musig_session *session) {
    secp512k1_scalar sk;
    secp512k1_ge pk, keypair_pk;
    secp512k1_scalar k[2];
    secp512k1_scalar mu, s;
    secp512k1_keyagg_cache_internal cache_i;
    secp512k1_musig_session_internal session_i;
    int ret;

    VERIFY_CHECK(ctx != NULL);

    ARG_CHECK(secnonce != NULL);
    /* Fails if the magic doesn't match */
    ret = secp512k1_musig_secnonce_load(ctx, k, &pk, secnonce);
    /* Set nonce to zero to avoid nonce reuse. This will cause subsequent calls
     * of this function to fail */
    secp512k1_memzero_explicit(secnonce, sizeof(*secnonce));
    if (!ret) {
        secp512k1_musig_partial_sign_clear(&sk, k);
        return 0;
    }

    ARG_CHECK(partial_sig != NULL);
    ARG_CHECK(keypair != NULL);
    ARG_CHECK(keyagg_cache != NULL);
    ARG_CHECK(session != NULL);

    if (!secp512k1_keypair_load(ctx, &sk, &keypair_pk, keypair)) {
        secp512k1_musig_partial_sign_clear(&sk, k);
        return 0;
    }
    ARG_CHECK(secp512k1_fe_equal(&pk.x, &keypair_pk.x)
              && secp512k1_fe_equal(&pk.y, &keypair_pk.y));
    if (!secp512k1_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
        secp512k1_musig_partial_sign_clear(&sk, k);
        return 0;
    }

    /* Negate sk if secp512k1_fe_is_odd(&cache_i.pk.y)) XOR cache_i.parity_acc.
     * This corresponds to the line "Let d = g*gacc*d' mod n" in the
     * specification. */
    if ((secp512k1_fe_is_odd(&cache_i.pk.y)
         != cache_i.parity_acc)) {
        secp512k1_scalar_negate(&sk, &sk);
    }

    /* Multiply KeyAgg coefficient */
    secp512k1_musig_keyaggcoef(&ctx->hash_ctx, &mu, &cache_i, &pk);
    secp512k1_scalar_mul(&sk, &sk, &mu);

    if (!secp512k1_musig_session_load(ctx, &session_i, session)) {
        secp512k1_musig_partial_sign_clear(&sk, k);
        return 0;
    }

    if (session_i.fin_nonce_parity) {
        secp512k1_scalar_negate(&k[0], &k[0]);
        secp512k1_scalar_negate(&k[1], &k[1]);
    }

    /* Sign */
    secp512k1_scalar_mul(&s, &session_i.challenge, &sk);
    secp512k1_scalar_mul(&k[1], &session_i.noncecoef, &k[1]);
    secp512k1_scalar_add(&k[0], &k[0], &k[1]);
    secp512k1_scalar_add(&s, &s, &k[0]);
    secp512k1_musig_partial_sig_save(partial_sig, &s);
    secp512k1_musig_partial_sign_clear(&sk, k);
    return 1;
}

int secp512k1_musig_partial_sig_verify(const secp512k1_context* ctx, const secp512k1_musig_partial_sig *partial_sig, const secp512k1_musig_pubnonce *pubnonce, const secp512k1_pubkey *pubkey, const secp512k1_musig_keyagg_cache *keyagg_cache, const secp512k1_musig_session *session) {
    secp512k1_keyagg_cache_internal cache_i;
    secp512k1_musig_session_internal session_i;
    secp512k1_scalar mu, e, s;
    secp512k1_gej pkj;
    secp512k1_ge nonce_pts[2];
    secp512k1_gej rj;
    secp512k1_gej tmp;
    secp512k1_ge pkp;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(partial_sig != NULL);
    ARG_CHECK(pubnonce != NULL);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(keyagg_cache != NULL);
    ARG_CHECK(session != NULL);

    if (!secp512k1_musig_session_load(ctx, &session_i, session)) {
        return 0;
    }

    if (!secp512k1_musig_pubnonce_load(ctx, nonce_pts, pubnonce)) {
        return 0;
    }
    /* Compute "effective" nonce rj = nonce_pts[0] + b*nonce_pts[1] */
    /* TODO: use multiexp to compute -s*G + e*mu*pubkey + nonce_pts[0] + b*nonce_pts[1] */
    secp512k1_effective_nonce(&rj, nonce_pts, &session_i.noncecoef);

    if (!secp512k1_pubkey_load(ctx, &pkp, pubkey)) {
        return 0;
    }
    if (!secp512k1_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
        return 0;
    }
    /* Multiplying the challenge by the KeyAgg coefficient is equivalent
     * to multiplying the signer's public key by the coefficient, except
     * much easier to do. */
    secp512k1_musig_keyaggcoef(&ctx->hash_ctx, &mu, &cache_i, &pkp);
    secp512k1_scalar_mul(&e, &session_i.challenge, &mu);

    /* Negate e if secp512k1_fe_is_odd(&cache_i.pk.y)) XOR cache_i.parity_acc.
     * This corresponds to the line "Let g' = g*gacc mod n" and the multiplication "g'*e"
     * in the specification. */
    if (secp512k1_fe_is_odd(&cache_i.pk.y)
            != cache_i.parity_acc) {
        secp512k1_scalar_negate(&e, &e);
    }

    if (!secp512k1_musig_partial_sig_load(ctx, &s, partial_sig)) {
        return 0;
    }
    /* Compute -s*G + e*pkj + rj (e already includes the keyagg coefficient mu) */
    secp512k1_scalar_negate(&s, &s);
    secp512k1_gej_set_ge(&pkj, &pkp);
    secp512k1_ecmult(&tmp, &pkj, &e, &s);
    if (session_i.fin_nonce_parity) {
        secp512k1_gej_neg(&rj, &rj);
    }
    secp512k1_gej_add_var(&tmp, &tmp, &rj, NULL);

    return secp512k1_gej_is_infinity(&tmp);
}

int secp512k1_musig_partial_sig_agg(const secp512k1_context* ctx, unsigned char *sig128, const secp512k1_musig_session *session, const secp512k1_musig_partial_sig * const* partial_sigs, size_t n_sigs) {
    size_t i;
    secp512k1_musig_session_internal session_i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig128 != NULL);
    ARG_CHECK(session != NULL);
    ARG_CHECK(partial_sigs != NULL);
    ARG_CHECK(n_sigs > 0);
    for (i = 0; i < n_sigs; i++) {
        ARG_CHECK(partial_sigs[i] != NULL);
    }

    if (!secp512k1_musig_session_load(ctx, &session_i, session)) {
        return 0;
    }
    for (i = 0; i < n_sigs; i++) {
        secp512k1_scalar term;
        if (!secp512k1_musig_partial_sig_load(ctx, &term, partial_sigs[i])) {
            return 0;
        }
        secp512k1_scalar_add(&session_i.s_part, &session_i.s_part, &term);
    }
    secp512k1_scalar_get_b64(&sig128[64], &session_i.s_part);
    memcpy(&sig128[0], session_i.fin_nonce, 64);
    return 1;
}

#endif

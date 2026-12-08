/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_MODULE_MUSIG_KEYAGG_IMPL_H
#define SECP384K1_MODULE_MUSIG_KEYAGG_IMPL_H

#include <string.h>

#include "keyagg.h"
#include "../../eckey.h"
#include "../../ecmult.h"
#include "../../field.h"
#include "../../group.h"
#include "../../hash.h"
#include "../../util.h"

static const unsigned char secp384k1_musig_keyagg_cache_magic[4] = { 0xf4, 0xad, 0xbb, 0xdf };

/* A keyagg cache consists of
 * - 4 byte magic set during initialization to allow detecting an uninitialized
 *   object.
 * - 128 byte aggregate (and potentially tweaked) public key
 * - 128 byte "second" public key (set to the point at infinity if not present)
 * - 64 byte hash of all public keys
 * - 1 byte the parity of the internal key (if tweaked, otherwise 0)
 * - 64 byte tweak
 */
/* Requires that cache_i->pk is not infinity. */
static void secp384k1_keyagg_cache_save(secp384k1_musig_keyagg_cache *cache, const secp384k1_keyagg_cache_internal *cache_i) {
    unsigned char *ptr = cache->data;
    memcpy(ptr, secp384k1_musig_keyagg_cache_magic, 4);
    ptr += 4;
    secp384k1_ge_to_bytes(ptr, &cache_i->pk);
    ptr += 128;
    secp384k1_ge_to_bytes_ext(ptr, &cache_i->second_pk);
    ptr += 128;
    memcpy(ptr, cache_i->pks_hash, 64);
    ptr += 64;
    *ptr = cache_i->parity_acc;
    ptr += 1;
    secp384k1_scalar_get_b64(ptr, &cache_i->tweak);
}

static int secp384k1_keyagg_cache_load(const secp384k1_context* ctx, secp384k1_keyagg_cache_internal *cache_i, const secp384k1_musig_keyagg_cache *cache) {
    const unsigned char *ptr = cache->data;
    ARG_CHECK(memcmp(ptr, secp384k1_musig_keyagg_cache_magic, 4) == 0);
    ptr += 4;
    secp384k1_ge_from_bytes(&cache_i->pk, ptr);
    ptr += 128;
    secp384k1_ge_from_bytes_ext(&cache_i->second_pk, ptr);
    ptr += 128;
    memcpy(cache_i->pks_hash, ptr, 64);
    ptr += 64;
    cache_i->parity_acc = *ptr & 1;
    ptr += 1;
    secp384k1_scalar_set_b64(&cache_i->tweak, ptr, NULL);
    return 1;
}

/* Initializes SHA512 with fixed midstate for "KeyAgg-512 list". */
static void secp384k1_musig_keyagglist_sha512(secp384k1_sha512 *sha) {
    static const uint64_t midstate[8] = {
        (uint64_t)0x3a27919b2117f2d7ULL, (uint64_t)0x6ff459d504300352ULL,
        (uint64_t)0x69a4e18a0dec72b4ULL, (uint64_t)0xbd0afc693200a9beULL,
        (uint64_t)0x8a12d62423699e37ULL, (uint64_t)0xa333d56a8e8154ccULL,
        (uint64_t)0x4b6656f3cf91d00eULL, (uint64_t)0x78bc2012faeaa93bULL
    };
    secp384k1_sha512_initialize_midstate(sha, 128, midstate);
}

/* Computes pks_hash = tagged_hash(pk[0], ..., pk[np-1]) */
static int secp384k1_musig_compute_pks_hash(const secp384k1_context *ctx, unsigned char *pks_hash, const secp384k1_pubkey * const* pks, size_t np) {
    secp384k1_sha512 sha;
    size_t i;

    secp384k1_musig_keyagglist_sha512(&sha);
    for (i = 0; i < np; i++) {
        unsigned char ser[65];
        size_t ser_len = sizeof(ser);
        if (!secp384k1_ec_pubkey_serialize(ctx, ser, &ser_len, pks[i], SECP384K1_EC_COMPRESSED)) {
            return 0;
        }
        VERIFY_CHECK(ser_len == sizeof(ser));
        secp384k1_sha512_write(&ctx->hash_ctx, &sha, ser, sizeof(ser));
    }
    secp384k1_sha512_finalize(&ctx->hash_ctx, &sha, pks_hash);
    return 1;
}

/* Initializes SHA512 with fixed midstate for "KeyAgg-512 coefficient". */
static void secp384k1_musig_keyaggcoef_sha512(secp384k1_sha512 *sha) {
    static const uint64_t midstate[8] = {
        (uint64_t)0x1f6e09469fd72e42ULL, (uint64_t)0xe90bb1bc20bc4ae6ULL,
        (uint64_t)0x8cf0d32b6465e974ULL, (uint64_t)0x7f126f5b5face6e4ULL,
        (uint64_t)0x341e305e7406a59bULL, (uint64_t)0xeae53a274763507bULL,
        (uint64_t)0x3487a314bcaf4f63ULL, (uint64_t)0xb0a5498a9b117239ULL
    };
    secp384k1_sha512_initialize_midstate(sha, 128, midstate);
}

/* Compute KeyAgg coefficient which is constant 1 for the second pubkey and
 * otherwise tagged_hash(pks_hash, pk) where pks_hash is the hash of public keys.
 * second_pk is the point at infinity in case there is no second_pk. Assumes
 * that pk is not the point at infinity and that the Y-coordinates of pk and
 * second_pk are normalized. */
static void secp384k1_musig_keyaggcoef_internal(const secp384k1_hash_ctx *hash_ctx, secp384k1_scalar *r, const unsigned char *pks_hash, secp384k1_ge *pk, const secp384k1_ge *second_pk) {
    VERIFY_CHECK(!secp384k1_ge_is_infinity(pk));

    if (!secp384k1_ge_is_infinity(second_pk)
          && secp384k1_ge_eq_var(pk, second_pk)) {
        secp384k1_scalar_set_int(r, 1);
    } else {
        secp384k1_sha512 sha;
        unsigned char buf[65];
        secp384k1_musig_keyaggcoef_sha512(&sha);
        secp384k1_sha512_write(hash_ctx, &sha, pks_hash, 64);
        /* Serialization does not fail since the pk is not the point at infinity
         * (according to this function's precondition). */
        secp384k1_ge_serialize65(pk, buf);
        secp384k1_sha512_write(hash_ctx, &sha, buf, sizeof(buf));
        secp384k1_sha512_finalize(hash_ctx, &sha, buf);
        secp384k1_scalar_set_b64(r, buf, NULL);
    }
}

/* Assumes that pk is not the point at infinity and that the Y-coordinates of pk
 * and cache_i->second_pk are normalized. */
static void secp384k1_musig_keyaggcoef(const secp384k1_hash_ctx *hash_ctx, secp384k1_scalar *r, const secp384k1_keyagg_cache_internal *cache_i, secp384k1_ge *pk) {
    secp384k1_musig_keyaggcoef_internal(hash_ctx, r, cache_i->pks_hash, pk, &cache_i->second_pk);
}

typedef struct {
    const secp384k1_context *ctx;
    /* pks_hash is the hash of the public keys */
    unsigned char pks_hash[64];
    const secp384k1_pubkey * const* pks;
    secp384k1_ge second_pk;
} secp384k1_musig_pubkey_agg_ecmult_data;

/* Callback for batch EC multiplication to compute keyaggcoef_0*P0 + keyaggcoef_1*P1 + ...  */
static int secp384k1_musig_pubkey_agg_callback(secp384k1_scalar *sc, secp384k1_ge *pt, size_t idx, void *data) {
    secp384k1_musig_pubkey_agg_ecmult_data *ctx = (secp384k1_musig_pubkey_agg_ecmult_data *) data;
    int ret;
    ret = secp384k1_pubkey_load(ctx->ctx, pt, ctx->pks[idx]);
#ifdef VERIFY
    /* pubkey_load can't fail because the same pks have already been loaded in
     * `musig_compute_pks_hash` (and we test this). */
    VERIFY_CHECK(ret);
#else
    (void) ret;
#endif
    secp384k1_musig_keyaggcoef_internal(&ctx->ctx->hash_ctx, sc, ctx->pks_hash, pt, &ctx->second_pk);
    return 1;
}

int secp384k1_musig_pubkey_agg(const secp384k1_context* ctx, secp384k1_xonly_pubkey *agg_pk, secp384k1_musig_keyagg_cache *keyagg_cache, const secp384k1_pubkey * const* pubkeys, size_t n_pubkeys) {
    secp384k1_musig_pubkey_agg_ecmult_data ecmult_data;
    secp384k1_gej pkj;
    secp384k1_ge pkp;
    size_t i;

    VERIFY_CHECK(ctx != NULL);
    if (agg_pk != NULL) {
        memset(agg_pk, 0, sizeof(*agg_pk));
    }
    ARG_CHECK(pubkeys != NULL);
    ARG_CHECK(n_pubkeys > 0);
    for (i = 0; i < n_pubkeys; i++) {
        ARG_CHECK(pubkeys[i] != NULL);
    }

    ecmult_data.ctx = ctx;
    ecmult_data.pks = pubkeys;

    secp384k1_ge_set_infinity(&ecmult_data.second_pk);
    for (i = 1; i < n_pubkeys; i++) {
        if (memcmp(pubkeys[0], pubkeys[i], sizeof(*pubkeys[0])) != 0) {
            secp384k1_ge pk;
            if (!secp384k1_pubkey_load(ctx, &pk, pubkeys[i])) {
                return 0;
            }
            ecmult_data.second_pk = pk;
            break;
        }
    }

    if (!secp384k1_musig_compute_pks_hash(ctx, ecmult_data.pks_hash, pubkeys, n_pubkeys)) {
        return 0;
    }
    /* TODO: actually use optimized ecmult_multi algorithms by providing a
     * scratch space */
    if (!secp384k1_ecmult_multi_var(&ctx->error_callback, NULL, &pkj, NULL, secp384k1_musig_pubkey_agg_callback, (void *) &ecmult_data, n_pubkeys)) {
        /* In order to reach this line with the current implementation of
         * ecmult_multi_var one would need to provide a callback that can
         * fail. */
        return 0;
    }
    secp384k1_ge_set_gej(&pkp, &pkj);
    secp384k1_fe_normalize_var(&pkp.y);
    /* The resulting public key is infinity with negligible probability */
    VERIFY_CHECK(!secp384k1_ge_is_infinity(&pkp));
    if (keyagg_cache != NULL) {
        secp384k1_keyagg_cache_internal cache_i = { 0 };
        cache_i.pk = pkp;
        cache_i.second_pk = ecmult_data.second_pk;
        memcpy(cache_i.pks_hash, ecmult_data.pks_hash, sizeof(cache_i.pks_hash));
        secp384k1_keyagg_cache_save(keyagg_cache, &cache_i);
    }

    if (agg_pk != NULL) {
        secp384k1_extrakeys_ge_even_y(&pkp);
        secp384k1_xonly_pubkey_save(agg_pk, &pkp);
    }
    return 1;
}

int secp384k1_musig_pubkey_get(const secp384k1_context* ctx, secp384k1_pubkey *agg_pk, const secp384k1_musig_keyagg_cache *keyagg_cache) {
    secp384k1_keyagg_cache_internal cache_i;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(agg_pk != NULL);
    memset(agg_pk, 0, sizeof(*agg_pk));
    ARG_CHECK(keyagg_cache != NULL);

    if (!secp384k1_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
        return 0;
    }
    secp384k1_pubkey_save(agg_pk, &cache_i.pk);
    return 1;
}

static int secp384k1_musig_pubkey_tweak_add_internal(const secp384k1_context* ctx, secp384k1_pubkey *output_pubkey, secp384k1_musig_keyagg_cache *keyagg_cache, const unsigned char *tweak64, int xonly) {
    secp384k1_keyagg_cache_internal cache_i;
    int overflow = 0;
    secp384k1_scalar tweak;

    VERIFY_CHECK(ctx != NULL);
    if (output_pubkey != NULL) {
        memset(output_pubkey, 0, sizeof(*output_pubkey));
    }
    ARG_CHECK(keyagg_cache != NULL);
    ARG_CHECK(tweak64 != NULL);

    if (!secp384k1_keyagg_cache_load(ctx, &cache_i, keyagg_cache)) {
        return 0;
    }
    secp384k1_scalar_set_b64(&tweak, tweak64, &overflow);
    if (overflow) {
        return 0;
    }
    if (xonly && secp384k1_extrakeys_ge_even_y(&cache_i.pk)) {
        cache_i.parity_acc ^= 1;
        secp384k1_scalar_negate(&cache_i.tweak, &cache_i.tweak);
    }
    secp384k1_scalar_add(&cache_i.tweak, &cache_i.tweak, &tweak);
    if (!secp384k1_eckey_pubkey_tweak_add(&cache_i.pk, &tweak)) {
        return 0;
    }
    /* eckey_pubkey_tweak_add fails if cache_i.pk is infinity */
    VERIFY_CHECK(!secp384k1_ge_is_infinity(&cache_i.pk));
    secp384k1_keyagg_cache_save(keyagg_cache, &cache_i);
    if (output_pubkey != NULL) {
        secp384k1_pubkey_save(output_pubkey, &cache_i.pk);
    }
    return 1;
}

int secp384k1_musig_pubkey_ec_tweak_add(const secp384k1_context* ctx, secp384k1_pubkey *output_pubkey, secp384k1_musig_keyagg_cache *keyagg_cache, const unsigned char *tweak64) {
    return secp384k1_musig_pubkey_tweak_add_internal(ctx, output_pubkey, keyagg_cache, tweak64, 0);
}

int secp384k1_musig_pubkey_xonly_tweak_add(const secp384k1_context* ctx, secp384k1_pubkey *output_pubkey, secp384k1_musig_keyagg_cache *keyagg_cache, const unsigned char *tweak64) {
    return secp384k1_musig_pubkey_tweak_add_internal(ctx, output_pubkey, keyagg_cache, tweak64, 1);
}

#endif

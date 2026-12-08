/***********************************************************************
 * Copyright (c) 2013-2015 Pieter Wuille                               *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* This is a C project. It should not be compiled with a C++ compiler,
 * and we error out if we detect one.
 *
 * We still want to be able to test the project with a C++ compiler
 * because it is still good to know if this will lead to real trouble, so
 * there is a possibility to override the check. But be warned that
 * compiling with a C++ compiler is not supported. */
#if defined(__cplusplus) && !defined(SECP512K1_CPLUSPLUS_TEST_OVERRIDE)
#error Trying to compile a C project with a C++ compiler.
#endif

#define SECP512K1_BUILD

#include "../include/secp512k1.h"
#include "../include/secp512k1_preallocated.h"

#include "assumptions.h"
#include "checkmem.h"
#include "util.h"

#include "field_impl.h"
#include "scalar_impl.h"
#include "group_impl.h"
#include "ecmult_impl.h"
#include "ecmult_const_impl.h"
#include "ecmult_gen_impl.h"
#include "ecdsa_impl.h"
#include "eckey_impl.h"
#include "hash_impl.h"
#include "int128_impl.h"
#include "scratch_impl.h"
#include "selftest.h"
#include "hsort_impl.h"

#ifdef SECP512K1_NO_BUILD
# error "secp512k1.h processed without SECP512K1_BUILD defined while building secp512k1.c"
#endif

#define ARG_CHECK(cond) do { \
    if (EXPECT(!(cond), 0)) { \
        secp512k1_callback_call(&ctx->illegal_callback, #cond); \
        return 0; \
    } \
} while(0)

#define ARG_CHECK_VOID(cond) do { \
    if (EXPECT(!(cond), 0)) { \
        secp512k1_callback_call(&ctx->illegal_callback, #cond); \
        return; \
    } \
} while(0)

/* Note that whenever you change the context struct, you must also change the
 * context_eq function. */
struct secp512k1_context_struct {
    secp512k1_ecmult_gen_context ecmult_gen_ctx;
    secp512k1_hash_ctx hash_ctx;
    secp512k1_callback illegal_callback;
    secp512k1_callback error_callback;
    int declassify;
};

static const secp512k1_context secp512k1_context_static_ = {
    { 0 },
    { secp512k1_sha512_transform },
    { secp512k1_default_illegal_callback_fn, 0 },
    { secp512k1_default_error_callback_fn, 0 },
    0
};
const secp512k1_context * const secp512k1_context_static = &secp512k1_context_static_;

/* Helper function that determines if a context is proper, i.e., is not the static context or a copy thereof.
 *
 * This is intended for "context" functions such as secp512k1_context_clone. Functions that need specific
 * features of a context should still check for these features directly. For example, a function that needs
 * ecmult_gen should directly check for the existence of the ecmult_gen context. */
static int secp512k1_context_is_proper(const secp512k1_context* ctx) {
    return secp512k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx);
}

void secp512k1_selftest(void) {
    if (!secp512k1_selftest_passes()) {
        secp512k1_callback_call(&default_error_callback, "self test failed");
    }
}

size_t secp512k1_context_preallocated_size(unsigned int flags) {
    size_t ret = sizeof(secp512k1_context);
    /* A return value of 0 is reserved as an indicator for errors when we call this function internally. */
    VERIFY_CHECK(ret != 0);

    if (EXPECT((flags & SECP512K1_FLAGS_TYPE_MASK) != SECP512K1_FLAGS_TYPE_CONTEXT, 0)) {
            secp512k1_callback_call(&default_illegal_callback,
                                    "Invalid flags");
            return 0;
    }

    if (EXPECT(!SECP512K1_CHECKMEM_RUNNING() && (flags & SECP512K1_FLAGS_BIT_CONTEXT_DECLASSIFY), 0)) {
            secp512k1_callback_call(&default_illegal_callback,
                                    "Declassify flag requires running with memory checking");
            return 0;
    }

    return ret;
}

size_t secp512k1_context_preallocated_clone_size(const secp512k1_context* ctx) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp512k1_context_is_proper(ctx));
    return sizeof(secp512k1_context);
}

secp512k1_context* secp512k1_context_preallocated_create(void* prealloc, unsigned int flags) {
    size_t prealloc_size;
    secp512k1_context* ret;

    secp512k1_selftest();

    prealloc_size = secp512k1_context_preallocated_size(flags);
    if (prealloc_size == 0) {
        return NULL;
    }
    VERIFY_CHECK(prealloc != NULL);
    ret = (secp512k1_context*)prealloc;
    ret->illegal_callback = default_illegal_callback;
    ret->error_callback = default_error_callback;
    secp512k1_hash_ctx_init(&ret->hash_ctx);

    /* Flags have been checked by secp512k1_context_preallocated_size. */
    VERIFY_CHECK((flags & SECP512K1_FLAGS_TYPE_MASK) == SECP512K1_FLAGS_TYPE_CONTEXT);
    secp512k1_ecmult_gen_context_build(&ret->ecmult_gen_ctx, &ret->hash_ctx);
    ret->declassify = !!(flags & SECP512K1_FLAGS_BIT_CONTEXT_DECLASSIFY);

    return ret;
}

secp512k1_context* secp512k1_context_create(unsigned int flags) {
    size_t const prealloc_size = secp512k1_context_preallocated_size(flags);
    secp512k1_context* ctx = checked_malloc(&default_error_callback, prealloc_size);
    if (EXPECT(secp512k1_context_preallocated_create(ctx, flags) == NULL, 0)) {
        free(ctx);
        return NULL;
    }

    return ctx;
}

secp512k1_context* secp512k1_context_preallocated_clone(const secp512k1_context* ctx, void* prealloc) {
    secp512k1_context* ret;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(prealloc != NULL);
    ARG_CHECK(secp512k1_context_is_proper(ctx));

    ret = (secp512k1_context*)prealloc;
    *ret = *ctx;
    return ret;
}

secp512k1_context* secp512k1_context_clone(const secp512k1_context* ctx) {
    secp512k1_context* ret;
    size_t prealloc_size;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp512k1_context_is_proper(ctx));

    prealloc_size = secp512k1_context_preallocated_clone_size(ctx);
    ret = checked_malloc(&ctx->error_callback, prealloc_size);
    ret = secp512k1_context_preallocated_clone(ctx, ret);
    return ret;
}

void secp512k1_context_preallocated_destroy(secp512k1_context* ctx) {
    ARG_CHECK_VOID(ctx == NULL || secp512k1_context_is_proper(ctx));

    /* Defined as noop */
    if (ctx == NULL) {
        return;
    }

    secp512k1_ecmult_gen_context_clear(&ctx->ecmult_gen_ctx);
}

void secp512k1_context_destroy(secp512k1_context* ctx) {
    ARG_CHECK_VOID(ctx == NULL || secp512k1_context_is_proper(ctx));

    /* Defined as noop */
    if (ctx == NULL) {
        return;
    }

    secp512k1_context_preallocated_destroy(ctx);
    free(ctx);
}

void secp512k1_context_set_illegal_callback(secp512k1_context* ctx, void (*fun)(const char* message, void* data), const void* data) {
    /* We compare pointers instead of checking secp512k1_context_is_proper() here
       because setting callbacks is allowed on *copies* of the static context:
       it's harmless and makes testing easier. */
    ARG_CHECK_VOID(ctx != secp512k1_context_static);
    if (fun == NULL) {
        fun = secp512k1_default_illegal_callback_fn;
    }
    ctx->illegal_callback.fn = fun;
    ctx->illegal_callback.data = data;
}

void secp512k1_context_set_error_callback(secp512k1_context* ctx, void (*fun)(const char* message, void* data), const void* data) {
    /* We compare pointers instead of checking secp512k1_context_is_proper() here
       because setting callbacks is allowed on *copies* of the static context:
       it's harmless and makes testing easier. */
    ARG_CHECK_VOID(ctx != secp512k1_context_static);
    if (fun == NULL) {
        fun = secp512k1_default_error_callback_fn;
    }
    ctx->error_callback.fn = fun;
    ctx->error_callback.data = data;
}

void secp512k1_context_set_sha512_compression(secp512k1_context *ctx, secp512k1_sha512_compression_function fn_compression) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK_VOID(secp512k1_context_is_proper(ctx));
    if (!fn_compression) { /* Reset hash context */
        secp512k1_hash_ctx_init(&ctx->hash_ctx);
        return;
    }
    /* Check and set */
    ARG_CHECK_VOID(secp512k1_selftest_sha512(fn_compression));
    ctx->hash_ctx.fn_sha512_compression = fn_compression;
}

static secp512k1_scratch_space* secp512k1_scratch_space_create(const secp512k1_context* ctx, size_t max_size) {
    VERIFY_CHECK(ctx != NULL);
    return secp512k1_scratch_create(&ctx->error_callback, max_size);
}

static void secp512k1_scratch_space_destroy(const secp512k1_context *ctx, secp512k1_scratch_space* scratch) {
    VERIFY_CHECK(ctx != NULL);
    secp512k1_scratch_destroy(&ctx->error_callback, scratch);
}

/* Mark memory as no-longer-secret for the purpose of analysing constant-time behaviour
 *  of the software.
 */
static SECP512K1_INLINE void secp512k1_declassify(const secp512k1_context* ctx, const void *p, size_t len) {
    if (EXPECT(ctx->declassify, 0)) SECP512K1_CHECKMEM_DEFINE(p, len);
}

static int secp512k1_pubkey_load(const secp512k1_context* ctx, secp512k1_ge* ge, const secp512k1_pubkey* pubkey) {
    secp512k1_ge_from_bytes(ge, pubkey->data);
    ARG_CHECK(!secp512k1_fe_is_zero(&ge->x));
    return 1;
}

static void secp512k1_pubkey_save(secp512k1_pubkey* pubkey, secp512k1_ge* ge) {
    secp512k1_ge_to_bytes(pubkey->data, ge);
}

int secp512k1_ec_pubkey_parse(const secp512k1_context* ctx, secp512k1_pubkey* pubkey, const unsigned char *input, size_t inputlen) {
    secp512k1_ge Q;
    int is_pubkey_valid;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    memset(pubkey, 0, sizeof(*pubkey));
    ARG_CHECK(input != NULL);
    switch (inputlen) {
        case 65: is_pubkey_valid = secp512k1_ge_parse65(&Q, input); break;
        case 129: is_pubkey_valid = secp512k1_ge_parse_with_hybrid129(&Q, input); break;
        default: is_pubkey_valid = 0;
    }
    if (!is_pubkey_valid) {
        return 0;
    }
    if (!secp512k1_ge_is_in_correct_subgroup(&Q)) {
        return 0;
    }
    secp512k1_pubkey_save(pubkey, &Q);
    secp512k1_ge_clear(&Q);
    return 1;
}

int secp512k1_ec_pubkey_serialize(const secp512k1_context* ctx, unsigned char *output, size_t *outputlen, const secp512k1_pubkey* pubkey, unsigned int flags) {
    secp512k1_ge Q;
    size_t len;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(outputlen != NULL);
    ARG_CHECK(*outputlen >= ((flags & SECP512K1_FLAGS_BIT_COMPRESSION) ? 65u : 129u));
    len = *outputlen;
    *outputlen = 0;
    ARG_CHECK(output != NULL);
    memset(output, 0, len);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK((flags & SECP512K1_FLAGS_TYPE_MASK) == SECP512K1_FLAGS_TYPE_COMPRESSION);
    if (secp512k1_pubkey_load(ctx, &Q, pubkey)) {
        if (flags & SECP512K1_FLAGS_BIT_COMPRESSION) {
            secp512k1_ge_serialize65(&Q, output);
            *outputlen = 65;
        } else {
            secp512k1_ge_serialize129(&Q, output);
            *outputlen = 129;
        }
        return 1;
    }
    return 0;
}

int secp512k1_ec_pubkey_cmp(const secp512k1_context* ctx, const secp512k1_pubkey* pubkey0, const secp512k1_pubkey* pubkey1) {
    unsigned char out[2][65];
    const secp512k1_pubkey* pk[2];
    int i;

    VERIFY_CHECK(ctx != NULL);
    pk[0] = pubkey0; pk[1] = pubkey1;
    for (i = 0; i < 2; i++) {
        size_t out_size = sizeof(out[i]);
        /* If the public key is NULL or invalid, ec_pubkey_serialize will call
         * the illegal_callback and return 0. In that case we will serialize the
         * key as all zeros which is less than any valid public key. This
         * results in consistent comparisons even if NULL or invalid pubkeys are
         * involved and prevents edge cases such as sorting algorithms that use
         * this function and do not terminate as a result. */
        if (!secp512k1_ec_pubkey_serialize(ctx, out[i], &out_size, pk[i], SECP512K1_EC_COMPRESSED)) {
            /* Note that ec_pubkey_serialize should already set the output to
             * zero in that case, but it's not guaranteed by the API, we can't
             * test it and writing a VERIFY_CHECK is more complex than
             * explicitly memsetting (again). */
            memset(out[i], 0, sizeof(out[i]));
        }
    }
    return memcmp(out[0], out[1], sizeof(out[0]));
}

static int secp512k1_ec_pubkey_sort_cmp(const void* pk1, const void* pk2, void *ctx) {
    return secp512k1_ec_pubkey_cmp((secp512k1_context *)ctx,
                                     *(secp512k1_pubkey **)pk1,
                                     *(secp512k1_pubkey **)pk2);
}

int secp512k1_ec_pubkey_sort(const secp512k1_context* ctx, const secp512k1_pubkey **pubkeys, size_t n_pubkeys) {
    size_t i;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkeys != NULL);
    for (i = 0; i < n_pubkeys; i++) {
        ARG_CHECK(pubkeys[i] != NULL);
    }

    /* Suppress wrong warning (fixed in MSVC 19.33) */
    #if defined(_MSC_VER) && (_MSC_VER < 1933)
    #pragma warning(push)
    #pragma warning(disable: 4090)
    #endif

    /* Casting away const is fine because neither secp512k1_hsort nor
     * secp512k1_ec_pubkey_sort_cmp modify the data pointed to by the cmp_data
     * argument. */
    secp512k1_hsort(pubkeys, n_pubkeys, sizeof(*pubkeys), secp512k1_ec_pubkey_sort_cmp, (void *)ctx);

    #if defined(_MSC_VER) && (_MSC_VER < 1933)
    #pragma warning(pop)
    #endif

    return 1;
}

static void secp512k1_ecdsa_signature_load(const secp512k1_context* ctx, secp512k1_scalar* r, secp512k1_scalar* s, const secp512k1_ecdsa_signature* sig) {
    (void)ctx;
    if (sizeof(secp512k1_scalar) == 64) {
        /* When the secp512k1_scalar type is exactly 64 byte, use its
         * representation inside secp512k1_ecdsa_signature, as conversion is very fast.
         * Note that secp512k1_ecdsa_signature_save must use the same representation. */
        memcpy(r, &sig->data[0], 64);
        memcpy(s, &sig->data[64], 64);
    } else {
        secp512k1_scalar_set_b64(r, &sig->data[0], NULL);
        secp512k1_scalar_set_b64(s, &sig->data[64], NULL);
    }
}

static void secp512k1_ecdsa_signature_save(secp512k1_ecdsa_signature* sig, const secp512k1_scalar* r, const secp512k1_scalar* s) {
    if (sizeof(secp512k1_scalar) == 64) {
        memcpy(&sig->data[0], r, 64);
        memcpy(&sig->data[64], s, 64);
    } else {
        secp512k1_scalar_get_b64(&sig->data[0], r);
        secp512k1_scalar_get_b64(&sig->data[64], s);
    }
}

int secp512k1_ecdsa_signature_parse_der(const secp512k1_context* ctx, secp512k1_ecdsa_signature* sig, const unsigned char *input, size_t inputlen) {
    secp512k1_scalar r, s;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(input != NULL);

    if (secp512k1_ecdsa_sig_parse(&r, &s, input, inputlen)) {
        secp512k1_ecdsa_signature_save(sig, &r, &s);
        return 1;
    } else {
        memset(sig, 0, sizeof(*sig));
        return 0;
    }
}

int secp512k1_ecdsa_signature_parse_compact(const secp512k1_context* ctx, secp512k1_ecdsa_signature* sig, const unsigned char *input128) {
    secp512k1_scalar r, s;
    int ret = 1;
    int overflow = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(input128 != NULL);

    secp512k1_scalar_set_b64(&r, &input128[0], &overflow);
    ret &= !overflow;
    secp512k1_scalar_set_b64(&s, &input128[64], &overflow);
    ret &= !overflow;
    if (ret) {
        secp512k1_ecdsa_signature_save(sig, &r, &s);
    } else {
        memset(sig, 0, sizeof(*sig));
    }
    return ret;
}

int secp512k1_ecdsa_signature_serialize_der(const secp512k1_context* ctx, unsigned char *output, size_t *outputlen, const secp512k1_ecdsa_signature* sig) {
    secp512k1_scalar r, s;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output != NULL);
    ARG_CHECK(outputlen != NULL);
    ARG_CHECK(sig != NULL);

    secp512k1_ecdsa_signature_load(ctx, &r, &s, sig);
    return secp512k1_ecdsa_sig_serialize(output, outputlen, &r, &s);
}

int secp512k1_ecdsa_signature_serialize_compact(const secp512k1_context* ctx, unsigned char *output128, const secp512k1_ecdsa_signature* sig) {
    secp512k1_scalar r, s;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output128 != NULL);
    ARG_CHECK(sig != NULL);

    secp512k1_ecdsa_signature_load(ctx, &r, &s, sig);
    secp512k1_scalar_get_b64(&output128[0], &r);
    secp512k1_scalar_get_b64(&output128[64], &s);
    return 1;
}

int secp512k1_ecdsa_signature_normalize(const secp512k1_context* ctx, secp512k1_ecdsa_signature *sigout, const secp512k1_ecdsa_signature *sigin) {
    secp512k1_scalar r, s;
    int ret = 0;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(sigin != NULL);

    secp512k1_ecdsa_signature_load(ctx, &r, &s, sigin);
    ret = secp512k1_scalar_is_high(&s);
    if (sigout != NULL) {
        if (ret) {
            secp512k1_scalar_negate(&s, &s);
        }
        secp512k1_ecdsa_signature_save(sigout, &r, &s);
    }

    return ret;
}

int secp512k1_ecdsa_verify(const secp512k1_context* ctx, const secp512k1_ecdsa_signature *sig, const unsigned char *msghash64, const secp512k1_pubkey *pubkey) {
    secp512k1_ge q;
    secp512k1_scalar r, s;
    secp512k1_scalar m;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(msghash64 != NULL);
    ARG_CHECK(sig != NULL);
    ARG_CHECK(pubkey != NULL);

    secp512k1_scalar_set_b64(&m, msghash64, NULL);
    secp512k1_ecdsa_signature_load(ctx, &r, &s, sig);
    return (!secp512k1_scalar_is_high(&s) &&
            secp512k1_pubkey_load(ctx, &q, pubkey) &&
            secp512k1_ecdsa_sig_verify(&r, &s, &q, &m));
}

static SECP512K1_INLINE void buffer_append(unsigned char *buf, unsigned int *offset, const void *data, unsigned int len) {
    memcpy(buf + *offset, data, len);
    *offset += len;
}

static int nonce_function_rfc6979_impl(const secp512k1_hash_ctx *hash_ctx, unsigned char *nonce64, const unsigned char *msg64, const unsigned char *key64, const unsigned char *algo16, void *data, unsigned int counter) {
   unsigned char keydata[208];
   unsigned int offset = 0;
   secp512k1_rfc6979_hmac_sha512 rng;
   unsigned int i;
   secp512k1_scalar msg;
   unsigned char msgmod64[64];
   secp512k1_scalar_set_b64(&msg, msg64, NULL);
   secp512k1_scalar_get_b64(msgmod64, &msg);
   /* We feed a byte array to the PRNG as input, consisting of:
    * - the private key (64 bytes) and reduced message (64 bytes), see RFC 6979 3.2d.
    * - optionally 64 extra bytes of data, see RFC 6979 3.6 Additional Data.
    * - optionally 16 extra bytes with the algorithm name.
    * Because the arguments have distinct fixed lengths it is not possible for
    *  different argument mixtures to emulate each other and result in the same
    *  nonces.
    */
   buffer_append(keydata, &offset, key64, 64);
   buffer_append(keydata, &offset, msgmod64, 64);
   if (data != NULL) {
       buffer_append(keydata, &offset, data, 64);
   }
   if (algo16 != NULL) {
       buffer_append(keydata, &offset, algo16, 16);
   }
   secp512k1_rfc6979_hmac_sha512_initialize(hash_ctx, &rng, keydata, offset);
   for (i = 0; ; i++) {
       secp512k1_rfc6979_hmac_sha512_generate(hash_ctx, &rng, nonce64, 64);
       if (i == counter) break;
   }
   secp512k1_rfc6979_hmac_sha512_finalize(&rng);

   secp512k1_memclear_explicit(keydata, sizeof(keydata));
   secp512k1_rfc6979_hmac_sha512_clear(&rng);
   return 1;
}

static int nonce_function_rfc6979(unsigned char *nonce64, const unsigned char *msg64, const unsigned char *key64, const unsigned char *algo16, void *data, unsigned int counter) {
    return nonce_function_rfc6979_impl(&secp512k1_context_static->hash_ctx, nonce64, msg64, key64, algo16, data, counter);
}

const secp512k1_nonce_function secp512k1_nonce_function_rfc6979 = nonce_function_rfc6979;
const secp512k1_nonce_function secp512k1_nonce_function_default = nonce_function_rfc6979;

static int secp512k1_ecdsa_sign_inner(const secp512k1_context* ctx, secp512k1_scalar* r, secp512k1_scalar* s, int* recid, const unsigned char *msg64, const unsigned char *seckey, secp512k1_nonce_function noncefp, const void* noncedata) {
    secp512k1_scalar sec, non, msg;
    int ret = 0;
    int is_sec_valid;
    unsigned char nonce64[64];
    unsigned int count = 0;
    /* Default initialization here is important so we won't pass uninit values to the cmov in the end */
    *r = secp512k1_scalar_zero;
    *s = secp512k1_scalar_zero;
    if (recid) {
        *recid = 0;
    }

    /* Fail if the secret key is invalid. */
    is_sec_valid = secp512k1_scalar_set_b64_seckey(&sec, seckey);
    secp512k1_scalar_cmov(&sec, &secp512k1_scalar_one, !is_sec_valid);
    secp512k1_scalar_set_b64(&msg, msg64, NULL);
    while (1) {
        int is_nonce_valid;

        if (noncefp == NULL || noncefp == secp512k1_nonce_function_rfc6979) {
            /* Use ctx-aware function by default */
            ret = nonce_function_rfc6979_impl(&ctx->hash_ctx, nonce64, msg64, seckey, NULL, (void*)noncedata, count);
        } else {
            ret = !!noncefp(nonce64, msg64, seckey, NULL, (void*)noncedata, count);
        }

        if (!ret) {
            break;
        }
        is_nonce_valid = secp512k1_scalar_set_b64_seckey(&non, nonce64);
        /* The nonce is still secret here, but it being invalid is less likely than 1:2^511. */
        secp512k1_declassify(ctx, &is_nonce_valid, sizeof(is_nonce_valid));
        if (is_nonce_valid) {
            ret = secp512k1_ecdsa_sig_sign(&ctx->ecmult_gen_ctx, r, s, &sec, &msg, &non, recid);
            /* The final signature is no longer a secret, nor is the fact that we were successful or not. */
            secp512k1_declassify(ctx, &ret, sizeof(ret));
            if (ret) {
                break;
            }
        }
        count++;
    }
    /* We don't want to declassify is_sec_valid and therefore the range of
     * seckey. As a result is_sec_valid is included in ret only after ret was
     * used as a branching variable. */
    ret &= is_sec_valid;
    secp512k1_memclear_explicit(nonce64, sizeof(nonce64));
    secp512k1_scalar_clear(&msg);
    secp512k1_scalar_clear(&non);
    secp512k1_scalar_clear(&sec);
    secp512k1_scalar_cmov(r, &secp512k1_scalar_zero, !ret);
    secp512k1_scalar_cmov(s, &secp512k1_scalar_zero, !ret);
    if (recid) {
        const int zero = 0;
        secp512k1_int_cmov(recid, &zero, !ret);
    }
    return ret;
}

int secp512k1_ecdsa_sign(const secp512k1_context* ctx, secp512k1_ecdsa_signature *signature, const unsigned char *msghash64, const unsigned char *seckey, secp512k1_nonce_function noncefp, const void* noncedata) {
    secp512k1_scalar r, s;
    int ret;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp512k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(msghash64 != NULL);
    ARG_CHECK(signature != NULL);
    ARG_CHECK(seckey != NULL);

    ret = secp512k1_ecdsa_sign_inner(ctx, &r, &s, NULL, msghash64, seckey, noncefp, noncedata);
    secp512k1_ecdsa_signature_save(signature, &r, &s);
    return ret;
}

int secp512k1_ec_seckey_verify(const secp512k1_context* ctx, const unsigned char *seckey) {
    secp512k1_scalar sec;
    int ret;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);

    ret = secp512k1_scalar_set_b64_seckey(&sec, seckey);
    secp512k1_scalar_clear(&sec);
    return ret;
}

static int secp512k1_ec_pubkey_create_helper(const secp512k1_ecmult_gen_context *ecmult_gen_ctx, secp512k1_scalar *seckey_scalar, secp512k1_ge *p, const unsigned char *seckey) {
    int ret;

    ret = secp512k1_scalar_set_b64_seckey(seckey_scalar, seckey);
    secp512k1_scalar_cmov(seckey_scalar, &secp512k1_scalar_one, !ret);

    secp512k1_ecmult_gen_ge(ecmult_gen_ctx, p, seckey_scalar);
    return ret;
}

int secp512k1_ec_pubkey_create(const secp512k1_context* ctx, secp512k1_pubkey *pubkey, const unsigned char *seckey) {
    secp512k1_ge p;
    secp512k1_scalar seckey_scalar;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    memset(pubkey, 0, sizeof(*pubkey));
    ARG_CHECK(secp512k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(seckey != NULL);

    ret = secp512k1_ec_pubkey_create_helper(&ctx->ecmult_gen_ctx, &seckey_scalar, &p, seckey);
    secp512k1_pubkey_save(pubkey, &p);
    secp512k1_memczero(pubkey, sizeof(*pubkey), !ret);

    secp512k1_scalar_clear(&seckey_scalar);
    return ret;
}

int secp512k1_ec_seckey_negate(const secp512k1_context* ctx, unsigned char *seckey) {
    secp512k1_scalar sec;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);

    ret = secp512k1_scalar_set_b64_seckey(&sec, seckey);
    secp512k1_scalar_cmov(&sec, &secp512k1_scalar_zero, !ret);
    secp512k1_scalar_negate(&sec, &sec);
    secp512k1_scalar_get_b64(seckey, &sec);

    secp512k1_scalar_clear(&sec);
    return ret;
}

int secp512k1_ec_pubkey_negate(const secp512k1_context* ctx, secp512k1_pubkey *pubkey) {
    int ret = 0;
    secp512k1_ge p;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);

    ret = secp512k1_pubkey_load(ctx, &p, pubkey);
    memset(pubkey, 0, sizeof(*pubkey));
    if (ret) {
        secp512k1_ge_neg(&p, &p);
        secp512k1_pubkey_save(pubkey, &p);
    }
    return ret;
}


static int secp512k1_ec_seckey_tweak_add_helper(secp512k1_scalar *sec, const unsigned char *tweak64) {
    secp512k1_scalar term;
    int overflow = 0;
    int ret = 0;

    secp512k1_scalar_set_b64(&term, tweak64, &overflow);
    ret = (!overflow) & secp512k1_eckey_seckey_tweak_add(sec, &term);
    secp512k1_scalar_clear(&term);
    return ret;
}

int secp512k1_ec_seckey_tweak_add(const secp512k1_context* ctx, unsigned char *seckey, const unsigned char *tweak64) {
    secp512k1_scalar sec;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);
    ARG_CHECK(tweak64 != NULL);

    ret = secp512k1_scalar_set_b64_seckey(&sec, seckey);
    ret &= secp512k1_ec_seckey_tweak_add_helper(&sec, tweak64);
    secp512k1_scalar_cmov(&sec, &secp512k1_scalar_zero, !ret);
    secp512k1_scalar_get_b64(seckey, &sec);

    secp512k1_scalar_clear(&sec);
    return ret;
}

static int secp512k1_ec_pubkey_tweak_add_helper(secp512k1_ge *p, const unsigned char *tweak64) {
    secp512k1_scalar term;
    int overflow = 0;
    secp512k1_scalar_set_b64(&term, tweak64, &overflow);
    return !overflow && secp512k1_eckey_pubkey_tweak_add(p, &term);
}

int secp512k1_ec_pubkey_tweak_add(const secp512k1_context* ctx, secp512k1_pubkey *pubkey, const unsigned char *tweak64) {
    secp512k1_ge p;
    int ret = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(tweak64 != NULL);

    ret = secp512k1_pubkey_load(ctx, &p, pubkey);
    memset(pubkey, 0, sizeof(*pubkey));
    ret = ret && secp512k1_ec_pubkey_tweak_add_helper(&p, tweak64);
    if (ret) {
        secp512k1_pubkey_save(pubkey, &p);
    }

    return ret;
}

int secp512k1_ec_seckey_tweak_mul(const secp512k1_context* ctx, unsigned char *seckey, const unsigned char *tweak64) {
    secp512k1_scalar factor;
    secp512k1_scalar sec;
    int ret = 0;
    int overflow = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(seckey != NULL);
    ARG_CHECK(tweak64 != NULL);

    secp512k1_scalar_set_b64(&factor, tweak64, &overflow);
    ret = secp512k1_scalar_set_b64_seckey(&sec, seckey);
    ret &= (!overflow) & secp512k1_eckey_seckey_tweak_mul(&sec, &factor);
    secp512k1_scalar_cmov(&sec, &secp512k1_scalar_zero, !ret);
    secp512k1_scalar_get_b64(seckey, &sec);

    secp512k1_scalar_clear(&sec);
    secp512k1_scalar_clear(&factor);
    return ret;
}

int secp512k1_ec_pubkey_tweak_mul(const secp512k1_context* ctx, secp512k1_pubkey *pubkey, const unsigned char *tweak64) {
    secp512k1_ge p;
    secp512k1_scalar factor;
    int ret = 0;
    int overflow = 0;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(tweak64 != NULL);

    secp512k1_scalar_set_b64(&factor, tweak64, &overflow);
    ret = !overflow && secp512k1_pubkey_load(ctx, &p, pubkey);
    memset(pubkey, 0, sizeof(*pubkey));
    if (ret) {
        if (secp512k1_eckey_pubkey_tweak_mul(&p, &factor)) {
            secp512k1_pubkey_save(pubkey, &p);
        } else {
            ret = 0;
        }
    }

    return ret;
}

int secp512k1_context_randomize(secp512k1_context* ctx, const unsigned char *seed64) {
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(secp512k1_context_is_proper(ctx));

    if (secp512k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx)) {
        secp512k1_ecmult_gen_blind(&ctx->ecmult_gen_ctx, &ctx->hash_ctx, seed64);
    }
    return 1;
}

int secp512k1_ec_pubkey_combine(const secp512k1_context* ctx, secp512k1_pubkey *pubnonce, const secp512k1_pubkey * const *pubnonces, size_t n) {
    size_t i;
    secp512k1_gej Qj;
    secp512k1_ge Q;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubnonce != NULL);
    memset(pubnonce, 0, sizeof(*pubnonce));
    ARG_CHECK(n >= 1);
    ARG_CHECK(pubnonces != NULL);

    secp512k1_gej_set_infinity(&Qj);

    for (i = 0; i < n; i++) {
        ARG_CHECK(pubnonces[i] != NULL);
        secp512k1_pubkey_load(ctx, &Q, pubnonces[i]);
        secp512k1_gej_add_ge(&Qj, &Qj, &Q);
    }
    if (secp512k1_gej_is_infinity(&Qj)) {
        return 0;
    }
    secp512k1_ge_set_gej(&Q, &Qj);
    secp512k1_pubkey_save(pubnonce, &Q);
    return 1;
}

int secp512k1_tagged_sha512(const secp512k1_context* ctx, unsigned char *hash64, const unsigned char *tag, size_t taglen, const unsigned char *msg, size_t msglen) {
    secp512k1_sha512 sha;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(hash64 != NULL);
    ARG_CHECK(tag != NULL);
    ARG_CHECK(msg != NULL);

    secp512k1_sha512_initialize_tagged(&ctx->hash_ctx, &sha, tag, taglen);
    secp512k1_sha512_write(&ctx->hash_ctx, &sha, msg, msglen);
    secp512k1_sha512_finalize(&ctx->hash_ctx, &sha, hash64);
    secp512k1_sha512_clear(&sha);
    return 1;
}

#ifdef ENABLE_MODULE_ECDH
# include "modules/ecdh/main_impl.h"
#endif

#ifdef ENABLE_MODULE_RECOVERY
# include "modules/recovery/main_impl.h"
#endif

#ifdef ENABLE_MODULE_EXTRAKEYS
# include "modules/extrakeys/main_impl.h"
#endif

#ifdef ENABLE_MODULE_SCHNORRSIG
# include "modules/schnorrsig/main_impl.h"
#endif

#ifdef ENABLE_MODULE_MUSIG
# include "modules/musig/main_impl.h"
#endif

#ifdef ENABLE_MODULE_ELLSWIFT
# include "modules/ellswift/main_impl.h"
#endif

#ifdef ENABLE_MODULE_SILENTPAYMENTS
# include "modules/silentpayments/main_impl.h"
#endif

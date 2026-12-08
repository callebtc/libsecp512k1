/***********************************************************************
 * Copyright (c) 2020 Gregory Maxwell                                  *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../include/secp512k1.h"
#include "assumptions.h"
#include "checkmem.h"

#if !SECP512K1_CHECKMEM_ENABLED
#  error "This tool cannot be compiled without memory-checking interface (valgrind or msan)"
#endif

#ifdef ENABLE_MODULE_ECDH
# include "../include/secp512k1_ecdh.h"
#endif

#ifdef ENABLE_MODULE_RECOVERY
# include "../include/secp512k1_recovery.h"
#endif

#ifdef ENABLE_MODULE_EXTRAKEYS
# include "../include/secp512k1_extrakeys.h"
#endif

#ifdef ENABLE_MODULE_SCHNORRSIG
#include "../include/secp512k1_schnorrsig.h"
#endif

#ifdef ENABLE_MODULE_MUSIG
#include "../include/secp512k1_musig.h"
#endif

#ifdef ENABLE_MODULE_ELLSWIFT
#include "../include/secp512k1_ellswift.h"
#endif

#ifdef ENABLE_MODULE_SILENTPAYMENTS
#include "../include/secp512k1_silentpayments.h"

static int label_lookups;

static const unsigned char *label_lookup_none(const unsigned char *label65, const void *label_context) {
    (void)label_context;
    SECP512K1_CHECKMEM_CHECK(label65, 65);
    label_lookups++;
    return NULL;
}
#endif

#if defined(__GNUC__)
# pragma GCC diagnostic push
# pragma GCC diagnostic warning "-Wunused-function"
#endif

#ifdef ENABLE_MODULE_SCHNORRSIG
static int nonce_function_custom(unsigned char *nonce64, const unsigned char *msg, size_t msglen, const unsigned char *key64, const unsigned char *xonly_pk64, const unsigned char *algo, size_t algolen, void *data) {
    return secp512k1_nonce_function_bip340(nonce64, msg, msglen, key64, xonly_pk64, algo, algolen, data);
}
#endif

static void run_tests(secp512k1_context *ctx, unsigned char *key);

int main(void) {
    secp512k1_context* ctx;
    unsigned char key[64];
    int ret, i;

    if (!SECP512K1_CHECKMEM_RUNNING()) {
        fprintf(stderr, "This test can only usefully be run inside valgrind because it was not compiled under msan.\n");
        fprintf(stderr, "Usage: valgrind ./ctime_tests (or with Autotools: libtool --mode=execute valgrind ./ctime_tests)\n");
        return EXIT_FAILURE;
    }
    ctx = secp512k1_context_create(SECP512K1_CONTEXT_DECLASSIFY);
    /** In theory, testing with a single secret input should be sufficient:
     *  If control flow depended on secrets the tool would generate an error.
     */
    for (i = 0; i < 64; i++) {
        key[i] = i + 65;
    }

    run_tests(ctx, key);

    /* Test context randomisation. Do this last because it leaves the context
     * tainted. */
    SECP512K1_CHECKMEM_UNDEFINE(key, 64);
    ret = secp512k1_context_randomize(ctx, key);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret);

    secp512k1_context_destroy(ctx);
    return EXIT_SUCCESS;
}

static void run_tests(secp512k1_context *ctx, unsigned char *key) {
    secp512k1_ecdsa_signature signature;
    secp512k1_pubkey pubkey;
    size_t siglen = 139;
    size_t outputlen = 65;
    int i;
    int ret;
    unsigned char msg[64];
    unsigned char sig[139];
    unsigned char spubkey[65];
#ifdef ENABLE_MODULE_RECOVERY
    secp512k1_ecdsa_recoverable_signature recoverable_signature;
    int recid;
#endif
#ifdef ENABLE_MODULE_EXTRAKEYS
    secp512k1_keypair keypair;
#endif
#ifdef ENABLE_MODULE_SCHNORRSIG
    secp512k1_schnorrsig_extraparams extraparams = SECP512K1_SCHNORRSIG_EXTRAPARAMS_INIT;
    unsigned char aux_rand[64] = { 0 };
#endif
#ifdef ENABLE_MODULE_ELLSWIFT
    unsigned char ellswift[128];
    static const unsigned char prefix[128] = {'t', 'e', 's', 't'};
#endif
#ifdef ENABLE_MODULE_SILENTPAYMENTS
    secp512k1_xonly_pubkey generated_output;
    secp512k1_xonly_pubkey *generated_outputs[1];
    secp512k1_silentpayments_recipient recipient;
    secp512k1_silentpayments_label label;
    const secp512k1_silentpayments_recipient *recipients[1];
    unsigned char outpoint_smallest[68] = { 0 };
    secp512k1_keypair sp_keypair;
    const secp512k1_keypair *sp_keypairs[1];
    const unsigned char *sp_seckeys[1];
    secp512k1_silentpayments_found_output found_outputs[2];
    secp512k1_silentpayments_found_output *found_outputs_ptrs[2];
    uint32_t n_found_outputs;
    const secp512k1_xonly_pubkey *tx_outputs[2];
    secp512k1_silentpayments_prevouts_summary prevouts_summary;
    unsigned char label_tweak[64] = { 0 };
    secp512k1_xonly_pubkey sp_xonly_pubkey;
    const secp512k1_xonly_pubkey *sp_xonly_pubkeys[1];
    secp512k1_pubkey sp_pubkey;
    const secp512k1_pubkey *sp_pubkeys[1];
#endif

    for (i = 0; i < 64; i++) {
        msg[i] = i + 1;
    }

    /* Test keygen. */
    SECP512K1_CHECKMEM_UNDEFINE(key, 64);
    ret = secp512k1_ec_pubkey_create(ctx, &pubkey, key);
    SECP512K1_CHECKMEM_DEFINE(&pubkey, sizeof(secp512k1_pubkey));
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret);
    CHECK(secp512k1_ec_pubkey_serialize(ctx, spubkey, &outputlen, &pubkey, SECP512K1_EC_COMPRESSED) == 1);

    /* Test signing. */
    SECP512K1_CHECKMEM_UNDEFINE(key, 64);
    ret = secp512k1_ecdsa_sign(ctx, &signature, msg, key, NULL, NULL);
    SECP512K1_CHECKMEM_DEFINE(&signature, sizeof(secp512k1_ecdsa_signature));
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret);
    CHECK(secp512k1_ecdsa_signature_serialize_der(ctx, sig, &siglen, &signature));

#ifdef ENABLE_MODULE_ECDH
    /* Test ECDH. */
    SECP512K1_CHECKMEM_UNDEFINE(key, 64);
    ret = secp512k1_ecdh(ctx, msg, &pubkey, key, NULL, NULL);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);
#endif

#ifdef ENABLE_MODULE_RECOVERY
    /* Test signing a recoverable signature. */
    SECP512K1_CHECKMEM_UNDEFINE(key, 64);
    ret = secp512k1_ecdsa_sign_recoverable(ctx, &recoverable_signature, msg, key, NULL, NULL);
    SECP512K1_CHECKMEM_DEFINE(&recoverable_signature, sizeof(recoverable_signature));
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret);
    CHECK(secp512k1_ecdsa_recoverable_signature_serialize_compact(ctx, sig, &recid, &recoverable_signature));
    CHECK(recid >= 0 && recid <= 3);
#endif

    SECP512K1_CHECKMEM_UNDEFINE(key, 64);
    ret = secp512k1_ec_seckey_verify(ctx, key);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    SECP512K1_CHECKMEM_UNDEFINE(key, 64);
    ret = secp512k1_ec_seckey_negate(ctx, key);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    SECP512K1_CHECKMEM_UNDEFINE(key, 64);
    SECP512K1_CHECKMEM_UNDEFINE(msg, 64);
    ret = secp512k1_ec_seckey_tweak_add(ctx, key, msg);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    SECP512K1_CHECKMEM_UNDEFINE(key, 64);
    SECP512K1_CHECKMEM_UNDEFINE(msg, 64);
    ret = secp512k1_ec_seckey_tweak_mul(ctx, key, msg);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    /* Test keypair_create and keypair_xonly_tweak_add. */
#ifdef ENABLE_MODULE_EXTRAKEYS
    SECP512K1_CHECKMEM_UNDEFINE(key, 64);
    ret = secp512k1_keypair_create(ctx, &keypair, key);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    /* The tweak is not treated as a secret in keypair_tweak_add */
    SECP512K1_CHECKMEM_DEFINE(msg, 64);
    ret = secp512k1_keypair_xonly_tweak_add(ctx, &keypair, msg);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    SECP512K1_CHECKMEM_UNDEFINE(key, 64);
    SECP512K1_CHECKMEM_UNDEFINE(&keypair, sizeof(keypair));
    ret = secp512k1_keypair_sec(ctx, key, &keypair);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);
#endif

#ifdef ENABLE_MODULE_SCHNORRSIG
    SECP512K1_CHECKMEM_UNDEFINE(key, 64);
    ret = secp512k1_keypair_create(ctx, &keypair, key);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);
    ret = secp512k1_schnorrsig_sign64(ctx, sig, msg, &keypair, NULL);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    SECP512K1_CHECKMEM_UNDEFINE(key, 64);
    ret = secp512k1_keypair_create(ctx, &keypair, key);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);
    SECP512K1_CHECKMEM_UNDEFINE(&keypair, sizeof(keypair));
    ret = secp512k1_schnorrsig_sign_custom(ctx, sig, msg, 64, &keypair, NULL);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    extraparams.noncefp = NULL;
    extraparams.ndata = aux_rand;
    SECP512K1_CHECKMEM_UNDEFINE(key, 64);
    ret = secp512k1_keypair_create(ctx, &keypair, key);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);
    SECP512K1_CHECKMEM_UNDEFINE(&keypair, sizeof(keypair));
    ret = secp512k1_schnorrsig_sign_custom(ctx, sig, msg, 64, &keypair, &extraparams);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    extraparams.noncefp = nonce_function_custom;
    extraparams.ndata = aux_rand;
    SECP512K1_CHECKMEM_UNDEFINE(key, 64);
    ret = secp512k1_keypair_create(ctx, &keypair, key);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);
    SECP512K1_CHECKMEM_UNDEFINE(&keypair, sizeof(keypair));
    ret = secp512k1_schnorrsig_sign_custom(ctx, sig, msg, sizeof(msg), &keypair, &extraparams);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);
#endif

#ifdef ENABLE_MODULE_MUSIG
    {
        secp512k1_pubkey pk;
        const secp512k1_pubkey *pk_ptr[1];
        secp512k1_xonly_pubkey agg_pk;
        unsigned char session_secrand[64];
        uint64_t nonrepeating_cnt = 0;
        secp512k1_musig_secnonce secnonce;
        secp512k1_musig_pubnonce pubnonce;
        const secp512k1_musig_pubnonce *pubnonce_ptr[1];
        secp512k1_musig_aggnonce aggnonce;
        secp512k1_musig_keyagg_cache cache;
        secp512k1_musig_session session;
        secp512k1_musig_partial_sig partial_sig;
        unsigned char extra_input[64];

        pk_ptr[0] = &pk;
        pubnonce_ptr[0] = &pubnonce;
        SECP512K1_CHECKMEM_DEFINE(key, 64);
        memcpy(session_secrand, key, sizeof(session_secrand));
        session_secrand[0] = session_secrand[0] + 1;
        memcpy(extra_input, key, sizeof(extra_input));
        extra_input[0] = extra_input[0] + 2;

        CHECK(secp512k1_keypair_create(ctx, &keypair, key));
        CHECK(secp512k1_keypair_pub(ctx, &pk, &keypair));
        CHECK(secp512k1_musig_pubkey_agg(ctx, &agg_pk, &cache, pk_ptr, 1));

        SECP512K1_CHECKMEM_UNDEFINE(key, 64);
        SECP512K1_CHECKMEM_UNDEFINE(session_secrand, sizeof(session_secrand));
        SECP512K1_CHECKMEM_UNDEFINE(extra_input, sizeof(extra_input));
        ret = secp512k1_musig_nonce_gen(ctx, &secnonce, &pubnonce, session_secrand, key, &pk, msg, &cache, extra_input);
        SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        CHECK(ret == 1);
        SECP512K1_CHECKMEM_UNDEFINE(&keypair, sizeof(keypair));
        ret = secp512k1_musig_nonce_gen_counter(ctx, &secnonce, &pubnonce, nonrepeating_cnt, &keypair, msg, &cache, extra_input);
        SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        CHECK(ret == 1);

        CHECK(secp512k1_musig_nonce_agg(ctx, &aggnonce, pubnonce_ptr, 1));
        /* Make sure that previous tests don't undefine msg. It's not used as a secret here. */
        SECP512K1_CHECKMEM_DEFINE(msg, sizeof(msg));
        CHECK(secp512k1_musig_nonce_process(ctx, &session, &aggnonce, msg, &cache) == 1);

        ret = secp512k1_keypair_create(ctx, &keypair, key);
        SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        CHECK(ret == 1);
        ret = secp512k1_musig_partial_sign(ctx, &partial_sig, &secnonce, &keypair, &cache, &session);
        SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        CHECK(ret == 1);
    }
#endif

#ifdef ENABLE_MODULE_ELLSWIFT
    SECP512K1_CHECKMEM_UNDEFINE(key, 64);
    ret = secp512k1_ellswift_create(ctx, ellswift, key, NULL);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    SECP512K1_CHECKMEM_UNDEFINE(key, 64);
    ret = secp512k1_ellswift_create(ctx, ellswift, key, ellswift);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    for (i = 0; i < 2; i++) {
        SECP512K1_CHECKMEM_UNDEFINE(key, 64);
        SECP512K1_CHECKMEM_DEFINE(&ellswift, sizeof(ellswift));
        ret = secp512k1_ellswift_xdh(ctx, msg, ellswift, ellswift, key, i, secp512k1_ellswift_xdh_hash_function_bip324, NULL);
        SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        CHECK(ret == 1);

        SECP512K1_CHECKMEM_UNDEFINE(key, 64);
        SECP512K1_CHECKMEM_DEFINE(&ellswift, sizeof(ellswift));
        ret = secp512k1_ellswift_xdh(ctx, msg, ellswift, ellswift, key, i, secp512k1_ellswift_xdh_hash_function_prefix, (void *)prefix);
        SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
        CHECK(ret == 1);
    }

#endif

#ifdef ENABLE_MODULE_SILENTPAYMENTS
    SECP512K1_CHECKMEM_DEFINE(key, 64);

    generated_outputs[0] = &generated_output;

    /* Initialize recipient */
    key[63] ^= 1;
    CHECK(secp512k1_ec_pubkey_create(ctx, &recipient.spend_pubkey, key));
    key[63] ^= (1 << 1);
    recipient.index = 0;
    recipients[0] = &recipient;

    /* Set up secret keys */
    SECP512K1_CHECKMEM_UNDEFINE(key, 64);
    ret = secp512k1_keypair_create(ctx, &sp_keypair, key);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret);
    key[63] ^= (1 << 2);
    sp_keypairs[0] = &sp_keypair;
    sp_seckeys[0] = key;

    ret = secp512k1_silentpayments_recipient_label_create(ctx, &label, label_tweak, key, 0);
    key[63] ^= (1 << 3);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);

    CHECK(secp512k1_keypair_xonly_pub(ctx, &sp_xonly_pubkey, NULL, &sp_keypair));
    SECP512K1_CHECKMEM_DEFINE(&sp_xonly_pubkey, sizeof(sp_xonly_pubkey));
    sp_xonly_pubkeys[0] = &sp_xonly_pubkey;
    ret = secp512k1_ec_pubkey_create(ctx, &sp_pubkey, sp_seckeys[0]);
    SECP512K1_CHECKMEM_DEFINE(&ret, sizeof(ret));
    CHECK(ret == 1);
    SECP512K1_CHECKMEM_DEFINE(&sp_pubkey, sizeof(sp_pubkey));
    sp_pubkeys[0] = &sp_pubkey;

    ret = secp512k1_silentpayments_recipient_prevouts_summary_create(ctx, &prevouts_summary, outpoint_smallest, sp_xonly_pubkeys, 1, sp_pubkeys, 1);
    CHECK(ret == 1);

    /* key is also the scan seckey at scan time, so sp_pubkey doubles as the
     * scan pubkey, making the generated output match during scanning. */
    recipient.scan_pubkey = sp_pubkey;
    CHECK(secp512k1_silentpayments_sender_create_outputs(ctx, generated_outputs, recipients, 1, outpoint_smallest, sp_keypairs, 1, sp_seckeys, 1));

    found_outputs_ptrs[0] = &found_outputs[0];
    found_outputs_ptrs[1] = &found_outputs[1];
    SECP512K1_CHECKMEM_DEFINE(&recipient.spend_pubkey, sizeof(recipient.spend_pubkey));
    tx_outputs[0] = &sp_xonly_pubkey;
    tx_outputs[1] = &generated_output;
    label_lookups = 0;
    CHECK(secp512k1_silentpayments_recipient_scan_outputs(ctx, found_outputs_ptrs, &n_found_outputs, tx_outputs, 2, key, &prevouts_summary, &recipient.spend_pubkey, label_lookup_none, NULL));
    CHECK(n_found_outputs == 1);
    CHECK(found_outputs[0].found_with_label == 0);
    /* Two candidates flush right before the direct k=0 match, four at the final k=1 miss.
     * Both flush paths run as long as LABEL_BATCH_SIZE stays >= 2. */
    CHECK(label_lookups == 2 + 4);

#endif
}

#if defined(__GNUC__)
# pragma GCC diagnostic pop
#endif

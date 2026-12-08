/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_MODULE_MUSIG_TESTS_IMPL_H
#define SECP512K1_MODULE_MUSIG_TESTS_IMPL_H

#include <stdlib.h>
#include <string.h>

#include "../../../include/secp512k1.h"
#include "../../../include/secp512k1_extrakeys.h"
#include "../../../include/secp512k1_musig.h"

#include "session.h"
#include "keyagg.h"
#include "../../scalar.h"
#include "../../field.h"
#include "../../group.h"
#include "../../hash.h"
#include "../../util.h"
#include "../../testutil.h"
#include "../../unit_test.h"

#include "vectors.h"

static int create_keypair_and_pk(secp512k1_keypair *keypair, secp512k1_pubkey *pk, const unsigned char *sk) {
    int ret;
    secp512k1_keypair keypair_tmp;
    ret = secp512k1_keypair_create(CTX, &keypair_tmp, sk);
    ret &= secp512k1_keypair_pub(CTX, pk, &keypair_tmp);
    if (keypair != NULL) {
        *keypair = keypair_tmp;
    }
    return ret;
}

/* Just a simple (non-tweaked) 2-of-2 MuSig aggregate, sign, verify
 * test. */
static void musig_simple_test_internal(void) {
    unsigned char sk[2][64];
    secp512k1_keypair keypair[2];
    secp512k1_musig_pubnonce pubnonce[2];
    const secp512k1_musig_pubnonce *pubnonce_ptr[2];
    secp512k1_musig_aggnonce aggnonce;
    unsigned char msg[64];
    secp512k1_xonly_pubkey agg_pk;
    secp512k1_musig_keyagg_cache keyagg_cache;
    unsigned char session_secrand[2][64];
    secp512k1_musig_secnonce secnonce[2];
    secp512k1_pubkey pk[2];
    const secp512k1_pubkey *pk_ptr[2];
    secp512k1_musig_partial_sig partial_sig[2];
    const secp512k1_musig_partial_sig *partial_sig_ptr[2];
    unsigned char final_sig[128];
    secp512k1_musig_session session;
    int i;

    testrand512(msg);
    for (i = 0; i < 2; i++) {
        testrand512(sk[i]);
        pk_ptr[i] = &pk[i];
        pubnonce_ptr[i] = &pubnonce[i];
        partial_sig_ptr[i] = &partial_sig[i];

        CHECK(create_keypair_and_pk(&keypair[i], &pk[i], sk[i]));
        if (i == 0) {
            testrand512(session_secrand[i]);
            CHECK(secp512k1_musig_nonce_gen(CTX, &secnonce[i], &pubnonce[i], session_secrand[i], sk[i], &pk[i], NULL, NULL, NULL) == 1);
        } else {
            uint64_t nonrepeating_cnt = 0;
            CHECK(secp512k1_musig_nonce_gen_counter(CTX, &secnonce[i], &pubnonce[i], nonrepeating_cnt, &keypair[i], NULL, NULL, NULL) == 1);
        }
    }

    CHECK(secp512k1_musig_pubkey_agg(CTX, &agg_pk, &keyagg_cache, pk_ptr, 2) == 1);
    CHECK(secp512k1_musig_nonce_agg(CTX, &aggnonce, pubnonce_ptr, 2) == 1);
    CHECK(secp512k1_musig_nonce_process(CTX, &session, &aggnonce, msg, &keyagg_cache) == 1);

    for (i = 0; i < 2; i++) {
        CHECK(secp512k1_musig_partial_sign(CTX, &partial_sig[i], &secnonce[i], &keypair[i], &keyagg_cache, &session) == 1);
        CHECK(secp512k1_musig_partial_sig_verify(CTX, &partial_sig[i], &pubnonce[i], &pk[i], &keyagg_cache, &session) == 1);
    }

    CHECK(secp512k1_musig_partial_sig_agg(CTX, final_sig, &session, partial_sig_ptr, 2) == 1);
    CHECK(secp512k1_schnorrsig_verify(CTX, final_sig, msg, sizeof(msg), &agg_pk) == 1);
}

/* Generate two pubnonces such that both group elements of their sum (calculated
 * with secp512k1_musig_sum_pubnonces) are infinity. */
static void pubnonce_summing_to_inf(secp512k1_musig_pubnonce *pubnonce) {
    secp512k1_ge ge[2];
    int i;
    secp512k1_gej summed_pubnonces[2];
    const secp512k1_musig_pubnonce *pubnonce_ptr[2];

    testutil_random_ge_test(&ge[0]);
    testutil_random_ge_test(&ge[1]);

    for (i = 0; i < 2; i++) {
        secp512k1_musig_pubnonce_save(&pubnonce[i], ge);
        pubnonce_ptr[i] = &pubnonce[i];
        secp512k1_ge_neg(&ge[0], &ge[0]);
        secp512k1_ge_neg(&ge[1], &ge[1]);
    }

    CHECK(secp512k1_musig_sum_pubnonces(CTX, summed_pubnonces, pubnonce_ptr, 2) == 1);
    CHECK(secp512k1_gej_is_infinity(&summed_pubnonces[0]));
    CHECK(secp512k1_gej_is_infinity(&summed_pubnonces[1]));
}

int memcmp_and_randomize(unsigned char *value, const unsigned char *expected, size_t len) {
    int ret;
    size_t i;
    ret = memcmp(value, expected, len);
    for (i = 0; i < len; i++) {
        value[i] = testrand_bits(8);
    }
    return ret;
}

static void musig_api_tests(void) {
    secp512k1_musig_partial_sig partial_sig[2];
    const secp512k1_musig_partial_sig *partial_sig_ptr[2];
    secp512k1_musig_partial_sig invalid_partial_sig;
    const secp512k1_musig_partial_sig *invalid_partial_sig_ptr[2];
    unsigned char pre_sig[128];
    unsigned char buf[64];
    unsigned char sk[2][64];
    secp512k1_keypair keypair[2];
    secp512k1_keypair invalid_keypair;
    unsigned char max128[128];
    unsigned char zeros260[260] = { 0 };
    unsigned char session_secrand[2][64];
    unsigned char nonrepeating_cnt = 0;
    secp512k1_musig_secnonce secnonce[2];
    secp512k1_musig_secnonce secnonce_tmp;
    secp512k1_musig_secnonce invalid_secnonce;
    secp512k1_musig_pubnonce pubnonce[2];
    const secp512k1_musig_pubnonce *pubnonce_ptr[2];
    unsigned char pubnonce_ser[130];
    secp512k1_musig_pubnonce inf_pubnonce[2];
    const secp512k1_musig_pubnonce *inf_pubnonce_ptr[2];
    secp512k1_musig_pubnonce invalid_pubnonce;
    const secp512k1_musig_pubnonce *invalid_pubnonce_ptr[1];
    secp512k1_musig_aggnonce aggnonce;
    unsigned char aggnonce_ser[130];
    unsigned char msg[64];
    secp512k1_xonly_pubkey agg_pk;
    secp512k1_pubkey full_agg_pk;
    secp512k1_musig_keyagg_cache keyagg_cache;
    secp512k1_musig_keyagg_cache invalid_keyagg_cache;
    secp512k1_musig_session session;
    secp512k1_musig_session invalid_session;
    secp512k1_pubkey pk[2];
    const secp512k1_pubkey *pk_ptr[2];
    secp512k1_pubkey invalid_pk;
    const secp512k1_pubkey *invalid_pk_ptr2[2];
    const secp512k1_pubkey *invalid_pk_ptr3[3];
    unsigned char tweak[64];
    int i;

    /** setup **/
    memset(max128, 0xff, sizeof(max128));
    memset(&invalid_keypair, 0, sizeof(invalid_keypair));
    memset(&invalid_pk, 0, sizeof(invalid_pk));
    memset(&invalid_secnonce, 0, sizeof(invalid_secnonce));
    memset(&invalid_partial_sig, 0, sizeof(invalid_partial_sig));
    pubnonce_summing_to_inf(inf_pubnonce);
    /* Simulate structs being uninitialized by setting it to 0s. We don't want
     * to produce undefined behavior by actually providing uninitialized
     * structs. */
    memset(&invalid_keyagg_cache, 0, sizeof(invalid_keyagg_cache));
    memset(&invalid_pk, 0, sizeof(invalid_pk));
    memset(&invalid_pubnonce, 0, sizeof(invalid_pubnonce));
    memset(&invalid_session, 0, sizeof(invalid_session));

    testrand512(msg);
    testrand512(tweak);
    for (i = 0; i < 2; i++) {
        pk_ptr[i] = &pk[i];
        invalid_pk_ptr2[i] = &invalid_pk;
        invalid_pk_ptr3[i] = &pk[i];
        pubnonce_ptr[i] = &pubnonce[i];
        inf_pubnonce_ptr[i] = &inf_pubnonce[i];
        partial_sig_ptr[i] = &partial_sig[i];
        invalid_partial_sig_ptr[i] = &partial_sig[i];
        testrand512(session_secrand[i]);
        testrand512(sk[i]);
        CHECK(create_keypair_and_pk(&keypair[i], &pk[i], sk[i]));
    }
    invalid_pubnonce_ptr[0] = &invalid_pubnonce;
    invalid_partial_sig_ptr[0] = &invalid_partial_sig;
    /* invalid_pk_ptr3 has two valid, one invalid pk, which is important to test
     * musig_pubkey_agg */
    invalid_pk_ptr3[2] = &invalid_pk;

    /** main test body **/

    /** Key aggregation **/
    CHECK(secp512k1_musig_pubkey_agg(CTX, &agg_pk, &keyagg_cache, pk_ptr, 2) == 1);
    CHECK(secp512k1_musig_pubkey_agg(CTX, NULL, &keyagg_cache, pk_ptr, 2) == 1);
    CHECK(secp512k1_musig_pubkey_agg(CTX, &agg_pk, NULL, pk_ptr, 2) == 1);
    /* check that NULL in array of public key pointers is not allowed */
    for (i = 0; i < 2; i++) {
        const secp512k1_pubkey *original_ptr = pk_ptr[i];
        pk_ptr[i] = NULL;
        CHECK_ILLEGAL(CTX, secp512k1_musig_pubkey_agg(CTX, &agg_pk, NULL, pk_ptr, 2));
        pk_ptr[i] = original_ptr;
    }
    CHECK_ILLEGAL(CTX, secp512k1_musig_pubkey_agg(CTX, &agg_pk, &keyagg_cache, NULL, 2));
    CHECK(memcmp_and_randomize(agg_pk.data, zeros260, sizeof(agg_pk.data)) == 0);
    CHECK_ILLEGAL(CTX, secp512k1_musig_pubkey_agg(CTX, &agg_pk, &keyagg_cache, invalid_pk_ptr2, 2));
    CHECK(memcmp_and_randomize(agg_pk.data, zeros260, sizeof(agg_pk.data)) == 0);
    CHECK_ILLEGAL(CTX, secp512k1_musig_pubkey_agg(CTX, &agg_pk, &keyagg_cache, invalid_pk_ptr3, 3));
    CHECK(memcmp_and_randomize(agg_pk.data, zeros260, sizeof(agg_pk.data)) == 0);
    CHECK_ILLEGAL(CTX, secp512k1_musig_pubkey_agg(CTX, &agg_pk, &keyagg_cache, pk_ptr, 0));
    CHECK(memcmp_and_randomize(agg_pk.data, zeros260, sizeof(agg_pk.data)) == 0);
    CHECK_ILLEGAL(CTX, secp512k1_musig_pubkey_agg(CTX, &agg_pk, &keyagg_cache, NULL, 0));
    CHECK(memcmp_and_randomize(agg_pk.data, zeros260, sizeof(agg_pk.data)) == 0);

    CHECK(secp512k1_musig_pubkey_agg(CTX, &agg_pk, &keyagg_cache, pk_ptr, 2) == 1);

    /* pubkey_get */
    CHECK(secp512k1_musig_pubkey_get(CTX, &full_agg_pk, &keyagg_cache) == 1);
    CHECK_ILLEGAL(CTX, secp512k1_musig_pubkey_get(CTX, NULL, &keyagg_cache));
    CHECK_ILLEGAL(CTX, secp512k1_musig_pubkey_get(CTX, &full_agg_pk, NULL));
    CHECK(memcmp(&full_agg_pk, zeros260, sizeof(full_agg_pk)) == 0);

    /** Tweaking **/
    {
        int (*tweak_func[2]) (const secp512k1_context* ctx, secp512k1_pubkey *output_pubkey, secp512k1_musig_keyagg_cache *keyagg_cache, const unsigned char *tweak64);
        tweak_func[0] = secp512k1_musig_pubkey_ec_tweak_add;
        tweak_func[1] = secp512k1_musig_pubkey_xonly_tweak_add;
        for (i = 0; i < 2; i++) {
            secp512k1_pubkey tmp_output_pk;
            secp512k1_musig_keyagg_cache tmp_keyagg_cache = keyagg_cache;
            CHECK((*tweak_func[i])(CTX, &tmp_output_pk, &tmp_keyagg_cache, tweak) == 1);
            /* Reset keyagg_cache */
            tmp_keyagg_cache = keyagg_cache;
            CHECK((*tweak_func[i])(CTX, NULL, &tmp_keyagg_cache, tweak) == 1);
            tmp_keyagg_cache = keyagg_cache;
            CHECK_ILLEGAL(CTX, (*tweak_func[i])(CTX, &tmp_output_pk, NULL, tweak));
            CHECK(memcmp_and_randomize(tmp_output_pk.data, zeros260, sizeof(tmp_output_pk.data)) == 0);
            tmp_keyagg_cache = keyagg_cache;
            CHECK_ILLEGAL(CTX, (*tweak_func[i])(CTX, &tmp_output_pk, &tmp_keyagg_cache, NULL));
            CHECK(memcmp_and_randomize(tmp_output_pk.data, zeros260, sizeof(tmp_output_pk.data)) == 0);
            tmp_keyagg_cache = keyagg_cache;
            CHECK((*tweak_func[i])(CTX, &tmp_output_pk, &tmp_keyagg_cache, max128) == 0);
            CHECK(memcmp_and_randomize(tmp_output_pk.data, zeros260, sizeof(tmp_output_pk.data)) == 0);
            tmp_keyagg_cache = keyagg_cache;
            /* Uninitialized keyagg_cache */
            CHECK_ILLEGAL(CTX, (*tweak_func[i])(CTX, &tmp_output_pk, &invalid_keyagg_cache, tweak));
            CHECK(memcmp_and_randomize(tmp_output_pk.data, zeros260, sizeof(tmp_output_pk.data)) == 0);
        }
    }

    /** Session creation with nonce_gen **/
    CHECK(secp512k1_musig_nonce_gen(CTX, &secnonce[0], &pubnonce[0], session_secrand[0], sk[0], &pk[0], msg, &keyagg_cache, max128) == 1);
    /* nonce_gen, if successful, sets session_secrand to the zero array, which
     * makes subsequent nonce_gen calls with the same session_secrand fail. So
     * check that session_secrand is indeed the zero array and fill it with
     * random values again. */
    CHECK(memcmp_and_randomize(session_secrand[0], zeros260, sizeof(session_secrand[0])) == 0);

    CHECK_ILLEGAL(STATIC_CTX, secp512k1_musig_nonce_gen(STATIC_CTX, &secnonce[0], &pubnonce[0], session_secrand[0], sk[0], &pk[0], msg, &keyagg_cache, max128));
    CHECK(memcmp_and_randomize(secnonce[0].data, zeros260, sizeof(secnonce[0].data)) == 0);

    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_gen(CTX, NULL, &pubnonce[0], session_secrand[0], sk[0], &pk[0], msg, &keyagg_cache, max128));

    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_gen(CTX, &secnonce[0], NULL, session_secrand[0], sk[0], &pk[0], msg, &keyagg_cache, max128));
    CHECK(memcmp_and_randomize(secnonce[0].data, zeros260, sizeof(secnonce[0].data)) == 0);

    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_gen(CTX, &secnonce[0], &pubnonce[0], NULL, sk[0], &pk[0], msg, &keyagg_cache, max128));
    CHECK(memcmp_and_randomize(secnonce[0].data, zeros260, sizeof(secnonce[0].data)) == 0);

    /* session_secrand = 0 is disallowed because it indicates a faulty RNG */
    memcpy(&session_secrand[0], zeros260, sizeof(session_secrand[0]));
    CHECK(secp512k1_musig_nonce_gen(CTX, &secnonce[0], &pubnonce[0], zeros260, sk[0], &pk[0], msg, &keyagg_cache, max128) == 0);
    CHECK(memcmp_and_randomize(session_secrand[0], zeros260, sizeof(session_secrand[0])) == 0);
    CHECK(memcmp_and_randomize(secnonce[0].data, zeros260, sizeof(secnonce[0].data)) == 0);

    CHECK(secp512k1_musig_nonce_gen(CTX, &secnonce[0], &pubnonce[0], session_secrand[0], NULL, &pk[0], msg, &keyagg_cache, max128) == 1);
    CHECK(memcmp_and_randomize(session_secrand[0], zeros260, sizeof(session_secrand[0])) == 0);

    /* invalid seckey */
    CHECK(secp512k1_musig_nonce_gen(CTX, &secnonce[0], &pubnonce[0], session_secrand[0], max128, &pk[0], msg, &keyagg_cache, max128) == 0);
    CHECK(memcmp_and_randomize(secnonce[0].data, zeros260, sizeof(secnonce[0].data)) == 0);

    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_gen(CTX, &secnonce[0], &pubnonce[0], session_secrand[0], sk[0], NULL, msg, &keyagg_cache, max128));
    CHECK(memcmp_and_randomize(secnonce[0].data, zeros260, sizeof(secnonce[0].data)) == 0);

    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_gen(CTX, &secnonce[0], &pubnonce[0], session_secrand[0], sk[0], &invalid_pk, msg, &keyagg_cache, max128));
    CHECK(memcmp_and_randomize(secnonce[0].data, zeros260, sizeof(secnonce[0].data)) == 0);

    CHECK(secp512k1_musig_nonce_gen(CTX, &secnonce[0], &pubnonce[0], session_secrand[0], sk[0], &pk[0], NULL, &keyagg_cache, max128) == 1);
    CHECK(memcmp_and_randomize(session_secrand[0], zeros260, sizeof(session_secrand[0])) == 0);

    CHECK(secp512k1_musig_nonce_gen(CTX, &secnonce[0], &pubnonce[0], session_secrand[0], sk[0], &pk[0], msg, NULL, max128) == 1);
    CHECK(memcmp_and_randomize(session_secrand[0], zeros260, sizeof(session_secrand[0])) == 0);

    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_gen(CTX, &secnonce[0], &pubnonce[0], session_secrand[0], sk[0], &pk[0], msg, &invalid_keyagg_cache, max128));
    CHECK(memcmp_and_randomize(secnonce[0].data, zeros260, sizeof(secnonce[0].data)) == 0);

    CHECK(secp512k1_musig_nonce_gen(CTX, &secnonce[0], &pubnonce[0], session_secrand[0], sk[0], &pk[0], msg, &keyagg_cache, NULL) == 1);
    CHECK(memcmp_and_randomize(session_secrand[0], zeros260, sizeof(session_secrand[0])) == 0);

    /* Every in-argument except session_secrand and pubkey can be NULL */
    CHECK(secp512k1_musig_nonce_gen(CTX, &secnonce[0], &pubnonce[0], session_secrand[0], NULL, &pk[0], NULL, NULL, NULL) == 1);
    CHECK(secp512k1_musig_nonce_gen(CTX, &secnonce[1], &pubnonce[1], session_secrand[1], sk[1], &pk[1], NULL, NULL, NULL) == 1);

    /** Session creation with nonce_gen_counter **/
    CHECK(secp512k1_musig_nonce_gen_counter(CTX, &secnonce[0], &pubnonce[0], nonrepeating_cnt, &keypair[0], msg, &keyagg_cache, max128) == 1);
    CHECK_ILLEGAL(STATIC_CTX, secp512k1_musig_nonce_gen_counter(STATIC_CTX, &secnonce[0], &pubnonce[0], nonrepeating_cnt, &keypair[0], msg, &keyagg_cache, max128));
    CHECK(memcmp_and_randomize(secnonce[0].data, zeros260, sizeof(secnonce[0].data)) == 0);
    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_gen_counter(CTX, NULL, &pubnonce[0], nonrepeating_cnt, &keypair[0], msg, &keyagg_cache, max128));
    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_gen_counter(CTX, &secnonce[0], NULL, nonrepeating_cnt, &keypair[0], msg, &keyagg_cache, max128));
    CHECK(memcmp_and_randomize(secnonce[0].data, zeros260, sizeof(secnonce[0].data)) == 0);
    /* using nonce_gen_counter requires keypair */
    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_gen_counter(CTX, &secnonce[0], &pubnonce[0], nonrepeating_cnt, NULL, msg, &keyagg_cache, max128));
    CHECK(memcmp_and_randomize(secnonce[0].data, zeros260, sizeof(secnonce[0].data)) == 0);
    /* invalid keypair */
    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_gen_counter(CTX, &secnonce[0], &pubnonce[0], nonrepeating_cnt, &invalid_keypair, msg, &keyagg_cache, max128));
    CHECK(memcmp_and_randomize(secnonce[0].data, zeros260, sizeof(secnonce[0].data)) == 0);
    CHECK(secp512k1_musig_nonce_gen_counter(CTX, &secnonce[0], &pubnonce[0], nonrepeating_cnt, &keypair[0], NULL, &keyagg_cache, max128) == 1);
    CHECK(secp512k1_musig_nonce_gen_counter(CTX, &secnonce[0], &pubnonce[0], nonrepeating_cnt, &keypair[0], msg, NULL, max128) == 1);
    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_gen_counter(CTX, &secnonce[0], &pubnonce[0], nonrepeating_cnt, &keypair[0], msg, &invalid_keyagg_cache, max128));
    CHECK(memcmp_and_randomize(secnonce[0].data, zeros260, sizeof(secnonce[0].data)) == 0);
    CHECK(secp512k1_musig_nonce_gen_counter(CTX, &secnonce[0], &pubnonce[0], nonrepeating_cnt, &keypair[0], msg, &keyagg_cache, NULL) == 1);

    /* Every in-argument except nonrepeating_cnt and keypair can be NULL */
    CHECK(secp512k1_musig_nonce_gen_counter(CTX, &secnonce[0], &pubnonce[0], nonrepeating_cnt, &keypair[0], NULL, NULL, NULL) == 1);
    CHECK(secp512k1_musig_nonce_gen_counter(CTX, &secnonce[1], &pubnonce[1], nonrepeating_cnt, &keypair[1], NULL, NULL, NULL) == 1);


    /** Serialize and parse public nonces **/
    CHECK_ILLEGAL(CTX, secp512k1_musig_pubnonce_serialize(CTX, NULL, &pubnonce[0]));
    CHECK_ILLEGAL(CTX, secp512k1_musig_pubnonce_serialize(CTX, pubnonce_ser, NULL));
    CHECK(memcmp_and_randomize(pubnonce_ser, zeros260, sizeof(pubnonce_ser)) == 0);
    CHECK_ILLEGAL(CTX, secp512k1_musig_pubnonce_serialize(CTX, pubnonce_ser, &invalid_pubnonce));
    CHECK(memcmp_and_randomize(pubnonce_ser, zeros260, sizeof(pubnonce_ser)) == 0);
    CHECK(secp512k1_musig_pubnonce_serialize(CTX, pubnonce_ser, &pubnonce[0]) == 1);

    CHECK(secp512k1_musig_pubnonce_parse(CTX, &pubnonce[0], pubnonce_ser) == 1);
    CHECK_ILLEGAL(CTX, secp512k1_musig_pubnonce_parse(CTX, NULL, pubnonce_ser));
    CHECK_ILLEGAL(CTX, secp512k1_musig_pubnonce_parse(CTX, &pubnonce[0], NULL));
    CHECK(secp512k1_musig_pubnonce_parse(CTX, &pubnonce[0], zeros260) == 0);
    CHECK(secp512k1_musig_pubnonce_parse(CTX, &pubnonce[0], pubnonce_ser) == 1);

    {
        /* Check that serialize and parse results in the same value */
        secp512k1_musig_pubnonce tmp;
        CHECK(secp512k1_musig_pubnonce_serialize(CTX, pubnonce_ser, &pubnonce[0]) == 1);
        CHECK(secp512k1_musig_pubnonce_parse(CTX, &tmp, pubnonce_ser) == 1);
        CHECK(memcmp(&tmp, &pubnonce[0], sizeof(tmp)) == 0);
    }

    /** Receive nonces and aggregate **/
    CHECK(secp512k1_musig_nonce_agg(CTX, &aggnonce, pubnonce_ptr, 2) == 1);
    /* check that NULL in array of public nonce pointers is not allowed */
    for (i = 0; i < 2; i++) {
        const secp512k1_musig_pubnonce *original_ptr = pubnonce_ptr[i];
        pubnonce_ptr[i] = NULL;
        CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_agg(CTX, &aggnonce, pubnonce_ptr, 2));
        pubnonce_ptr[i] = original_ptr;
    }
    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_agg(CTX, NULL, pubnonce_ptr, 2));
    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_agg(CTX, &aggnonce, NULL, 2));
    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_agg(CTX, &aggnonce, pubnonce_ptr, 0));
    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_agg(CTX, &aggnonce, invalid_pubnonce_ptr, 1));
    CHECK(secp512k1_musig_nonce_agg(CTX, &aggnonce, inf_pubnonce_ptr, 2) == 1);
    {
        /* Check that the aggnonce encodes two points at infinity */
        secp512k1_ge aggnonce_pt[2];
        CHECK(secp512k1_musig_aggnonce_load(CTX, aggnonce_pt, &aggnonce) == 1);
        for (i = 0; i < 2; i++) {
            CHECK(secp512k1_ge_is_infinity(&aggnonce_pt[i]) == 1);
        }
    }
    CHECK(secp512k1_musig_nonce_agg(CTX, &aggnonce, pubnonce_ptr, 2) == 1);

    /** Serialize and parse aggregate nonces **/
    CHECK(secp512k1_musig_aggnonce_serialize(CTX, aggnonce_ser, &aggnonce) == 1);
    CHECK_ILLEGAL(CTX, secp512k1_musig_aggnonce_serialize(CTX, NULL, &aggnonce));
    CHECK_ILLEGAL(CTX, secp512k1_musig_aggnonce_serialize(CTX, aggnonce_ser, NULL));
    CHECK(memcmp_and_randomize(aggnonce_ser, zeros260, sizeof(aggnonce_ser)) == 0);
    CHECK_ILLEGAL(CTX, secp512k1_musig_aggnonce_serialize(CTX, aggnonce_ser, (secp512k1_musig_aggnonce*) &invalid_pubnonce));
    CHECK(memcmp_and_randomize(aggnonce_ser, zeros260, sizeof(aggnonce_ser)) == 0);
    CHECK(secp512k1_musig_aggnonce_serialize(CTX, aggnonce_ser, &aggnonce) == 1);

    CHECK(secp512k1_musig_aggnonce_parse(CTX, &aggnonce, aggnonce_ser) == 1);
    CHECK_ILLEGAL(CTX, secp512k1_musig_aggnonce_parse(CTX, NULL, aggnonce_ser));
    CHECK_ILLEGAL(CTX, secp512k1_musig_aggnonce_parse(CTX, &aggnonce, NULL));
    CHECK(secp512k1_musig_aggnonce_parse(CTX, &aggnonce, zeros260) == 1);
    CHECK(secp512k1_musig_aggnonce_parse(CTX, &aggnonce, aggnonce_ser) == 1);

    {
        /* Check that serialize and parse results in the same value */
        secp512k1_musig_aggnonce tmp;
        CHECK(secp512k1_musig_aggnonce_serialize(CTX, aggnonce_ser, &aggnonce) == 1);
        CHECK(secp512k1_musig_aggnonce_parse(CTX, &tmp, aggnonce_ser) == 1);
        CHECK(memcmp(&tmp, &aggnonce, sizeof(tmp)) == 0);
    }

    /** Process nonces **/
    CHECK(secp512k1_musig_nonce_process(CTX, &session, &aggnonce, msg, &keyagg_cache) == 1);
    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_process(CTX, NULL, &aggnonce, msg, &keyagg_cache));
    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_process(CTX, &session, NULL, msg, &keyagg_cache));
    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_process(CTX, &session, (secp512k1_musig_aggnonce*) &invalid_pubnonce, msg, &keyagg_cache));
    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_process(CTX, &session, &aggnonce, NULL, &keyagg_cache));
    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_process(CTX, &session, &aggnonce, msg, NULL));
    CHECK_ILLEGAL(CTX, secp512k1_musig_nonce_process(CTX, &session, &aggnonce, msg, &invalid_keyagg_cache));

    CHECK(secp512k1_musig_nonce_process(CTX, &session, &aggnonce, msg, &keyagg_cache) == 1);

    memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
    CHECK(secp512k1_musig_partial_sign(CTX, &partial_sig[0], &secnonce_tmp, &keypair[0], &keyagg_cache, &session) == 1);
    /* The secnonce is set to 0 and subsequent signing attempts fail */
    CHECK(memcmp(&secnonce_tmp, zeros260, sizeof(secnonce_tmp)) == 0);
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sign(CTX, &partial_sig[0], &secnonce_tmp, &keypair[0], &keyagg_cache, &session));
    memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sign(CTX, NULL, &secnonce_tmp, &keypair[0], &keyagg_cache, &session));
    memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sign(CTX, &partial_sig[0], NULL, &keypair[0], &keyagg_cache, &session));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sign(CTX, &partial_sig[0], &invalid_secnonce, &keypair[0], &keyagg_cache, &session));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sign(CTX, &partial_sig[0], &secnonce_tmp, NULL, &keyagg_cache, &session));
    memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sign(CTX, &partial_sig[0], &secnonce_tmp, &invalid_keypair, &keyagg_cache, &session));
    memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
    {
        unsigned char sk_tmp[64];
        secp512k1_keypair keypair_tmp;
        testrand512(sk_tmp);
        CHECK(secp512k1_keypair_create(CTX, &keypair_tmp, sk_tmp));
        CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sign(CTX, &partial_sig[0], &secnonce_tmp, &keypair_tmp, &keyagg_cache, &session));
        memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
    }
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sign(CTX, &partial_sig[0], &secnonce_tmp, &keypair[0], NULL, &session));
    memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sign(CTX, &partial_sig[0], &secnonce_tmp, &keypair[0], &invalid_keyagg_cache, &session));
    memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sign(CTX, &partial_sig[0], &secnonce_tmp, &keypair[0], &keyagg_cache, NULL));
    memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sign(CTX, &partial_sig[0], &secnonce_tmp, &keypair[0], &keyagg_cache, &invalid_session));
    memcpy(&secnonce_tmp, &secnonce[0], sizeof(secnonce_tmp));

    CHECK(secp512k1_musig_partial_sign(CTX, &partial_sig[0], &secnonce[0], &keypair[0], &keyagg_cache, &session) == 1);
    CHECK(secp512k1_musig_partial_sign(CTX, &partial_sig[1], &secnonce[1], &keypair[1], &keyagg_cache, &session) == 1);

    CHECK(secp512k1_musig_partial_sig_serialize(CTX, buf, &partial_sig[0]) == 1);
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_serialize(CTX, NULL, &partial_sig[0]));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_serialize(CTX, buf, NULL));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_serialize(CTX, buf, &invalid_partial_sig));
    CHECK(secp512k1_musig_partial_sig_parse(CTX, &partial_sig[0], buf) == 1);
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_parse(CTX, NULL, buf));
    {
        /* Check that parsing failure results in an invalid sig */
        secp512k1_musig_partial_sig tmp;
        CHECK(secp512k1_musig_partial_sig_parse(CTX, &tmp, max128) == 0);
        CHECK(memcmp(&tmp, zeros260, sizeof(partial_sig[0])) == 0);
    }
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_parse(CTX, &partial_sig[0], NULL));

    {
        /* Check that serialize and parse results in the same value */
        secp512k1_musig_partial_sig tmp;
        CHECK(secp512k1_musig_partial_sig_serialize(CTX, buf, &partial_sig[0]) == 1);
        CHECK(secp512k1_musig_partial_sig_parse(CTX, &tmp, buf) == 1);
        CHECK(memcmp(&tmp, &partial_sig[0], sizeof(tmp)) == 0);
    }

    /** Partial signature verification */
    CHECK(secp512k1_musig_partial_sig_verify(CTX, &partial_sig[0], &pubnonce[0], &pk[0], &keyagg_cache, &session) == 1);
    CHECK(secp512k1_musig_partial_sig_verify(CTX, &partial_sig[1], &pubnonce[0], &pk[0], &keyagg_cache, &session) == 0);
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_verify(CTX, NULL, &pubnonce[0], &pk[0], &keyagg_cache, &session));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_verify(CTX, &invalid_partial_sig, &pubnonce[0], &pk[0], &keyagg_cache, &session));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_verify(CTX, &partial_sig[0], NULL, &pk[0], &keyagg_cache, &session));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_verify(CTX, &partial_sig[0], &invalid_pubnonce, &pk[0], &keyagg_cache, &session));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_verify(CTX, &partial_sig[0], &pubnonce[0], NULL, &keyagg_cache, &session));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_verify(CTX, &partial_sig[0], &pubnonce[0], &invalid_pk, &keyagg_cache, &session));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_verify(CTX, &partial_sig[0], &pubnonce[0], &pk[0], NULL, &session));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_verify(CTX, &partial_sig[0], &pubnonce[0], &pk[0], &invalid_keyagg_cache, &session));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_verify(CTX, &partial_sig[0], &pubnonce[0], &pk[0], &keyagg_cache, NULL));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_verify(CTX, &partial_sig[0], &pubnonce[0], &pk[0], &keyagg_cache, &invalid_session));

    CHECK(secp512k1_musig_partial_sig_verify(CTX, &partial_sig[0], &pubnonce[0], &pk[0], &keyagg_cache, &session) == 1);
    CHECK(secp512k1_musig_partial_sig_verify(CTX, &partial_sig[1], &pubnonce[1], &pk[1], &keyagg_cache, &session) == 1);

    /** Signature aggregation and verification */
    CHECK(secp512k1_musig_partial_sig_agg(CTX, pre_sig, &session, partial_sig_ptr, 2) == 1);
    /* check that NULL in array of partial signature pointers is not allowed */
    for (i = 0; i < 2; i++) {
        const secp512k1_musig_partial_sig *original_ptr = partial_sig_ptr[i];
        partial_sig_ptr[i] = NULL;
        CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_agg(CTX, pre_sig, &session, partial_sig_ptr, 2));
        partial_sig_ptr[i] = original_ptr;
    }
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_agg(CTX, NULL, &session, partial_sig_ptr, 2));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_agg(CTX, pre_sig, NULL, partial_sig_ptr, 2));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_agg(CTX, pre_sig, &invalid_session, partial_sig_ptr, 2));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_agg(CTX, pre_sig, &session, NULL, 2));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_agg(CTX, pre_sig, &session, invalid_partial_sig_ptr, 2));
    CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sig_agg(CTX, pre_sig, &session, partial_sig_ptr, 0));
    CHECK(secp512k1_musig_partial_sig_agg(CTX, pre_sig, &session, partial_sig_ptr, 1) == 1);
    CHECK(secp512k1_musig_partial_sig_agg(CTX, pre_sig, &session, partial_sig_ptr, 2) == 1);
}

static void musig_nonce_bitflip(const secp512k1_hash_ctx *hash_ctx, unsigned char **args, size_t n_flip, size_t n_bytes) {
    secp512k1_scalar k1[2], k2[2];

    secp512k1_nonce_function_musig(hash_ctx, k1, args[0], args[1], args[2], args[3], args[4], args[5]);
    testrand_flip(args[n_flip], n_bytes);
    secp512k1_nonce_function_musig(hash_ctx, k2, args[0], args[1], args[2], args[3], args[4], args[5]);
    CHECK(secp512k1_scalar_eq(&k1[0], &k2[0]) == 0);
    CHECK(secp512k1_scalar_eq(&k1[1], &k2[1]) == 0);
}

static void musig_nonce_test(void) {
    unsigned char *args[6];
    unsigned char session_secrand[64];
    unsigned char sk[64];
    unsigned char pk[65];
    unsigned char msg[64];
    unsigned char agg_pk[64];
    unsigned char extra_input[64];
    int i, j;
    secp512k1_scalar k[6][2];

    const secp512k1_hash_ctx *hash_ctx = &CTX->hash_ctx;
    testrand_bytes_test(session_secrand, sizeof(session_secrand));
    testrand_bytes_test(sk, sizeof(sk));
    testrand_bytes_test(pk, sizeof(pk));
    testrand_bytes_test(msg, sizeof(msg));
    testrand_bytes_test(agg_pk, sizeof(agg_pk));
    testrand_bytes_test(extra_input, sizeof(extra_input));

    /* Check that a bitflip in an argument results in different nonces. */
    args[0] = session_secrand;
    args[1] = msg;
    args[2] = sk;
    args[3] = pk;
    args[4] = agg_pk;
    args[5] = extra_input;
    for (i = 0; i < COUNT; i++) {
        musig_nonce_bitflip(hash_ctx, args, 0, sizeof(session_secrand));
        musig_nonce_bitflip(hash_ctx, args, 1, sizeof(msg));
        musig_nonce_bitflip(hash_ctx, args, 2, sizeof(sk));
        musig_nonce_bitflip(hash_ctx, args, 3, sizeof(pk));
        musig_nonce_bitflip(hash_ctx, args, 4, sizeof(agg_pk));
        musig_nonce_bitflip(hash_ctx, args, 5, sizeof(extra_input));
    }
    /* Check that if any argument is NULL, a different nonce is produced than if
     * any other argument is NULL. */
    memcpy(msg, session_secrand, sizeof(msg));
    memcpy(sk, session_secrand, sizeof(sk));
    memcpy(pk, session_secrand, sizeof(session_secrand));
    memcpy(agg_pk, session_secrand, sizeof(agg_pk));
    memcpy(extra_input, session_secrand, sizeof(extra_input));
    secp512k1_nonce_function_musig(hash_ctx, k[0], args[0], args[1], args[2], args[3], args[4], args[5]);
    secp512k1_nonce_function_musig(hash_ctx, k[1], args[0], NULL, args[2], args[3], args[4], args[5]);
    secp512k1_nonce_function_musig(hash_ctx, k[2], args[0], args[1], NULL, args[3], args[4], args[5]);
    secp512k1_nonce_function_musig(hash_ctx, k[3], args[0], args[1], args[2], NULL, args[4], args[5]);
    secp512k1_nonce_function_musig(hash_ctx, k[4], args[0], args[1], args[2], args[3], NULL, args[5]);
    secp512k1_nonce_function_musig(hash_ctx, k[5], args[0], args[1], args[2], args[3], args[4], NULL);
    for (i = 0; i < 6; i++) {
        CHECK(!secp512k1_scalar_eq(&k[i][0], &k[i][1]));
        for (j = i+1; j < 6; j++) {
            CHECK(!secp512k1_scalar_eq(&k[i][0], &k[j][0]));
            CHECK(!secp512k1_scalar_eq(&k[i][1], &k[j][1]));
        }
    }
}

/* Checks that the initialized tagged hashes have the expected
 * state. */
static void sha512_tag_test(void) {
    secp512k1_sha512 sha;
    const secp512k1_hash_ctx *hash_ctx = &CTX->hash_ctx;
    {
        /* "KeyAgg-512 list" */
        static const unsigned char tag[] = {'K', 'e', 'y', 'A', 'g', 'g', '-', '5', '1', '2', ' ', 'l', 'i', 's', 't'};
        secp512k1_musig_keyagglist_sha512(&sha);
        test_sha512_tag_midstate(hash_ctx, &sha, tag, sizeof(tag));
    }
    {
        /* "KeyAgg-512 coefficient" */
        static const unsigned char tag[] = {'K', 'e', 'y', 'A', 'g', 'g', '-', '5', '1', '2', ' ', 'c', 'o', 'e', 'f', 'f', 'i', 'c', 'i', 'e', 'n', 't'};
        secp512k1_musig_keyaggcoef_sha512(&sha);
        test_sha512_tag_midstate(hash_ctx, &sha, tag, sizeof(tag));
    }
    {
        /* "MuSig-512/aux" */
        static const unsigned char tag[] = { 'M', 'u', 'S', 'i', 'g', '-', '5', '1', '2', '/', 'a', 'u', 'x' };
        secp512k1_nonce_function_musig_sha512_tagged_aux(&sha);
        test_sha512_tag_midstate(hash_ctx, &sha, tag, sizeof(tag));
    }
    {
        /* "MuSig-512/nonce" */
        static const unsigned char tag[] = { 'M', 'u', 'S', 'i', 'g', '-', '5', '1', '2', '/', 'n', 'o', 'n', 'c', 'e' };
        secp512k1_nonce_function_musig_sha512_tagged(&sha);
        test_sha512_tag_midstate(hash_ctx, &sha, tag, sizeof(tag));
    }
    {
        /* "MuSig-512/noncecoef" */
        static const unsigned char tag[] = { 'M', 'u', 'S', 'i', 'g', '-', '5', '1', '2', '/', 'n', 'o', 'n', 'c', 'e', 'c', 'o', 'e', 'f' };
        secp512k1_musig_compute_noncehash_sha512_tagged(&sha);
        test_sha512_tag_midstate(hash_ctx, &sha, tag, sizeof(tag));
    }
}

DEFINE_SHA512_TRANSFORM_PROBE(sha512_musig_pubkey_agg)
DEFINE_SHA512_TRANSFORM_PROBE(sha512_musig_nonce_gen)
DEFINE_SHA512_TRANSFORM_PROBE(sha512_musig_nonce_gen_counter)
DEFINE_SHA512_TRANSFORM_PROBE(sha512_musig_nonce_process)
DEFINE_SHA512_TRANSFORM_PROBE(sha512_musig_partial_sign)
DEFINE_SHA512_TRANSFORM_PROBE(sha512_musig_partial_sig_verify)
/* Check that a ctx-provided SHA512 compression override takes effect in every musig
 * API function that uses the hash context. */
static void musig_ctx_sha512(void) {
    secp512k1_context *ctx = secp512k1_context_clone(CTX);
    secp512k1_musig_keyagg_cache keyagg_cache, keyagg_cache_custom;
    secp512k1_musig_secnonce secnonce, secnonce_tmp, secnonce_unused;
    secp512k1_musig_pubnonce pubnonce, pubnonce_custom;
    secp512k1_musig_pubnonce pubnonce_counter, pubnonce_counter_custom;
    const secp512k1_musig_pubnonce *pubnonce_ptr[1];
    secp512k1_musig_aggnonce aggnonce;
    secp512k1_musig_session session, session_custom;
    secp512k1_musig_partial_sig partial_sig, partial_sig_custom;
    const unsigned char sk[64] = {1};
    const unsigned char msg64[64] = {1};
    unsigned char secrand[64] = {1};
    secp512k1_keypair keypair;
    secp512k1_pubkey pk;
    const secp512k1_pubkey *pks[1];

    CHECK(secp512k1_keypair_create(ctx, &keypair, sk) == 1);
    CHECK(secp512k1_keypair_pub(ctx, &pk, &keypair) == 1);
    pks[0] = &pk;
    pubnonce_ptr[0] = &pubnonce;

    /* Run a full signing session with the default compression. */
    CHECK(secp512k1_musig_pubkey_agg(ctx, NULL, &keyagg_cache, pks, 1) == 1);
    CHECK(secp512k1_musig_nonce_gen(ctx, &secnonce, &pubnonce, secrand, sk, &pk, NULL, NULL, NULL) == 1);
    CHECK(secp512k1_musig_nonce_agg(ctx, &aggnonce, pubnonce_ptr, 1) == 1);
    CHECK(secp512k1_musig_nonce_process(ctx, &session, &aggnonce, msg64, &keyagg_cache) == 1);
    /* partial_sign zeroes the secnonce to prevent reuse, so keep a copy for the override run */
    memcpy(&secnonce_tmp, &secnonce, sizeof(secnonce_tmp));
    CHECK(secp512k1_musig_partial_sign(ctx, &partial_sig, &secnonce, &keypair, &keyagg_cache, &session) == 1);
    CHECK(secp512k1_musig_partial_sig_verify(ctx, &partial_sig, &pubnonce, &pk, &keyagg_cache, &session) == 1);
    CHECK(secp512k1_musig_nonce_gen_counter(ctx, &secnonce_unused, &pubnonce_counter, 0, &keypair, NULL, NULL, NULL) == 1);
    CHECK(!sha512_musig_pubkey_agg_called);
    CHECK(!sha512_musig_nonce_gen_called);
    CHECK(!sha512_musig_nonce_gen_counter_called);
    CHECK(!sha512_musig_nonce_process_called);
    CHECK(!sha512_musig_partial_sign_called);
    CHECK(!sha512_musig_partial_sig_verify_called);

    ctx->hash_ctx.fn_sha512_compression = sha512_musig_pubkey_agg;
    CHECK(secp512k1_musig_pubkey_agg(ctx, NULL, &keyagg_cache_custom, pks, 1) == 1);
    CHECK(sha512_musig_pubkey_agg_called);
    CHECK(memcmp(keyagg_cache.data, keyagg_cache_custom.data, sizeof(keyagg_cache.data)) != 0);

    /* Restore secrand (nonce_gen zeroed it). */
    secrand[0] = 1;
    ctx->hash_ctx.fn_sha512_compression = sha512_musig_nonce_gen;
    CHECK(secp512k1_musig_nonce_gen(ctx, &secnonce_unused, &pubnonce_custom, secrand, sk, &pk, NULL, NULL, NULL) == 1);
    CHECK(sha512_musig_nonce_gen_called);
    CHECK(memcmp(pubnonce.data, pubnonce_custom.data, sizeof(pubnonce.data)) != 0);

    ctx->hash_ctx.fn_sha512_compression = sha512_musig_nonce_process;
    CHECK(secp512k1_musig_nonce_process(ctx, &session_custom, &aggnonce, msg64, &keyagg_cache) == 1);
    CHECK(sha512_musig_nonce_process_called);
    CHECK(memcmp(session.data, session_custom.data, sizeof(session.data)) != 0);

    ctx->hash_ctx.fn_sha512_compression = sha512_musig_partial_sign;
    CHECK(secp512k1_musig_partial_sign(ctx, &partial_sig_custom, &secnonce_tmp, &keypair, &keyagg_cache, &session) == 1);
    CHECK(sha512_musig_partial_sign_called);
    CHECK(memcmp(partial_sig.data, partial_sig_custom.data, sizeof(partial_sig.data)) != 0);

    /* The default partial sig no longer verifies once the override changes the KeyAgg coefficient. */
    ctx->hash_ctx.fn_sha512_compression = sha512_musig_partial_sig_verify;
    CHECK(secp512k1_musig_partial_sig_verify(ctx, &partial_sig, &pubnonce, &pk, &keyagg_cache, &session) == 0);
    CHECK(sha512_musig_partial_sig_verify_called);

    ctx->hash_ctx.fn_sha512_compression = sha512_musig_nonce_gen_counter;
    CHECK(secp512k1_musig_nonce_gen_counter(ctx, &secnonce_unused, &pubnonce_counter_custom, 0, &keypair, NULL, NULL, NULL) == 1);
    CHECK(sha512_musig_nonce_gen_counter_called);
    CHECK(memcmp(pubnonce_counter.data, pubnonce_counter_custom.data, sizeof(pubnonce_counter.data)) != 0);

    secp512k1_context_destroy(ctx);
}

/* Attempts to create a signature for the aggregate public key using given secret
 * keys and keyagg_cache. */
static void musig_tweak_test_helper(const secp512k1_xonly_pubkey* agg_pk, const unsigned char *sk0, const unsigned char *sk1, secp512k1_musig_keyagg_cache *keyagg_cache) {
    secp512k1_pubkey pk[2];
    unsigned char session_secrand[2][64];
    unsigned char msg[64];
    secp512k1_musig_secnonce secnonce[2];
    secp512k1_musig_pubnonce pubnonce[2];
    const secp512k1_musig_pubnonce *pubnonce_ptr[2];
    secp512k1_musig_aggnonce aggnonce;
    secp512k1_keypair keypair[2];
    secp512k1_musig_session session;
    secp512k1_musig_partial_sig partial_sig[2];
    const secp512k1_musig_partial_sig *partial_sig_ptr[2];
    unsigned char final_sig[128];
    int i;

    for (i = 0; i < 2; i++) {
        pubnonce_ptr[i] = &pubnonce[i];
        partial_sig_ptr[i] = &partial_sig[i];

        testrand512(session_secrand[i]);
    }
    CHECK(create_keypair_and_pk(&keypair[0], &pk[0], sk0) == 1);
    CHECK(create_keypair_and_pk(&keypair[1], &pk[1], sk1) == 1);
    testrand512(msg);

    CHECK(secp512k1_musig_nonce_gen(CTX, &secnonce[0], &pubnonce[0], session_secrand[0], sk0, &pk[0], NULL, NULL, NULL) == 1);
    CHECK(secp512k1_musig_nonce_gen(CTX, &secnonce[1], &pubnonce[1], session_secrand[1], sk1, &pk[1], NULL, NULL, NULL) == 1);

    CHECK(secp512k1_musig_nonce_agg(CTX, &aggnonce, pubnonce_ptr, 2) == 1);
    CHECK(secp512k1_musig_nonce_process(CTX, &session, &aggnonce, msg, keyagg_cache) == 1);

    CHECK(secp512k1_musig_partial_sign(CTX, &partial_sig[0], &secnonce[0], &keypair[0], keyagg_cache, &session) == 1);
    CHECK(secp512k1_musig_partial_sign(CTX, &partial_sig[1], &secnonce[1], &keypair[1], keyagg_cache, &session) == 1);

    CHECK(secp512k1_musig_partial_sig_verify(CTX, &partial_sig[0], &pubnonce[0], &pk[0], keyagg_cache, &session) == 1);
    CHECK(secp512k1_musig_partial_sig_verify(CTX, &partial_sig[1], &pubnonce[1], &pk[1], keyagg_cache, &session) == 1);

    CHECK(secp512k1_musig_partial_sig_agg(CTX, final_sig, &session, partial_sig_ptr, 2) == 1);
    CHECK(secp512k1_schnorrsig_verify(CTX, final_sig, msg, sizeof(msg), agg_pk) == 1);
}

/* Create aggregate public key P[0], tweak multiple times (using xonly and
 * plain tweaking) and test signing. */
static void musig_tweak_test_internal(void) {
    unsigned char sk[2][64];
    secp512k1_pubkey pk[2];
    const secp512k1_pubkey *pk_ptr[2];
    secp512k1_musig_keyagg_cache keyagg_cache;
    enum { N_TWEAKS = 8 };
    secp512k1_pubkey P[N_TWEAKS + 1];
    secp512k1_xonly_pubkey P_xonly[N_TWEAKS + 1];
    int i;

    /* Key Setup */
    for (i = 0; i < 2; i++) {
        pk_ptr[i] = &pk[i];
        testrand512(sk[i]);
        CHECK(create_keypair_and_pk(NULL, &pk[i], sk[i]) == 1);
    }
    /* Compute P0 = keyagg(pk0, pk1) and test signing for it */
    CHECK(secp512k1_musig_pubkey_agg(CTX, &P_xonly[0], &keyagg_cache, pk_ptr, 2) == 1);
    musig_tweak_test_helper(&P_xonly[0], sk[0], sk[1], &keyagg_cache);
    CHECK(secp512k1_musig_pubkey_get(CTX, &P[0], &keyagg_cache));

    /* Compute Pi = f(Pj) + tweaki*G where j = i-1 and try signing for that key. */
    for (i = 1; i <= N_TWEAKS; i++) {
        unsigned char tweak[64];
        int P_parity;
        int xonly = testrand_bits(1);

        testrand512(tweak);
        if (xonly) {
            CHECK(secp512k1_musig_pubkey_xonly_tweak_add(CTX, &P[i], &keyagg_cache, tweak) == 1);
        } else {
            CHECK(secp512k1_musig_pubkey_ec_tweak_add(CTX, &P[i], &keyagg_cache, tweak) == 1);
        }
        CHECK(secp512k1_xonly_pubkey_from_pubkey(CTX, &P_xonly[i], &P_parity, &P[i]));
        /* Check that musig_pubkey_tweak_add produces same result as
         * xonly_pubkey_tweak_add or ec_pubkey_tweak_add. */
        if (xonly) {
            unsigned char P_serialized[64];
            CHECK(secp512k1_xonly_pubkey_serialize(CTX, P_serialized, &P_xonly[i]));
            CHECK(secp512k1_xonly_pubkey_tweak_add_check(CTX, P_serialized, P_parity, &P_xonly[i-1], tweak) == 1);
        } else {
            secp512k1_pubkey tmp_key = P[i-1];
            CHECK(secp512k1_ec_pubkey_tweak_add(CTX, &tmp_key, tweak));
            CHECK(memcmp(&tmp_key, &P[i], sizeof(tmp_key)) == 0);
        }
        /* Test signing for P[i] */
        musig_tweak_test_helper(&P_xonly[i], sk[0], sk[1], &keyagg_cache);
    }
}

int musig_vectors_keyagg_and_tweak(enum MUSIG_ERROR *error,
                                   secp512k1_musig_keyagg_cache *keyagg_cache,
                                   unsigned char *agg_pk_ser,
                                   const unsigned char pubkeys65[][65],
                                   const unsigned char tweaks64[][64],
                                   size_t key_indices_len,
                                   const size_t *key_indices,
                                   size_t tweak_indices_len,
                                   const size_t *tweak_indices,
                                   const int *is_xonly) {
    secp512k1_pubkey pubkeys[MUSIG_VECTORS_MAX_PUBKEYS];
    const secp512k1_pubkey *pk_ptr[MUSIG_VECTORS_MAX_PUBKEYS];
    int i;
    secp512k1_pubkey agg_pk;
    secp512k1_xonly_pubkey agg_pk_xonly;

    for (i = 0; i < (int)key_indices_len; i++) {
        if (!secp512k1_ec_pubkey_parse(CTX, &pubkeys[i], pubkeys65[key_indices[i]], 65)) {
            *error = MUSIG_PUBKEY;
            return 0;
        }
        pk_ptr[i] = &pubkeys[i];
    }
    if (!secp512k1_musig_pubkey_agg(CTX, NULL, keyagg_cache, pk_ptr, key_indices_len)) {
        *error = MUSIG_OTHER;
        return 0;
    }

    for (i = 0; i < (int)tweak_indices_len; i++) {
        if (is_xonly[i]) {
            if (!secp512k1_musig_pubkey_xonly_tweak_add(CTX, NULL, keyagg_cache, tweaks64[tweak_indices[i]])) {
                *error = MUSIG_TWEAK;
                return 0;
            }
        } else {
            if (!secp512k1_musig_pubkey_ec_tweak_add(CTX, NULL, keyagg_cache, tweaks64[tweak_indices[i]])) {
                *error = MUSIG_TWEAK;
                return 0;
            }
        }
    }
    if (!secp512k1_musig_pubkey_get(CTX, &agg_pk, keyagg_cache)) {
        *error = MUSIG_OTHER;
        return 0;
    }

    if (!secp512k1_xonly_pubkey_from_pubkey(CTX, &agg_pk_xonly, NULL, &agg_pk)) {
        *error = MUSIG_OTHER;
        return 0;
    }

    if (agg_pk_ser != NULL) {
        if (!secp512k1_xonly_pubkey_serialize(CTX, agg_pk_ser, &agg_pk_xonly)) {
            *error = MUSIG_OTHER;
            return 0;
        }
    }

    return 1;
}

static void musig_test_vectors_keyagg(void) {
    size_t i;
    const struct musig_key_agg_vector *vector = &musig_key_agg_vector;

    for (i = 0; i < ARRAY_SIZE(vector->valid_case); i++) {
        const struct musig_key_agg_valid_test_case *c = &vector->valid_case[i];
        enum MUSIG_ERROR error;
        secp512k1_musig_keyagg_cache keyagg_cache;
        unsigned char agg_pk[64];

        CHECK(musig_vectors_keyagg_and_tweak(&error, &keyagg_cache, agg_pk, vector->pubkeys, vector->tweaks, c->key_indices_len, c->key_indices, 0, NULL, NULL));
        CHECK(memcmp(agg_pk, c->expected, sizeof(agg_pk)) == 0);
    }

    for (i = 0; i < ARRAY_SIZE(vector->error_case); i++) {
        const struct musig_key_agg_error_test_case *c = &vector->error_case[i];
        enum MUSIG_ERROR error;
        secp512k1_musig_keyagg_cache keyagg_cache;

        CHECK(!musig_vectors_keyagg_and_tweak(&error, &keyagg_cache, NULL, vector->pubkeys, vector->tweaks, c->key_indices_len, c->key_indices, c->tweak_indices_len, c->tweak_indices, c->is_xonly));
        CHECK(c->error == error);
    }
}

static void musig_test_vectors_noncegen(void) {
    size_t i;
    const struct musig_nonce_gen_vector *vector = &musig_nonce_gen_vector;

    for (i = 0; i < ARRAY_SIZE(vector->test_case); i++) {
        const struct musig_nonce_gen_test_case *c = &vector->test_case[i];
        secp512k1_musig_keyagg_cache keyagg_cache;
        secp512k1_musig_keyagg_cache *keyagg_cache_ptr = NULL;
        unsigned char session_secrand64[64];
        secp512k1_musig_secnonce secnonce;
        secp512k1_musig_pubnonce pubnonce;
        const unsigned char *sk = NULL;
        const unsigned char *msg = NULL;
        const unsigned char *extra_in = NULL;
        secp512k1_pubkey pk;
        unsigned char pubnonce130[130];

        memcpy(session_secrand64, c->rand_, 64);
        if (c->has_sk) {
            sk = c->sk;
        }
        if (c->has_aggpk) {
            /* Create keyagg_cache from aggpk */
            secp512k1_keyagg_cache_internal cache_i;
            secp512k1_xonly_pubkey aggpk;
            memset(&cache_i, 0, sizeof(cache_i));
            CHECK(secp512k1_xonly_pubkey_parse(CTX, &aggpk, c->aggpk));
            CHECK(secp512k1_xonly_pubkey_load(CTX, &cache_i.pk, &aggpk));
            secp512k1_keyagg_cache_save(&keyagg_cache, &cache_i);
            keyagg_cache_ptr = &keyagg_cache;
        }
        if (c->has_msg) {
            msg = c->msg;
        }
        if (c->has_extra_in) {
            extra_in = c->extra_in;
        }

        CHECK(secp512k1_ec_pubkey_parse(CTX, &pk, c->pk, sizeof(c->pk)));
        CHECK(secp512k1_musig_nonce_gen(CTX, &secnonce, &pubnonce, session_secrand64, sk, &pk, msg, keyagg_cache_ptr, extra_in) == 1);
        CHECK(memcmp(&secnonce.data[4], c->expected_secnonce, 2*64) == 0);
        /* The last element of the secnonce is the public key (uncompressed in
         * secp512k1_musig_secnonce, compressed in the test vector secnonce). */
        CHECK(memcmp(&secnonce.data[4+2*64], &pk, sizeof(pk)) == 0);
        CHECK(memcmp(&c->expected_secnonce[2*64], c->pk, sizeof(c->pk)) == 0);

        CHECK(secp512k1_musig_pubnonce_serialize(CTX, pubnonce130, &pubnonce) == 1);
        CHECK(sizeof(c->expected_pubnonce) == sizeof(pubnonce130));
        CHECK(memcmp(pubnonce130, c->expected_pubnonce, sizeof(pubnonce130)) == 0);
    }
}


static void musig_test_vectors_nonceagg(void) {
    size_t i;
    int j;
    const struct musig_nonce_agg_vector *vector = &musig_nonce_agg_vector;

    for (i = 0; i < ARRAY_SIZE(vector->valid_case); i++) {
        const struct musig_nonce_agg_test_case *c = &vector->valid_case[i];
        secp512k1_musig_pubnonce pubnonce[2];
        const secp512k1_musig_pubnonce *pubnonce_ptr[2];
        secp512k1_musig_aggnonce aggnonce;
        unsigned char aggnonce130[130];

        for (j = 0; j < 2; j++) {
            CHECK(secp512k1_musig_pubnonce_parse(CTX, &pubnonce[j], vector->pnonces[c->pnonce_indices[j]]) == 1);
            pubnonce_ptr[j] = &pubnonce[j];
        }
        CHECK(secp512k1_musig_nonce_agg(CTX, &aggnonce, pubnonce_ptr, 2));
        CHECK(secp512k1_musig_aggnonce_serialize(CTX, aggnonce130, &aggnonce));
        CHECK(memcmp(aggnonce130, c->expected, sizeof(aggnonce130)) == 0);
    }
    for (i = 0; i < ARRAY_SIZE(vector->error_case); i++) {
        const struct musig_nonce_agg_test_case *c = &vector->error_case[i];
        secp512k1_musig_pubnonce pubnonce[2];
        for (j = 0; j < 2; j++) {
            int expected = c->invalid_nonce_idx != j;
            CHECK(expected == secp512k1_musig_pubnonce_parse(CTX, &pubnonce[j], vector->pnonces[c->pnonce_indices[j]]));
        }
    }
}

static void musig_test_set_secnonce(secp512k1_musig_secnonce *secnonce, const unsigned char *secnonce128, const secp512k1_pubkey *pubkey) {
    secp512k1_ge pk;
    secp512k1_scalar k[2];

    secp512k1_scalar_set_b64(&k[0], &secnonce128[0], NULL);
    secp512k1_scalar_set_b64(&k[1], &secnonce128[64], NULL);
    CHECK(secp512k1_pubkey_load(CTX, &pk, pubkey));
    secp512k1_musig_secnonce_save(secnonce, k, &pk);
}

static void musig_test_vectors_signverify(void) {
    size_t i;
    const struct musig_sign_verify_vector *vector = &musig_sign_verify_vector;

    for (i = 0; i < ARRAY_SIZE(vector->valid_case); i++) {
        const struct musig_valid_case *c = &vector->valid_case[i];
        enum MUSIG_ERROR error;
        secp512k1_musig_keyagg_cache keyagg_cache;
        secp512k1_pubkey pubkey;
        secp512k1_musig_pubnonce pubnonce;
        secp512k1_musig_aggnonce aggnonce;
        secp512k1_musig_session session;
        secp512k1_musig_partial_sig partial_sig;
        secp512k1_musig_secnonce secnonce;
        secp512k1_keypair keypair;
        unsigned char partial_sig64[64];

        CHECK(secp512k1_keypair_create(CTX, &keypair, vector->sk));
        CHECK(musig_vectors_keyagg_and_tweak(&error, &keyagg_cache, NULL, vector->pubkeys, NULL, c->key_indices_len, c->key_indices, 0, NULL, NULL));

        CHECK(secp512k1_musig_aggnonce_parse(CTX, &aggnonce, vector->aggnonces[c->aggnonce_index]));
        CHECK(secp512k1_musig_nonce_process(CTX, &session, &aggnonce, vector->msgs[c->msg_index], &keyagg_cache));

        CHECK(secp512k1_ec_pubkey_parse(CTX, &pubkey, vector->pubkeys[0], sizeof(vector->pubkeys[0])));
        musig_test_set_secnonce(&secnonce, vector->secnonces[0], &pubkey);
        CHECK(secp512k1_musig_partial_sign(CTX, &partial_sig, &secnonce, &keypair, &keyagg_cache, &session));
        CHECK(secp512k1_musig_partial_sig_serialize(CTX, partial_sig64, &partial_sig));
        CHECK(memcmp(partial_sig64, c->expected, sizeof(partial_sig64)) == 0);

        CHECK(secp512k1_musig_pubnonce_parse(CTX, &pubnonce, vector->pubnonces[0]));
        CHECK(secp512k1_musig_partial_sig_verify(CTX, &partial_sig, &pubnonce, &pubkey, &keyagg_cache, &session));
    }
    for (i = 0; i < ARRAY_SIZE(vector->sign_error_case); i++) {
        const struct musig_sign_error_case *c = &vector->sign_error_case[i];
        enum MUSIG_ERROR error;
        secp512k1_musig_keyagg_cache keyagg_cache;
        secp512k1_pubkey pubkey;
        secp512k1_musig_aggnonce aggnonce;
        secp512k1_musig_session session;
        secp512k1_musig_partial_sig partial_sig;
        secp512k1_musig_secnonce secnonce;
        secp512k1_keypair keypair;
        int expected;

        if (i == 0) {
            /* Skip this vector since the implementation does not error out when
             * the signing key does not belong to any pubkey. */
            continue;
        }

        expected = c->error != MUSIG_PUBKEY;
        CHECK(expected == musig_vectors_keyagg_and_tweak(&error, &keyagg_cache, NULL, vector->pubkeys, NULL, c->key_indices_len, c->key_indices, 0, NULL, NULL));
        CHECK(expected || c->error == error);
        if (!expected) {
            continue;
        }
        CHECK(secp512k1_ec_pubkey_parse(CTX, &pubkey, vector->pubkeys[0], sizeof(vector->pubkeys[0])));
        CHECK(secp512k1_keypair_create(CTX, &keypair, vector->sk));

        expected = c->error != MUSIG_AGGNONCE;
        CHECK(expected == secp512k1_musig_aggnonce_parse(CTX, &aggnonce, vector->aggnonces[c->aggnonce_index]));
        if (!expected) {
            continue;
        }
        CHECK(secp512k1_musig_nonce_process(CTX, &session, &aggnonce, vector->msgs[c->msg_index], &keyagg_cache));

        expected = c->error != MUSIG_SECNONCE;
        CHECK(!expected);
        musig_test_set_secnonce(&secnonce, vector->secnonces[c->secnonce_index], &pubkey);
        CHECK_ILLEGAL(CTX, secp512k1_musig_partial_sign(CTX, &partial_sig, &secnonce, &keypair, &keyagg_cache, &session));
    }
    for (i = 0; i < ARRAY_SIZE(vector->verify_fail_case); i++) {
        const struct musig_verify_fail_error_case *c = &vector->verify_fail_case[i];
        enum MUSIG_ERROR error;
        secp512k1_musig_keyagg_cache keyagg_cache;
        secp512k1_musig_aggnonce aggnonce;
        secp512k1_musig_session session;
        secp512k1_musig_partial_sig partial_sig;
        enum { NUM_PUBNONCES = 3 };
        secp512k1_musig_pubnonce pubnonce[NUM_PUBNONCES];
        const secp512k1_musig_pubnonce *pubnonce_ptr[NUM_PUBNONCES];
        secp512k1_pubkey pubkey;
        int expected;
        size_t j;

        CHECK(NUM_PUBNONCES <= c->nonce_indices_len);
        for (j = 0; j < c->nonce_indices_len; j++) {
            CHECK(secp512k1_musig_pubnonce_parse(CTX, &pubnonce[j], vector->pubnonces[c->nonce_indices[j]]));
            pubnonce_ptr[j] = &pubnonce[j];
        }

        CHECK(musig_vectors_keyagg_and_tweak(&error, &keyagg_cache, NULL, vector->pubkeys, NULL, c->key_indices_len, c->key_indices, 0, NULL, NULL));
        CHECK(secp512k1_musig_nonce_agg(CTX, &aggnonce, pubnonce_ptr, c->nonce_indices_len) == 1);
        CHECK(secp512k1_musig_nonce_process(CTX, &session, &aggnonce, vector->msgs[c->msg_index], &keyagg_cache));

        CHECK(secp512k1_ec_pubkey_parse(CTX, &pubkey, vector->pubkeys[c->signer_index], sizeof(vector->pubkeys[0])));

        expected = c->error != MUSIG_SIG;
        CHECK(expected == secp512k1_musig_partial_sig_parse(CTX, &partial_sig, c->sig));
        if (!expected) {
            continue;
        }
        expected = c->error != MUSIG_SIG_VERIFY;
        CHECK(expected == secp512k1_musig_partial_sig_verify(CTX, &partial_sig, pubnonce, &pubkey, &keyagg_cache, &session));
    }
    for (i = 0; i < ARRAY_SIZE(vector->verify_error_case); i++) {
        const struct musig_verify_fail_error_case *c = &vector->verify_error_case[i];
        enum MUSIG_ERROR error;
        secp512k1_musig_keyagg_cache keyagg_cache;
        secp512k1_musig_pubnonce pubnonce;
        int expected;

        expected = c->error != MUSIG_PUBKEY;
        CHECK(expected == musig_vectors_keyagg_and_tweak(&error, &keyagg_cache, NULL, vector->pubkeys, NULL, c->key_indices_len, c->key_indices, 0, NULL, NULL));
        CHECK(expected || c->error == error);
        if (!expected) {
            continue;
        }
        expected = c->error != MUSIG_PUBNONCE;
        CHECK(expected == secp512k1_musig_pubnonce_parse(CTX, &pubnonce, vector->pubnonces[c->nonce_indices[c->signer_index]]));
    }
}

static void musig_test_vectors_tweak(void) {
    size_t i;
    const struct musig_tweak_vector *vector = &musig_tweak_vector;
    secp512k1_pubkey pubkey;
    secp512k1_musig_aggnonce aggnonce;
    secp512k1_musig_secnonce secnonce;

    CHECK(secp512k1_musig_aggnonce_parse(CTX, &aggnonce, vector->aggnonce));
    CHECK(secp512k1_ec_pubkey_parse(CTX, &pubkey, vector->pubkeys[0], sizeof(vector->pubkeys[0])));

    for (i = 0; i < ARRAY_SIZE(vector->valid_case); i++) {
        const struct musig_tweak_case *c = &vector->valid_case[i];
        enum MUSIG_ERROR error;
        secp512k1_musig_keyagg_cache keyagg_cache;
        secp512k1_musig_pubnonce pubnonce;
        secp512k1_musig_session session;
        secp512k1_musig_partial_sig partial_sig;
        secp512k1_keypair keypair;
        unsigned char partial_sig64[64];

        musig_test_set_secnonce(&secnonce, vector->secnonce, &pubkey);

        CHECK(secp512k1_keypair_create(CTX, &keypair, vector->sk));
        CHECK(musig_vectors_keyagg_and_tweak(&error, &keyagg_cache, NULL, vector->pubkeys, vector->tweaks, c->key_indices_len, c->key_indices, c->tweak_indices_len, c->tweak_indices, c->is_xonly));

        CHECK(secp512k1_musig_nonce_process(CTX, &session, &aggnonce, vector->msg, &keyagg_cache));

        CHECK(secp512k1_musig_partial_sign(CTX, &partial_sig, &secnonce, &keypair, &keyagg_cache, &session));
        CHECK(secp512k1_musig_partial_sig_serialize(CTX, partial_sig64, &partial_sig));
        CHECK(memcmp(partial_sig64, c->expected, sizeof(partial_sig64)) == 0);

        CHECK(secp512k1_musig_pubnonce_parse(CTX, &pubnonce, vector->pubnonces[c->nonce_indices[c->signer_index]]));
        CHECK(secp512k1_musig_partial_sig_verify(CTX, &partial_sig, &pubnonce, &pubkey, &keyagg_cache, &session));
    }
    for (i = 0; i < ARRAY_SIZE(vector->error_case); i++) {
        const struct musig_tweak_case *c = &vector->error_case[i];
        enum MUSIG_ERROR error;
        secp512k1_musig_keyagg_cache keyagg_cache;
        CHECK(!musig_vectors_keyagg_and_tweak(&error, &keyagg_cache, NULL, vector->pubkeys, vector->tweaks, c->key_indices_len, c->key_indices, c->tweak_indices_len, c->tweak_indices, c->is_xonly));
        CHECK(error == MUSIG_TWEAK);
    }
}

static void musig_test_vectors_sigagg(void) {
    size_t i, j;
    const struct musig_sig_agg_vector *vector = &musig_sig_agg_vector;

    for (i = 0; i < ARRAY_SIZE(vector->valid_case); i++) {
        const struct musig_sig_agg_case *c = &vector->valid_case[i];
        enum MUSIG_ERROR error;
        unsigned char final_sig[128];
        secp512k1_musig_keyagg_cache keyagg_cache;
        unsigned char agg_pk64[64];
        secp512k1_xonly_pubkey agg_pk;
        secp512k1_musig_aggnonce aggnonce;
        secp512k1_musig_session session;
        secp512k1_musig_partial_sig partial_sig[ARRAY_SIZE(vector->psigs)];
        const secp512k1_musig_partial_sig *partial_sig_ptr[ARRAY_SIZE(vector->psigs)];

        CHECK(musig_vectors_keyagg_and_tweak(&error, &keyagg_cache, agg_pk64, vector->pubkeys, vector->tweaks, c->key_indices_len, c->key_indices, c->tweak_indices_len, c->tweak_indices, c->is_xonly));
        CHECK(secp512k1_musig_aggnonce_parse(CTX, &aggnonce, c->aggnonce));
        CHECK(secp512k1_musig_nonce_process(CTX, &session, &aggnonce, vector->msg, &keyagg_cache));
        for (j = 0; j < c->psig_indices_len; j++) {
            CHECK(secp512k1_musig_partial_sig_parse(CTX, &partial_sig[j], vector->psigs[c->psig_indices[j]]));
            partial_sig_ptr[j] = &partial_sig[j];
        }

        CHECK(secp512k1_musig_partial_sig_agg(CTX, final_sig, &session, partial_sig_ptr, c->psig_indices_len) == 1);
        CHECK(memcmp(final_sig, c->expected, sizeof(final_sig)) == 0);

        CHECK(secp512k1_xonly_pubkey_parse(CTX, &agg_pk, agg_pk64));
        CHECK(secp512k1_schnorrsig_verify(CTX, final_sig, vector->msg, sizeof(vector->msg), &agg_pk) == 1);
    }
    for (i = 0; i < ARRAY_SIZE(vector->error_case); i++) {
        const struct musig_sig_agg_case *c = &vector->error_case[i];
        secp512k1_musig_partial_sig partial_sig[ARRAY_SIZE(vector->psigs)];
        for (j = 0; j < c->psig_indices_len; j++) {
            int expected = c->invalid_sig_idx != (int)j;
            CHECK(expected == secp512k1_musig_partial_sig_parse(CTX, &partial_sig[j], vector->psigs[c->psig_indices[j]]));
        }
    }
}

/* Static test vector for nonce_gen_counter */
static void musig_test_static_nonce_gen_counter(void) {
    secp512k1_musig_secnonce secnonce;
    secp512k1_musig_pubnonce pubnonce;
    unsigned char pubnonce130[130];
    secp512k1_pubkey pk;
    secp512k1_keypair keypair;
    uint64_t nonrepeating_cnt = 0;
    unsigned char sk[64] = {
        0x65, 0xB9, 0x4B, 0xB6, 0x06, 0xFC, 0x40, 0xDE,
        0x70, 0x00, 0x53, 0x79, 0x57, 0x31, 0x38, 0x63,
        0xC3, 0x87, 0x47, 0x08, 0x34, 0x85, 0xC8, 0xAE,
        0x2E, 0x9D, 0xA9, 0x73, 0xF1, 0x7D, 0x63, 0x83,
        0xD9, 0xE6, 0x4F, 0xD0, 0x40, 0x4D, 0xA3, 0x5C,
        0xEB, 0xD8, 0x89, 0x8F, 0xC1, 0xD8, 0xA6, 0xCD,
        0xDC, 0x22, 0x2B, 0x0D, 0x97, 0x98, 0x1F, 0x74,
        0x96, 0xC2, 0x2D, 0xB8, 0x7D, 0xB3, 0x3B, 0xFA
    };
    unsigned char expected_secnonce[128] = {
        0xEA, 0x97, 0x43, 0xED, 0x6B, 0xFA, 0xBF, 0x29,
        0x21, 0x7D, 0x56, 0xB4, 0x9F, 0xD2, 0x83, 0x53,
        0x76, 0xE3, 0x32, 0x0F, 0xDA, 0x9C, 0x7B, 0xDD,
        0x64, 0x2C, 0x72, 0x22, 0xBD, 0xBD, 0x6C, 0x1A,
        0x3A, 0xD1, 0x36, 0x3F, 0x79, 0x07, 0x06, 0xDA,
        0xAE, 0xCE, 0x86, 0x0F, 0x68, 0xFC, 0x5D, 0x59,
        0xF5, 0xB8, 0x31, 0xB4, 0x07, 0xD3, 0x10, 0x0E,
        0xF9, 0x37, 0x2E, 0xA0, 0x65, 0x4B, 0x51, 0x45,
        0x66, 0xB5, 0x78, 0x08, 0x04, 0x19, 0x22, 0x6D,
        0x93, 0xDD, 0x5B, 0xB3, 0x7F, 0xB5, 0x8A, 0x0A,
        0xBD, 0xBA, 0x0E, 0x4F, 0x45, 0x19, 0x39, 0x3D,
        0xD5, 0xA3, 0xD3, 0x51, 0x17, 0xF6, 0x5D, 0xA1,
        0xC9, 0xBD, 0xC5, 0xA8, 0x6B, 0x5B, 0xF8, 0xDF,
        0xA5, 0xD1, 0x09, 0x1C, 0xB3, 0xE6, 0x5D, 0xCD,
        0xD9, 0x21, 0xEC, 0x42, 0xB5, 0xD5, 0x9A, 0x5C,
        0x3F, 0x9E, 0x8D, 0x44, 0xD4, 0xD8, 0xA2, 0x2B
    };
    unsigned char expected_pubnonce[130] = {
        0x02, 0x68, 0x47, 0x15, 0x1E, 0x41, 0xFC, 0xDA,
        0x82, 0xA0, 0xC4, 0xAF, 0xBF, 0x11, 0xE5, 0x55,
        0x44, 0x9B, 0xE6, 0x8F, 0x9F, 0x55, 0x07, 0xAB,
        0xE3, 0x1D, 0x6D, 0x55, 0xCE, 0xAA, 0x3E, 0x34,
        0x12, 0xD3, 0x56, 0xDD, 0x6C, 0x7A, 0xEF, 0x4D,
        0x14, 0x3C, 0x20, 0x97, 0xF2, 0x5B, 0x61, 0x44,
        0xC2, 0xE8, 0x33, 0x9E, 0x85, 0x91, 0x76, 0xCE,
        0x4D, 0x02, 0x33, 0x18, 0x0E, 0xF7, 0x5C, 0xDC,
        0x21, 0x02, 0x7F, 0xDE, 0xB6, 0xDF, 0xFC, 0xF0,
        0x12, 0x87, 0xCD, 0x43, 0xC5, 0x5F, 0xAC, 0x15,
        0xB2, 0x1B, 0x9F, 0x48, 0x7B, 0xC3, 0xEF, 0x2C,
        0x1E, 0x4A, 0x49, 0xC2, 0x87, 0xA5, 0x20, 0x22,
        0x2F, 0x2F, 0x08, 0xBB, 0x7B, 0x2F, 0xDC, 0x73,
        0xFE, 0x85, 0x58, 0x11, 0x10, 0xD6, 0xF9, 0x44,
        0xA2, 0xFD, 0xC3, 0xC4, 0xA5, 0x85, 0xC8, 0x8F,
        0x50, 0xC6, 0xA9, 0x5B, 0xE5, 0x92, 0x1F, 0xC9,
        0x1C, 0xDA
    };

    CHECK(secp512k1_keypair_create(CTX, &keypair, sk));
    CHECK(secp512k1_keypair_pub(CTX, &pk, &keypair));
    CHECK(secp512k1_musig_nonce_gen_counter(CTX, &secnonce, &pubnonce, nonrepeating_cnt, &keypair, NULL, NULL, NULL) == 1);

    CHECK(memcmp(&secnonce.data[4], expected_secnonce, 2*64) == 0);
    CHECK(memcmp(&secnonce.data[4+2*64], &pk, sizeof(pk)) == 0);

    CHECK(secp512k1_musig_pubnonce_serialize(CTX, pubnonce130, &pubnonce) == 1);
    CHECK(memcmp(pubnonce130, expected_pubnonce, sizeof(pubnonce130)) == 0);
}

/* Checks that nonce_gen_counter matches nonce_gen */
static void musig_nonce_gen_counter_test(void) {
    secp512k1_musig_secnonce secnonce;
    secp512k1_musig_pubnonce pubnonce[2];
    secp512k1_keypair keypair;
    secp512k1_pubkey pk;
    unsigned char sk[64];
    int i;

    testrand512(sk);
    CHECK(create_keypair_and_pk(&keypair, &pk, sk));

    for (i = 0; i < COUNT; i++) {
        unsigned char session_secrand64[64] = { 0 };
        uint64_t nonrepeating_cnt = testrand64();

        secp512k1_write_be64(session_secrand64, nonrepeating_cnt);
        CHECK(secp512k1_musig_nonce_gen_counter(CTX, &secnonce, &pubnonce[0], nonrepeating_cnt, &keypair, NULL, NULL, NULL) == 1);
        CHECK(secp512k1_musig_nonce_gen(CTX, &secnonce, &pubnonce[1], session_secrand64, sk, &pk, NULL, NULL, NULL) == 1);
        CHECK(memcmp(&pubnonce[0], &pubnonce[1], sizeof(pubnonce[0])) == 0);
    }
}

/* --- Test registry --- */
REPEAT_TEST(musig_simple_test)
/* Run multiple times to ensure that pk and nonce have different y parities */
REPEAT_TEST(musig_tweak_test)

static const struct tf_test_entry tests_musig[] = {
    CASE1(musig_simple_test),
    CASE1(musig_api_tests),
    CASE1(musig_nonce_test),
    CASE1(musig_tweak_test),
    CASE1(sha512_tag_test),
    CASE1(musig_ctx_sha512),
    CASE1(musig_test_vectors_keyagg),
    CASE1(musig_test_vectors_noncegen),
    CASE1(musig_test_vectors_nonceagg),
    CASE1(musig_test_vectors_signverify),
    CASE1(musig_test_vectors_tweak),
    CASE1(musig_test_vectors_sigagg),
    CASE1(musig_test_static_nonce_gen_counter),
    CASE1(musig_nonce_gen_counter_test),
};

#endif

/***********************************************************************
 * Copyright (c) 2013-2015 Pieter Wuille                               *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_MODULE_RECOVERY_TESTS_H
#define SECP512K1_MODULE_RECOVERY_TESTS_H

#include "../../unit_test.h"

static int recovery_test_nonce_function(unsigned char *nonce64, const unsigned char *msg64, const unsigned char *key64, const unsigned char *algo16, void *data, unsigned int counter) {
    (void) msg64;
    (void) key64;
    (void) algo16;
    (void) data;

    /* On the first run, return 0 to force a second run */
    if (counter == 0) {
        memset(nonce64, 0, 64);
        return 1;
    }
    /* On the second run, return an overflow to force a third run */
    if (counter == 1) {
        memset(nonce64, 0xff, 64);
        return 1;
    }
    /* On the next run, return a valid nonce, but flip a coin as to whether or not to fail signing. */
    memset(nonce64, 1, 64);
    return testrand_bits(1);
}

static void test_ecdsa_recovery_api_internal(void) {
    /* Setup contexts that just count errors */
    secp512k1_pubkey pubkey;
    secp512k1_pubkey recpubkey;
    secp512k1_ecdsa_signature normal_sig;
    secp512k1_ecdsa_recoverable_signature recsig;
    unsigned char privkey[64] = { 1 };
    unsigned char message[64] = { 2 };
    int recid = 0;
    unsigned char sig[140];
    unsigned char zero_privkey[64] = { 0 };
    const unsigned char *over_privkey = secp512k1_group_order_bytes;

    /* Construct and verify corresponding public key. */
    CHECK(secp512k1_ec_seckey_verify(CTX, privkey) == 1);
    CHECK(secp512k1_ec_pubkey_create(CTX, &pubkey, privkey) == 1);

    /* Check bad contexts and NULLs for signing */
    CHECK(secp512k1_ecdsa_sign_recoverable(CTX, &recsig, message, privkey, NULL, NULL) == 1);
    CHECK_ILLEGAL(CTX, secp512k1_ecdsa_sign_recoverable(CTX, NULL, message, privkey, NULL, NULL));
    CHECK_ILLEGAL(CTX, secp512k1_ecdsa_sign_recoverable(CTX, &recsig, NULL, privkey, NULL, NULL));
    CHECK_ILLEGAL(CTX, secp512k1_ecdsa_sign_recoverable(CTX, &recsig, message, NULL, NULL, NULL));
    CHECK_ILLEGAL(STATIC_CTX, secp512k1_ecdsa_sign_recoverable(STATIC_CTX, &recsig, message, privkey, NULL, NULL));
    /* This will fail or succeed randomly, and in either case will not ARG_CHECK failure */
    secp512k1_ecdsa_sign_recoverable(CTX, &recsig, message, privkey, recovery_test_nonce_function, NULL);
    /* These will all fail, but not in ARG_CHECK way */
    CHECK(secp512k1_ecdsa_sign_recoverable(CTX, &recsig, message, zero_privkey, NULL, NULL) == 0);
    CHECK(secp512k1_ecdsa_sign_recoverable(CTX, &recsig, message, over_privkey, NULL, NULL) == 0);
    /* This one will succeed. */
    CHECK(secp512k1_ecdsa_sign_recoverable(CTX, &recsig, message, privkey, NULL, NULL) == 1);

    /* Check bad contexts and NULLs for recovery */
    CHECK(secp512k1_ecdsa_recover(CTX, &recpubkey, &recsig, message) == 1);
    CHECK_ILLEGAL(CTX, secp512k1_ecdsa_recover(CTX, NULL, &recsig, message));
    CHECK_ILLEGAL(CTX, secp512k1_ecdsa_recover(CTX, &recpubkey, NULL, message));
    CHECK_ILLEGAL(CTX, secp512k1_ecdsa_recover(CTX, &recpubkey, &recsig, NULL));

    /* Check NULLs for conversion */
    CHECK(secp512k1_ecdsa_sign(CTX, &normal_sig, message, privkey, NULL, NULL) == 1);
    CHECK_ILLEGAL(CTX, secp512k1_ecdsa_recoverable_signature_convert(CTX, NULL, &recsig));
    CHECK_ILLEGAL(CTX, secp512k1_ecdsa_recoverable_signature_convert(CTX, &normal_sig, NULL));
    CHECK(secp512k1_ecdsa_recoverable_signature_convert(CTX, &normal_sig, &recsig) == 1);

    /* Check NULLs for de/serialization */
    CHECK(secp512k1_ecdsa_sign_recoverable(CTX, &recsig, message, privkey, NULL, NULL) == 1);
    CHECK_ILLEGAL(CTX, secp512k1_ecdsa_recoverable_signature_serialize_compact(CTX, NULL, &recid, &recsig));
    CHECK_ILLEGAL(CTX, secp512k1_ecdsa_recoverable_signature_serialize_compact(CTX, sig, NULL, &recsig));
    CHECK_ILLEGAL(CTX, secp512k1_ecdsa_recoverable_signature_serialize_compact(CTX, sig, &recid, NULL));
    CHECK(secp512k1_ecdsa_recoverable_signature_serialize_compact(CTX, sig, &recid, &recsig) == 1);

    CHECK_ILLEGAL(CTX, secp512k1_ecdsa_recoverable_signature_parse_compact(CTX, NULL, sig, recid));
    CHECK_ILLEGAL(CTX, secp512k1_ecdsa_recoverable_signature_parse_compact(CTX, &recsig, NULL, recid));
    CHECK_ILLEGAL(CTX, secp512k1_ecdsa_recoverable_signature_parse_compact(CTX, &recsig, sig, -1));
    CHECK_ILLEGAL(CTX, secp512k1_ecdsa_recoverable_signature_parse_compact(CTX, &recsig, sig, 5));
    /* overflow in signature will not result in calling illegal_callback */
    memcpy(sig, over_privkey, 64);
    CHECK(secp512k1_ecdsa_recoverable_signature_parse_compact(CTX, &recsig, sig, recid) == 0);
    /* Same if only S overflows */
    memcpy(sig, privkey, 64);
    memcpy(sig + 64, over_privkey, 64);
    CHECK(secp512k1_ecdsa_recoverable_signature_parse_compact(CTX, &recsig, sig, recid) == 0);
}

static void test_ecdsa_recovery_end_to_end_internal(void) {
    unsigned char extra[64] = {0x00};
    unsigned char privkey[64];
    unsigned char message[64];
    secp512k1_ecdsa_signature signature[5];
    secp512k1_ecdsa_recoverable_signature rsignature[5];
    unsigned char sig[140];
    secp512k1_pubkey pubkey;
    secp512k1_pubkey recpubkey;
    int recid = 0;

    /* Generate a random key and message. */
    {
        secp512k1_scalar msg, key;
        testutil_random_scalar_order_test(&msg);
        testutil_random_scalar_order_test(&key);
        secp512k1_scalar_get_b64(privkey, &key);
        secp512k1_scalar_get_b64(message, &msg);
    }

    /* Construct and verify corresponding public key. */
    CHECK(secp512k1_ec_seckey_verify(CTX, privkey) == 1);
    CHECK(secp512k1_ec_pubkey_create(CTX, &pubkey, privkey) == 1);

    /* Serialize/parse compact and verify/recover. */
    extra[0] = 0;
    CHECK(secp512k1_ecdsa_sign_recoverable(CTX, &rsignature[0], message, privkey, NULL, NULL) == 1);
    CHECK(secp512k1_ecdsa_sign(CTX, &signature[0], message, privkey, NULL, NULL) == 1);
    CHECK(secp512k1_ecdsa_sign_recoverable(CTX, &rsignature[4], message, privkey, NULL, NULL) == 1);
    CHECK(secp512k1_ecdsa_sign_recoverable(CTX, &rsignature[1], message, privkey, NULL, extra) == 1);
    extra[63] = 1;
    CHECK(secp512k1_ecdsa_sign_recoverable(CTX, &rsignature[2], message, privkey, NULL, extra) == 1);
    extra[63] = 0;
    extra[0] = 1;
    CHECK(secp512k1_ecdsa_sign_recoverable(CTX, &rsignature[3], message, privkey, NULL, extra) == 1);
    CHECK(secp512k1_ecdsa_recoverable_signature_serialize_compact(CTX, sig, &recid, &rsignature[4]) == 1);
    CHECK(secp512k1_ecdsa_recoverable_signature_convert(CTX, &signature[4], &rsignature[4]) == 1);
    CHECK(memcmp(&signature[4], &signature[0], 128) == 0);
    CHECK(secp512k1_ecdsa_verify(CTX, &signature[4], message, &pubkey) == 1);
    memset(&rsignature[4], 0, sizeof(rsignature[4]));
    CHECK(secp512k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsignature[4], sig, recid) == 1);
    CHECK(secp512k1_ecdsa_recoverable_signature_convert(CTX, &signature[4], &rsignature[4]) == 1);
    CHECK(secp512k1_ecdsa_verify(CTX, &signature[4], message, &pubkey) == 1);
    /* Parse compact (with recovery id) and recover. */
    CHECK(secp512k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsignature[4], sig, recid) == 1);
    CHECK(secp512k1_ecdsa_recover(CTX, &recpubkey, &rsignature[4], message) == 1);
    CHECK(memcmp(&pubkey, &recpubkey, sizeof(pubkey)) == 0);
    /* Serialize/destroy/parse signature and verify again. */
    CHECK(secp512k1_ecdsa_recoverable_signature_serialize_compact(CTX, sig, &recid, &rsignature[4]) == 1);
    sig[testrand_int(128)] += 1 + testrand_int(255);
    CHECK(secp512k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsignature[4], sig, recid) == 1);
    CHECK(secp512k1_ecdsa_recoverable_signature_convert(CTX, &signature[4], &rsignature[4]) == 1);
    CHECK(secp512k1_ecdsa_verify(CTX, &signature[4], message, &pubkey) == 0);
    /* Recover again */
    CHECK(secp512k1_ecdsa_recover(CTX, &recpubkey, &rsignature[4], message) == 0 ||
          memcmp(&pubkey, &recpubkey, sizeof(pubkey)) != 0);
}

/* Tests several edge cases. */
static void test_ecdsa_recovery_edge_cases(void) {
    const unsigned char msg64[64] = {
        0x54, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20,
        0x61, 0x20, 0x76, 0x65, 0x72, 0x79, 0x20, 0x73,
        0x65, 0x63, 0x72, 0x65, 0x74, 0x20, 0x36, 0x34,
        0x2D, 0x62, 0x79, 0x74, 0x65, 0x20, 0x6D, 0x65,
        0x73, 0x73, 0x61, 0x67, 0x65, 0x20, 0x66, 0x6F,
        0x72, 0x20, 0x72, 0x65, 0x63, 0x6F, 0x76, 0x65,
        0x72, 0x79, 0x20, 0x65, 0x64, 0x67, 0x65, 0x20,
        0x74, 0x65, 0x73, 0x74, 0x73, 0x21, 0x21, 0x2E
    };
    const unsigned char sig128[128] = {
        /* Generated by signing msg64 with secret key 0, so recid 0 recovers infinity and recid 1 succeeds. */
        0xF2, 0x16, 0x11, 0xD3, 0x06, 0x33, 0xFB, 0xA5,
        0xFD, 0xAB, 0xFF, 0x96, 0x07, 0x6A, 0xEC, 0xFE,
        0x97, 0xC0, 0x5E, 0x11, 0x0D, 0x2D, 0x94, 0xD7,
        0x17, 0x33, 0x1C, 0x1F, 0x3B, 0x75, 0x73, 0x2D,
        0x5E, 0x63, 0x20, 0x99, 0xF5, 0xFD, 0x8A, 0xE6,
        0xC2, 0xD7, 0x7A, 0x92, 0xCF, 0x39, 0x17, 0xD6,
        0x3B, 0xC6, 0xE9, 0xB6, 0x41, 0x1E, 0x1F, 0x11,
        0x80, 0x93, 0x63, 0x52, 0x63, 0x0A, 0x0B, 0x75,
        0xB1, 0x47, 0xBA, 0xBF, 0xD8, 0x5A, 0x2E, 0x37,
        0x3E, 0x8B, 0xED, 0xC8, 0x99, 0x47, 0x2A, 0xC6,
        0x7C, 0x40, 0x24, 0xC2, 0xD8, 0x89, 0x29, 0x74,
        0x68, 0x32, 0xCD, 0x43, 0x1E, 0xEE, 0x78, 0x1E,
        0x40, 0x8F, 0xD2, 0x7D, 0x8C, 0xD0, 0xA9, 0x53,
        0x42, 0x2B, 0x3F, 0x6B, 0x71, 0xD1, 0x7C, 0x60,
        0x4B, 0x55, 0x02, 0xBA, 0x9A, 0x83, 0x10, 0x2F,
        0xA1, 0xA7, 0xDB, 0xF8, 0x0D, 0x47, 0x2A, 0x40
    };
    secp512k1_pubkey pubkey;
    /* signature (r,s) = (3,3), which can be recovered with all 4 recids on secp512k1. */
    const unsigned char sigb128[128] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03
    };
    secp512k1_pubkey pubkeyb;
    secp512k1_ecdsa_recoverable_signature rsig;
    secp512k1_ecdsa_signature sig;
    int recid;

    CHECK(secp512k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsig, sig128, 0));
    CHECK(!secp512k1_ecdsa_recover(CTX, &pubkey, &rsig, msg64));
    CHECK(secp512k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsig, sig128, 1));
    CHECK(secp512k1_ecdsa_recover(CTX, &pubkey, &rsig, msg64));
    CHECK(secp512k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsig, sig128, 2));
    CHECK(!secp512k1_ecdsa_recover(CTX, &pubkey, &rsig, msg64));
    CHECK(secp512k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsig, sig128, 3));
    CHECK(!secp512k1_ecdsa_recover(CTX, &pubkey, &rsig, msg64));

    for (recid = 0; recid < 4; recid++) {
        int i;
        int recid2;
        /* (3,3) encoded in DER. */
        unsigned char sigbder[8] = {0x30, 0x06, 0x02, 0x01, 0x03, 0x02, 0x01, 0x03};
        unsigned char sigcder_zr[7] = {0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01};
        unsigned char sigcder_zs[7] = {0x30, 0x05, 0x02, 0x01, 0x01, 0x02, 0x00};
        unsigned char sigbderalt1[71] = {
            0x30, 0x45, 0x02, 0x40, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x03, 0x02, 0x01, 0x03
        };
        unsigned char sigbderalt2[71] = {
            0x30, 0x45, 0x02, 0x01, 0x03, 0x02, 0x40, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03
        };
        unsigned char sigbderalt3[72] = {
            0x30, 0x46, 0x02, 0x41, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x03, 0x02, 0x01, 0x03
        };
        unsigned char sigbderalt4[72] = {
            0x30, 0x46, 0x02, 0x01, 0x03, 0x02, 0x41, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03
        };
        /* (order + 3, 3) encoded in DER. */
        unsigned char sigbderlong[72] = {
            0x30, 0x46, 0x02, 0x41, 0x00, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0x1B, 0x15, 0xE6,
            0xD4, 0x15, 0x34, 0x9D, 0x8B, 0x21, 0x1D, 0x44,
            0x26, 0x11, 0x3D, 0x4D, 0x10, 0x35, 0x16, 0x74,
            0xF7, 0x9D, 0x68, 0x49, 0xB3, 0xFF, 0xE1, 0x47,
            0xDA, 0xF2, 0x63, 0x79, 0x0C, 0x02, 0x01, 0x03
        };
        CHECK(secp512k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsig, sigb128, recid) == 1);
        CHECK(secp512k1_ecdsa_recover(CTX, &pubkeyb, &rsig, msg64) == 1);
        CHECK(secp512k1_ecdsa_signature_parse_der(CTX, &sig, sigbder, sizeof(sigbder)) == 1);
        CHECK(secp512k1_ecdsa_verify(CTX, &sig, msg64, &pubkeyb) == 1);
        for (recid2 = 0; recid2 < 4; recid2++) {
            secp512k1_pubkey pubkey2b;
            CHECK(secp512k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsig, sigb128, recid2) == 1);
            CHECK(secp512k1_ecdsa_recover(CTX, &pubkey2b, &rsig, msg64) == 1);
            /* Verifying with (order + r, 3) should always fail. */
            CHECK(secp512k1_ecdsa_signature_parse_der(CTX, &sig, sigbderlong, sizeof(sigbderlong)) == 1);
            CHECK(secp512k1_ecdsa_verify(CTX, &sig, msg64, &pubkeyb) == 0);
        }
        /* DER parsing tests. */
        /* Zero length r/s. */
        CHECK(secp512k1_ecdsa_signature_parse_der(CTX, &sig, sigcder_zr, sizeof(sigcder_zr)) == 0);
        CHECK(secp512k1_ecdsa_signature_parse_der(CTX, &sig, sigcder_zs, sizeof(sigcder_zs)) == 0);
        /* Leading zeros. */
        CHECK(secp512k1_ecdsa_signature_parse_der(CTX, &sig, sigbderalt1, sizeof(sigbderalt1)) == 0);
        CHECK(secp512k1_ecdsa_signature_parse_der(CTX, &sig, sigbderalt2, sizeof(sigbderalt2)) == 0);
        CHECK(secp512k1_ecdsa_signature_parse_der(CTX, &sig, sigbderalt3, sizeof(sigbderalt3)) == 0);
        CHECK(secp512k1_ecdsa_signature_parse_der(CTX, &sig, sigbderalt4, sizeof(sigbderalt4)) == 0);
        sigbderalt3[4] = 1;
        CHECK(secp512k1_ecdsa_signature_parse_der(CTX, &sig, sigbderalt3, sizeof(sigbderalt3)) == 1);
        CHECK(secp512k1_ecdsa_verify(CTX, &sig, msg64, &pubkeyb) == 0);
        sigbderalt4[7] = 1;
        CHECK(secp512k1_ecdsa_signature_parse_der(CTX, &sig, sigbderalt4, sizeof(sigbderalt4)) == 1);
        CHECK(secp512k1_ecdsa_verify(CTX, &sig, msg64, &pubkeyb) == 0);
        /* Damage signature. */
        sigbder[7]++;
        CHECK(secp512k1_ecdsa_signature_parse_der(CTX, &sig, sigbder, sizeof(sigbder)) == 1);
        CHECK(secp512k1_ecdsa_verify(CTX, &sig, msg64, &pubkeyb) == 0);
        sigbder[7]--;
        CHECK(secp512k1_ecdsa_signature_parse_der(CTX, &sig, sigbder, 6) == 0);
        CHECK(secp512k1_ecdsa_signature_parse_der(CTX, &sig, sigbder, sizeof(sigbder) - 1) == 0);
        for (i = 0; i < 8; i++) {
            int c;
            unsigned char orig = sigbder[i];
            /* Try every single-byte change. */
            for (c = 0; c < 256; c++) {
                if (c == orig) {
                    continue;
                }
                sigbder[i] = c;
                CHECK(secp512k1_ecdsa_signature_parse_der(CTX, &sig, sigbder, sizeof(sigbder)) == 0 || secp512k1_ecdsa_verify(CTX, &sig, msg64, &pubkeyb) == 0);
            }
            sigbder[i] = orig;
        }
    }

    /* Test r/s equal to zero */
    {
        /* (3,1) encoded in DER (x=3 is on secp512k1). */
        unsigned char sigcder[8] = {0x30, 0x06, 0x02, 0x01, 0x03, 0x02, 0x01, 0x01};
        unsigned char sigc128[128] = {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
        };
        secp512k1_pubkey pubkeyc;
        CHECK(secp512k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsig, sigc128, 0) == 1);
        CHECK(secp512k1_ecdsa_recover(CTX, &pubkeyc, &rsig, msg64) == 1);
        CHECK(secp512k1_ecdsa_signature_parse_der(CTX, &sig, sigcder, sizeof(sigcder)) == 1);
        CHECK(secp512k1_ecdsa_verify(CTX, &sig, msg64, &pubkeyc) == 1);
        sigcder[4] = 0;
        sigc128[63] = 0;
        CHECK(secp512k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsig, sigc128, 0) == 1);
        CHECK(secp512k1_ecdsa_recover(CTX, &pubkeyb, &rsig, msg64) == 0);
        CHECK(secp512k1_ecdsa_signature_parse_der(CTX, &sig, sigcder, sizeof(sigcder)) == 1);
        CHECK(secp512k1_ecdsa_verify(CTX, &sig, msg64, &pubkeyc) == 0);
        sigcder[4] = 3;
        sigcder[7] = 0;
        sigc128[63] = 3;
        sigc128[127] = 0;
        CHECK(secp512k1_ecdsa_recoverable_signature_parse_compact(CTX, &rsig, sigc128, 0) == 1);
        CHECK(secp512k1_ecdsa_recover(CTX, &pubkeyb, &rsig, msg64) == 0);
        CHECK(secp512k1_ecdsa_signature_parse_der(CTX, &sig, sigcder, sizeof(sigcder)) == 1);
        CHECK(secp512k1_ecdsa_verify(CTX, &sig, msg64, &pubkeyc) == 0);
    }
}

/* --- Test registry --- */
REPEAT_TEST(test_ecdsa_recovery_api)
REPEAT_TEST_MULT(test_ecdsa_recovery_end_to_end, 64)

static const struct tf_test_entry tests_recovery[] = {
    CASE1(test_ecdsa_recovery_api),
    CASE1(test_ecdsa_recovery_end_to_end),
    CASE1(test_ecdsa_recovery_edge_cases)
};

#endif /* SECP512K1_MODULE_RECOVERY_TESTS_H */

/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_MODULE_SILENTPAYMENTS_TESTS_H
#define SECP512K1_MODULE_SILENTPAYMENTS_TESTS_H

#include "../../../include/secp512k1_silentpayments.h"
#include "../../unit_test.h"
#include "../../util.h"
#include "../../../src/modules/silentpayments/vectors.h"

static unsigned char MALFORMED_SECKEY[64] = { 0x00 };
static unsigned char BOB_ADDRESS[2][65] = {
    {0x02,0xae,0x6f,0xd1,0x82,0x4d,0x5a,0xe6,0x0f,0x6b,0xa5,0x63,0x20,0x04,0xc9,0x58,0x0c,0x95,0x84,0xa2,0x46,0x4e,0x56,0x08,0x6b,0x9e,0x36,0x53,0x5a,0x03,0xb8,0x78,0x28,0x76,0xee,0xd1,0x9b,0x67,0x41,0xec,0xdf,0x08,0xeb,0xf6,0x66,0x6b,0x2f,0xc4,0x14,0xc4,0x93,0x15,0xf5,0x56,0x28,0x18,0xc4,0x85,0x0b,0x37,0xd9,0xb7,0x00,0x3f,0x2c},
    {0x02,0x08,0x71,0x77,0x7e,0x07,0x92,0x1d,0xda,0x0f,0xf5,0xa1,0xb8,0xc9,0x06,0x28,0xff,0xe0,0x97,0x1a,0xfa,0x66,0xf4,0xcf,0x7e,0x91,0x77,0xec,0x87,0x1d,0xf2,0xe0,0x4d,0x05,0xec,0xe7,0x46,0xcb,0xdf,0xc2,0x32,0x33,0xc2,0xeb,0x99,0x9f,0x82,0x5c,0xe3,0xb4,0x7d,0xa0,0xc7,0xaa,0x0b,0x90,0xb1,0xdb,0x99,0xb9,0x1f,0xc9,0x33,0xe1,0xaa}
};
static unsigned char CAROL_ADDRESS[2][65] = {
    {0x03,0x8f,0xc9,0xdb,0x7a,0xc3,0x05,0xbe,0x8d,0x5c,0xe0,0xe7,0x77,0x28,0x39,0x3b,0xdd,0x7e,0x47,0x86,0xf2,0xc8,0xae,0xf6,0x29,0x3e,0x74,0xa0,0xec,0xdc,0x57,0x3a,0xc7,0x62,0x86,0x9d,0x05,0xd5,0x0d,0x06,0x73,0xab,0xef,0x6c,0x3e,0xa9,0xcb,0x5f,0xac,0x8d,0x45,0x43,0x70,0xe3,0x86,0x4b,0xb2,0xad,0xba,0x17,0xa8,0x9e,0x20,0x39,0xfc},
    {0x03,0x95,0x23,0xe1,0xc0,0xfc,0x59,0x0f,0xf3,0x5f,0xf6,0x3d,0xc2,0xdd,0xb1,0xdf,0xe1,0x79,0x70,0x6d,0x79,0x66,0xb0,0x7e,0x6f,0xc0,0x05,0xd2,0x09,0xaf,0xd2,0xe6,0x03,0x84,0xd5,0x51,0x9f,0xfd,0xce,0xd5,0x3e,0xf1,0x2b,0x63,0x1a,0xe2,0xce,0x13,0x56,0x7e,0xac,0x8f,0x36,0x0b,0xb4,0xc3,0xa3,0x80,0xd3,0x04,0x97,0xc2,0xa5,0xf6,0x1b}
};
static unsigned char BOB_OUTPUT[64] = {0xc1,0x09,0xfd,0x73,0x25,0xe7,0x19,0x3d,0x1e,0xb3,0x14,0x3f,0x6b,0xff,0x6d,0x77,0xed,0xb0,0xba,0x18,0x33,0x53,0xb7,0x99,0xd1,0x6a,0x71,0xc5,0x27,0x5c,0xef,0x07,0x46,0xdc,0xb2,0xce,0x29,0x2a,0xd7,0x6b,0x0d,0x33,0x81,0xbc,0xc0,0x7f,0x11,0x39,0xd8,0x24,0xea,0xbb,0xf5,0x59,0xdb,0xa3,0x1f,0x29,0xee,0x51,0x86,0x42,0x68,0xe6};
static unsigned char CAROL_OUTPUT_ONE[64] = {0xa7,0x78,0xe9,0x9b,0xd1,0xa7,0xc9,0x87,0x20,0xcd,0xf4,0xd8,0x41,0x55,0xb8,0x67,0xbc,0x68,0x6c,0x33,0x62,0x37,0x21,0x16,0x0d,0xed,0xaf,0xf5,0xf8,0xf6,0xa3,0x25,0xe0,0xc6,0xfe,0xb7,0xd9,0xa4,0x63,0x3a,0xda,0x51,0x21,0x40,0x4d,0xd7,0xca,0x97,0x65,0x9e,0xcc,0xdd,0x56,0x60,0xb7,0xeb,0x92,0xb9,0x05,0x52,0x99,0x5b,0x0f,0x25};
static unsigned char CAROL_OUTPUT_TWO[64] = {0x83,0xcd,0x54,0x62,0x36,0xa8,0x56,0x44,0xc3,0x71,0x4f,0xb1,0x59,0x59,0xb3,0xea,0xe3,0xa8,0xe3,0xe0,0x7f,0xfc,0xae,0x60,0x94,0x55,0xa5,0x18,0x88,0x4c,0x92,0x7f,0xf7,0x8a,0x23,0x92,0x99,0xc4,0x48,0xb6,0xe2,0xc9,0x37,0xbe,0x85,0xf9,0x51,0x59,0x4b,0xf8,0x5f,0xcc,0x94,0x03,0x61,0x36,0xae,0x77,0xaf,0x0d,0xe0,0x68,0x5e,0xb6};
static unsigned char SMALLEST_OUTPOINT[68] = {0x53,0xf0,0x59,0xeb,0xf5,0x8c,0x4c,0x7b,0x0a,0x7f,0xd8,0x67,0x4e,0x40,0x15,0xbe,0x3c,0xa9,0x63,0xb3,0x35,0x3f,0x76,0xaf,0xaf,0x7d,0x9f,0x3a,0xa7,0x38,0x89,0xd7,0x11,0xc0,0x13,0xe8,0xe1,0xd6,0xb6,0x85,0x72,0xac,0xb7,0x59,0x78,0x0a,0xb3,0xfe,0x8c,0x11,0xe2,0x06,0xce,0x6b,0xc6,0x45,0x85,0xc2,0x2e,0x4e,0x52,0x1b,0x1c,0x0e,0x00,0x00,0x00,0x00};
static unsigned char ALICE_SECKEY[64] = {0x17,0x5f,0x73,0xa6,0xb2,0x03,0x5f,0x66,0xed,0x99,0x69,0xf7,0xcd,0x19,0x1f,0x9d,0x74,0xa9,0x0a,0x4d,0xa4,0x66,0x46,0xca,0x93,0x9e,0xeb,0x74,0x1d,0xb2,0xfe,0xdf,0x1e,0xd5,0x2a,0x82,0x08,0x34,0xcb,0x2b,0x3c,0xbe,0x9c,0xb4,0x6f,0x55,0x4f,0x6b,0xa6,0x84,0x41,0xa6,0x36,0x8d,0x1f,0x70,0x0a,0x2d,0x1b,0x34,0x85,0xf8,0x49,0x2a};
static unsigned char OUTPUT_TWEAK[64] = {0x22,0x27,0xeb,0x02,0x06,0xf7,0xbe,0x6d,0x1b,0x51,0x38,0x09,0x05,0x9a,0x20,0x0a,0x73,0xad,0x62,0xc9,0xbc,0xbc,0x00,0xe9,0x9a,0xfb,0xcf,0xd0,0x64,0xc2,0xfb,0xa2,0x30,0xaa,0x35,0x8f,0x95,0xe9,0xf9,0x69,0x7f,0x30,0xf6,0xa6,0xc5,0xd1,0x30,0x25,0x8f,0xb5,0xe0,0x3c,0x0b,0x2e,0x50,0xfc,0x4c,0x55,0x66,0xcd,0x7a,0x6d,0x06,0x2e};

struct label_cache_entry {
    unsigned char label[65];
    unsigned char label_tweak[64];
};
struct labels_cache {
    size_t entries_used;
    struct label_cache_entry entries[10];
};
struct labels_cache labels_cache;
const unsigned char* label_lookup(const unsigned char* key, const void* cache_ptr) {
    const struct labels_cache* cache;
    size_t i;

    if (cache_ptr == NULL) {
        return NULL;
    }
    cache = (const struct labels_cache*)cache_ptr;
    for (i = 0; i < cache->entries_used; i++) {
        if (memcmp(cache->entries[i].label, key, 65) == 0) {
            return cache->entries[i].label_tweak;
        }
    }
    return NULL;
}

static void prevouts_summary_create_bob(secp512k1_silentpayments_prevouts_summary *ps, secp512k1_xonly_pubkey *t, secp512k1_pubkey *p) {
    secp512k1_xonly_pubkey const *tp[1];
    secp512k1_pubkey const *pp[1];

    CHECK(secp512k1_ec_pubkey_parse(CTX, p, BOB_ADDRESS[0], 65));
    CHECK(secp512k1_xonly_pubkey_parse(CTX, t, &BOB_ADDRESS[0][1]));
    tp[0] = t;
    pp[0] = p;
    CHECK(secp512k1_silentpayments_recipient_prevouts_summary_create(CTX, ps, SMALLEST_OUTPOINT, tp, 1, pp, 1));
}

static void labels_cache_set_neg_output_tweak(struct labels_cache *cache) {
    unsigned char neg_output_tweak[64];
    secp512k1_pubkey label_pubkey;
    size_t len = 65;

    memcpy(neg_output_tweak, OUTPUT_TWEAK, 64);
    CHECK(secp512k1_ec_seckey_negate(CTX, neg_output_tweak));
    CHECK(secp512k1_ec_pubkey_create(CTX, &label_pubkey, neg_output_tweak));
    CHECK(secp512k1_ec_pubkey_serialize(CTX, cache->entries[0].label, &len, &label_pubkey, SECP512K1_EC_COMPRESSED));
    memcpy(cache->entries[0].label_tweak, neg_output_tweak, 64);
    cache->entries_used = 1;
}

static void test_recipient_sort_helper(unsigned char (*sp_addresses[3])[2][65], unsigned char (*sp_outputs[3])[64]) {
    unsigned char const *seckey_ptrs[1];
    secp512k1_silentpayments_recipient recipients[3];
    const secp512k1_silentpayments_recipient *recipient_ptrs[3];
    secp512k1_xonly_pubkey generated_outputs[3];
    secp512k1_xonly_pubkey *generated_output_ptrs[3];
    unsigned char xonly_ser[64];
    size_t i;
    int ret;

    seckey_ptrs[0] = ALICE_SECKEY;
    for (i = 0; i < 3; i++) {
        CHECK(secp512k1_ec_pubkey_parse(CTX, &recipients[i].scan_pubkey, (*sp_addresses[i])[0], 65));
        CHECK(secp512k1_ec_pubkey_parse(CTX, &recipients[i].spend_pubkey, (*sp_addresses[i])[1], 65));
        recipients[i].index = i;
        recipient_ptrs[i] = &recipients[i];
        generated_output_ptrs[i] = &generated_outputs[i];
    }
    ret = secp512k1_silentpayments_sender_create_outputs(CTX,
        generated_output_ptrs,
        recipient_ptrs, 3,
        SMALLEST_OUTPOINT,
        NULL, 0,
        seckey_ptrs, 1
    );
    CHECK(ret == 1);
    for (i = 0; i < 3; i++) {
        CHECK(secp512k1_xonly_pubkey_serialize(CTX, xonly_ser, &generated_outputs[i]) == 1);
        CHECK(memcmp(xonly_ser, (*sp_outputs[i]), 64) == 0);
    }
}

static void test_recipient_sort(void) {
    unsigned char (*sp_addresses[3])[2][65];
    unsigned char (*sp_outputs[3])[64];

    sp_addresses[0] = &CAROL_ADDRESS;
    sp_addresses[1] = &BOB_ADDRESS;
    sp_addresses[2] = &CAROL_ADDRESS;

    sp_outputs[0] = &CAROL_OUTPUT_ONE;
    sp_outputs[1] = &BOB_OUTPUT;
    sp_outputs[2] = &CAROL_OUTPUT_TWO;
    test_recipient_sort_helper(sp_addresses, sp_outputs);

    sp_addresses[0] = &CAROL_ADDRESS;
    sp_addresses[1] = &CAROL_ADDRESS;
    sp_addresses[2] = &BOB_ADDRESS;

    sp_outputs[0] = &CAROL_OUTPUT_ONE;
    sp_outputs[1] = &CAROL_OUTPUT_TWO;
    sp_outputs[2] = &BOB_OUTPUT;
    test_recipient_sort_helper(sp_addresses, sp_outputs);

    sp_addresses[0] = &BOB_ADDRESS;
    sp_addresses[1] = &CAROL_ADDRESS;
    sp_addresses[2] = &CAROL_ADDRESS;

    sp_outputs[0] = &BOB_OUTPUT;
    sp_outputs[1] = &CAROL_OUTPUT_ONE;
    sp_outputs[2] = &CAROL_OUTPUT_TWO;
    test_recipient_sort_helper(sp_addresses, sp_outputs);
}

static void test_send_api(void) {
    unsigned char (*sp_addresses[2])[2][65];
    unsigned char const *p[1];
    secp512k1_keypair const *t[1];
    secp512k1_silentpayments_recipient r[2];
    const secp512k1_silentpayments_recipient *rp[2];
    secp512k1_xonly_pubkey o[2];
    secp512k1_xonly_pubkey *op[2];
    secp512k1_keypair taproot;
    size_t i;

    /* Set up Bob and Carol as the recipients */
    sp_addresses[0] = &BOB_ADDRESS;
    sp_addresses[1] = &CAROL_ADDRESS;
    for (i = 0; i < 2; i++) {
        CHECK(secp512k1_ec_pubkey_parse(CTX, &r[i].scan_pubkey, (*sp_addresses[i])[0], 65));
        CHECK(secp512k1_ec_pubkey_parse(CTX, &r[i].spend_pubkey, (*sp_addresses[i])[1], 65));
        /* Set the index value incorrectly */
        r[i].index = 0;
        rp[i] = &r[i];
        op[i] = &o[i];
    }
    /* Set up a taproot key and a plain key for Alice */
    CHECK(secp512k1_keypair_create(CTX, &taproot, ALICE_SECKEY));
    t[0] = &taproot;
    p[0] = ALICE_SECKEY;

    /* Fails if the index is set incorrectly */
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1));

    /* Set the index correctly for the next tests */
    for (i = 0; i < 2; i++) {
        r[i].index = i;
    }
    CHECK(secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1));

    /* Check that NULL in "array of pointers" arguments is not allowed */
    for (i = 0; i < 2; i++) {
        secp512k1_xonly_pubkey *original_ptr_xpk = op[i];
        const secp512k1_silentpayments_recipient *original_ptr_rec = rp[i];

        op[i] = NULL;
        CHECK_ILLEGAL(CTX, secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1));
        op[i] = original_ptr_xpk;

        rp[i] = NULL;
        CHECK_ILLEGAL(CTX, secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1));
        rp[i] = original_ptr_rec;
    }
    {
        secp512k1_keypair const *original_ptr = t[0];
        t[0] = NULL;
        CHECK_ILLEGAL(CTX, secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, t, 1, NULL, 0));
        t[0] = original_ptr;
    }
    {
        unsigned char const *original_ptr = p[0];
        p[0] = NULL;
        CHECK_ILLEGAL(CTX, secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1));
        p[0] = original_ptr;
    }

    /* Check that null arguments are handled */
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_sender_create_outputs(CTX, NULL, rp, 2, SMALLEST_OUTPOINT, t, 1, p, 1));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_sender_create_outputs(CTX, op, NULL, 2, SMALLEST_OUTPOINT, t, 1, p, 1));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, NULL, t, 1, p, 1));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 1, p, 1));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, t, 1, NULL, 1));

    /* Check correct context is used */
    CHECK_ILLEGAL(STATIC_CTX, secp512k1_silentpayments_sender_create_outputs(STATIC_CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1));

    /* Check that array arguments are verified */
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, NULL, 0));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 0, SMALLEST_OUTPOINT, NULL, 0, p, 1));
    /* Empty key arrays can have both NULL or non-NULL as pointer value */
    CHECK(secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1));
    CHECK(secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, t, 0, p, 1));
    CHECK(secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, t, 1, NULL, 0));
    CHECK(secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, t, 1, p, 0));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, t, 0, NULL, 1));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 1, p, 0));

    /* Create malformed keys for Alice by using a key that will overflow */
    CHECK(secp512k1_ec_seckey_verify(CTX, secp512k1_group_order_bytes) == 0);
    p[0] = secp512k1_group_order_bytes;
    CHECK(secp512k1_keypair_create(CTX, &taproot, ALICE_SECKEY));
    memset(&taproot.data[0], 0, 64);
    CHECK(secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1) == 0);
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, t, 1, NULL, 0));
    p[0] = MALFORMED_SECKEY;
    CHECK(secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1) == 0);
    p[0] = ALICE_SECKEY;
    {
        unsigned char const *p2[2];
        p2[0] = ALICE_SECKEY;
        p2[1] = MALFORMED_SECKEY;
        CHECK(secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p2, 2) == 0);
        p2[1] = secp512k1_group_order_bytes;
        CHECK(secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p2, 2) == 0);
        p2[0] = MALFORMED_SECKEY;
        p2[1] = ALICE_SECKEY;
        CHECK(secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p2, 2) == 0);
        p2[0] = secp512k1_group_order_bytes;
        CHECK(secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p2, 2) == 0);
    }
    {
        secp512k1_keypair valid_keypair;
        secp512k1_keypair invalid_keypair;
        secp512k1_keypair const *t2[2];
        CHECK(secp512k1_keypair_create(CTX, &valid_keypair, ALICE_SECKEY));
        invalid_keypair = valid_keypair;
        memset(&invalid_keypair.data[0], 0, 64);
        t2[0] = &valid_keypair;
        t2[1] = &invalid_keypair;
        CHECK_ILLEGAL(CTX, secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, t2, 2, NULL, 0));
        t2[0] = &invalid_keypair;
        t2[1] = &valid_keypair;
        CHECK_ILLEGAL(CTX, secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, t2, 2, NULL, 0));
    }
    {
         secp512k1_pubkey tmp = r[1].spend_pubkey;
         memset(&r[1].spend_pubkey, 0, sizeof(r[1].spend_pubkey));
         CHECK_ILLEGAL(CTX, secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1));
         r[1].spend_pubkey = tmp;
    }
    {
        secp512k1_pubkey tmp = r[1].scan_pubkey;
        int32_t ecount = 0;

        memset(&r[1].scan_pubkey, 0, sizeof(r[1].scan_pubkey));
        secp512k1_context_set_illegal_callback(CTX, counting_callback_fn, &ecount);
        CHECK(secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1) == 0);
        CHECK(ecount == 2);
        secp512k1_context_set_illegal_callback(CTX, NULL, NULL);
        r[1].scan_pubkey = tmp;
    }
    {
        unsigned char malformed_spend_key[64] = {0x9b,0xf0,0xbf,0xcb,0xf6,0x03,0x74,0xf3,0xa5,0xcf,0x9b,0xfa,0x1d,0xb8,0xac,0x2a,0x2b,0x54,0x73,0x3f,0xd8,0x86,0x42,0x4b,0xe4,0x2f,0x31,0x43,0x3c,0x7c,0x9a,0x01,0xb7,0xff,0xe5,0x6b,0xbd,0xad,0xd4,0x10,0x5e,0x3a,0x8b,0xd2,0xa5,0x6c,0xba,0x20,0x30,0x56,0xf0,0x5e,0xdd,0x04,0xc6,0x94,0x76,0x78,0xf4,0x47,0x1c,0xa4,0xd8,0xa1};
        secp512k1_pubkey neg_spend_pubkey;
        CHECK(secp512k1_ec_pubkey_create(CTX, &neg_spend_pubkey, malformed_spend_key));
        CHECK(secp512k1_ec_pubkey_negate(CTX, &neg_spend_pubkey));
        r[0].spend_pubkey = neg_spend_pubkey;
        for (i = 0; i < 2; i++) {
            r[i].index = i;
            rp[i] = &r[i];
        }
        CHECK(secp512k1_silentpayments_sender_create_outputs(CTX, op, rp, 2, SMALLEST_OUTPOINT, NULL, 0, p, 1) == 0);
    }

    /* check that sending API respects the per-group recipient limit (K_max) */
    {
        const size_t total_recipients = 10 * SECP512K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT;
        secp512k1_silentpayments_recipient *recipients = checked_malloc(&CTX->error_callback, sizeof(*recipients) * total_recipients);
        const secp512k1_silentpayments_recipient **recipients_ptrs = checked_malloc(&CTX->error_callback, sizeof(*recipients_ptrs) * total_recipients);
        secp512k1_xonly_pubkey *outputs = checked_malloc(&CTX->error_callback, sizeof(*outputs) * total_recipients);
        secp512k1_xonly_pubkey **outputs_ptrs = checked_malloc(&CTX->error_callback, sizeof(*outputs_ptrs) * total_recipients);
        size_t test_num_recipients;

        for (i = 0; i < total_recipients; i++) {
            recipients[i].scan_pubkey = r[1].scan_pubkey;
            recipients[i].spend_pubkey = r[1].spend_pubkey;
            recipients[i].index = i;
            recipients_ptrs[i] = &recipients[i];
            outputs_ptrs[i] = &outputs[i];
        }

        test_num_recipients = SECP512K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT;
        CHECK(secp512k1_silentpayments_sender_create_outputs(CTX, outputs_ptrs, recipients_ptrs,
            test_num_recipients, SMALLEST_OUTPOINT, NULL, 0, p, 1) == 1);

        test_num_recipients = SECP512K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT + 1;
        CHECK(secp512k1_silentpayments_sender_create_outputs(CTX, outputs_ptrs, recipients_ptrs,
            test_num_recipients, SMALLEST_OUTPOINT, NULL, 0, p, 1) == 0);

        for (i = 0; i < total_recipients; i++) {
            uint32_t tweak_value = i / SECP512K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT;
            unsigned char tweak[64] = {0};
            secp512k1_write_be32(&tweak[60], tweak_value);
            CHECK(secp512k1_ec_pubkey_tweak_add(CTX, &recipients[i].scan_pubkey, tweak) == 1);
        }
        test_num_recipients = total_recipients;
        CHECK(secp512k1_silentpayments_sender_create_outputs(CTX, outputs_ptrs, recipients_ptrs,
            test_num_recipients, SMALLEST_OUTPOINT, NULL, 0, p, 1) == 1);

        for (i = 0; i < total_recipients; i++) {
            recipients_ptrs[i] = &recipients[i];
        }
        recipients[SECP512K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT].scan_pubkey =
            recipients[SECP512K1_SILENTPAYMENTS_RECIPIENT_GROUP_LIMIT-1].scan_pubkey;
        test_num_recipients = total_recipients;
        CHECK(secp512k1_silentpayments_sender_create_outputs(CTX, outputs_ptrs, recipients_ptrs,
            test_num_recipients, SMALLEST_OUTPOINT, NULL, 0, p, 1) == 0);

        free(outputs_ptrs);
        free(outputs);
        free(recipients_ptrs);
        free(recipients);
    }
}

static void test_label_api(void) {
    secp512k1_silentpayments_label l;
    secp512k1_pubkey s, ls, e;
    unsigned char lt[64];
    unsigned char label_ser[65];
    const unsigned char expected[65] = {0x02,0x75,0xff,0x51,0x4b,0x5a,0x93,0x50,0xb7,0x3d,0xaf,0x6b,0x17,0x45,0xbd,0xd9,0x54,0xd2,0x6d,0xd8,0xcf,0xfd,0xbd,0x28,0xbd,0x31,0x4f,0xf9,0x79,0x2b,0x50,0x44,0x4f,0x21,0xb1,0x51,0x0f,0xfc,0xc2,0xb6,0xf7,0xb7,0xd5,0x88,0x8e,0x57,0x39,0x0d,0x50,0xf4,0x71,0x14,0x89,0x0e,0x44,0x2f,0x66,0xdf,0xdb,0x4e,0x6d,0x56,0x97,0x64,0x6a};

    CHECK(secp512k1_ec_pubkey_parse(CTX, &s, BOB_ADDRESS[1], 65));
    CHECK(secp512k1_silentpayments_recipient_label_create(CTX, &l, lt, ALICE_SECKEY, 1));
    CHECK(secp512k1_silentpayments_recipient_create_labeled_spend_pubkey(CTX, &ls, &s, &l));
    CHECK(secp512k1_ec_pubkey_parse(CTX, &e, expected, 65));
    CHECK(secp512k1_ec_pubkey_cmp(CTX, &ls, &e) == 0);

    {
        secp512k1_silentpayments_label parsed_label;
        unsigned char parsed_label_ser[65];
        static const unsigned char invalid_label_ser[65] = {0};

        CHECK(secp512k1_silentpayments_recipient_label_serialize(CTX, label_ser, &l));
        CHECK(secp512k1_silentpayments_recipient_label_parse(CTX, &parsed_label, label_ser));
        CHECK(secp512k1_silentpayments_recipient_label_serialize(CTX, parsed_label_ser, &parsed_label));
        CHECK(memcmp(label_ser, parsed_label_ser, 65) == 0);

        CHECK(secp512k1_silentpayments_recipient_label_parse(CTX, &parsed_label, invalid_label_ser) == 0);
        CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_label_serialize(CTX, parsed_label_ser, &parsed_label));
    }

    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_label_create(CTX, NULL, lt, ALICE_SECKEY, 1));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_label_create(CTX, &l, NULL, ALICE_SECKEY, 1));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_label_create(CTX, &l, lt, NULL, 1));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_label_parse(CTX, NULL, expected));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_label_parse(CTX, &l, NULL));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_label_serialize(CTX, NULL, &l));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_label_serialize(CTX, label_ser, NULL));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_create_labeled_spend_pubkey(CTX, NULL, &s, &l));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_create_labeled_spend_pubkey(CTX, &ls, NULL, &l));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_create_labeled_spend_pubkey(CTX, &ls, &s, NULL));
    CHECK(secp512k1_silentpayments_recipient_label_create(CTX, &l, lt, MALFORMED_SECKEY, 1) == 0);
    CHECK(secp512k1_silentpayments_recipient_label_create(CTX, &l, lt, secp512k1_group_order_bytes, 1) == 0);
    {
        secp512k1_pubkey neg_spend_pubkey = s;
        unsigned char neg_spend_label_ser[65];
        size_t serlen = 65;
        secp512k1_silentpayments_label neg_spend_label;

        CHECK(secp512k1_ec_pubkey_negate(CTX, &neg_spend_pubkey));
        CHECK(secp512k1_ec_pubkey_serialize(CTX, neg_spend_label_ser, &serlen, &neg_spend_pubkey, SECP512K1_EC_COMPRESSED));
        CHECK(secp512k1_silentpayments_recipient_label_parse(CTX, &neg_spend_label, neg_spend_label_ser));

        CHECK(secp512k1_silentpayments_recipient_create_labeled_spend_pubkey(CTX, &ls, &s, &neg_spend_label) == 0);
        memset(&s, 0, sizeof(s));
        CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_create_labeled_spend_pubkey(CTX, &ls, &s, &neg_spend_label));
        CHECK(secp512k1_ec_pubkey_parse(CTX, &s, BOB_ADDRESS[1], 65));
        memset(&l, 0, sizeof(l));
        CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_create_labeled_spend_pubkey(CTX, &ls, &s, &l));
        CHECK(secp512k1_silentpayments_recipient_label_create(CTX, &l, lt, ALICE_SECKEY, 1));
        memset(&s, 0, sizeof(s));
        CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_create_labeled_spend_pubkey(CTX, &ls, &s, &l));
    }
}

static void test_recipient_api(void) {
    secp512k1_silentpayments_prevouts_summary ps;
    secp512k1_silentpayments_found_output f;
    secp512k1_silentpayments_found_output *fp[1];
    secp512k1_xonly_pubkey t;
    secp512k1_xonly_pubkey malformed_t;
    secp512k1_xonly_pubkey const *tp[1];
    secp512k1_pubkey p;
    secp512k1_pubkey malformed_p;
    secp512k1_pubkey const *pp[1];
    uint32_t n_f;

    memset(&malformed_p, 0, sizeof(malformed_p));
    memset(&malformed_t, 0, sizeof(malformed_t));
    prevouts_summary_create_bob(&ps, &t, &p);
    tp[0] = &t;
    pp[0] = &p;
    fp[0] = &f;
    {
        secp512k1_pubkey neg_p = p;
        secp512k1_pubkey const *pp_sum_zero[2];

        CHECK(secp512k1_ec_pubkey_negate(CTX, &neg_p));
        pp_sum_zero[0] = &p;
        pp_sum_zero[1] = &neg_p;
        CHECK(secp512k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, NULL, 0, pp_sum_zero, 2) == 0);
        CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, &p, NULL, NULL));
        CHECK(secp512k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 1, pp, 1));
    }
    pp[0] = &malformed_p;
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 1, pp, 1));
    pp[0] = &p;
    tp[0] = &malformed_t;
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 1, pp, 1));
    tp[0] = &t;

    {
        secp512k1_xonly_pubkey const *original_ptr = tp[0];
        tp[0] = NULL;
        CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 1, pp, 1));
        tp[0] = original_ptr;
    }
    {
        secp512k1_pubkey const *original_ptr = pp[0];
        pp[0] = NULL;
        CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 1, pp, 1));
        pp[0] = original_ptr;
    }

    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_prevouts_summary_create(CTX, NULL, SMALLEST_OUTPOINT, tp, 1, pp, 1));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, NULL, tp, 1, pp, 1));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, NULL, 1, pp, 1));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 1, NULL, 1));

    CHECK(secp512k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, NULL, 0, pp, 1));
    CHECK(secp512k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 0, pp, 1));
    CHECK(secp512k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 1, NULL, 0));
    CHECK(secp512k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 1, pp, 0));
    CHECK(secp512k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, NULL, 0, pp, 0) == 0);
    CHECK(secp512k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 0, pp, 0) == 0);
    CHECK(secp512k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, NULL, 0, NULL, 0) == 0);
    CHECK(secp512k1_silentpayments_recipient_prevouts_summary_create(CTX, &ps, SMALLEST_OUTPOINT, tp, 1, pp, 1));

    {
        secp512k1_pubkey neg_spend_pubkey;
        CHECK(secp512k1_ec_pubkey_create(CTX, &neg_spend_pubkey, OUTPUT_TWEAK));
        CHECK(secp512k1_ec_pubkey_negate(CTX, &neg_spend_pubkey));
        CHECK(secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, &neg_spend_pubkey, &label_lookup, &labels_cache) == 0);
    }
    {
        static const unsigned char zero[64] = {0};
        secp512k1_pubkey spk;
        secp512k1_xonly_pubkey output_xonly;
        secp512k1_xonly_pubkey const *output_xonly_ptrs[1];
        uint32_t found;
        CHECK(secp512k1_ec_pubkey_parse(CTX, &spk, BOB_ADDRESS[0], 65));
        CHECK(secp512k1_xonly_pubkey_from_pubkey(CTX, &output_xonly, NULL, &spk));
        output_xonly_ptrs[0] = &output_xonly;
        labels_cache_set_neg_output_tweak(&labels_cache);
        found = 0;
        CHECK(secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, &found, output_xonly_ptrs, 1, ALICE_SECKEY, &ps, &spk, &label_lookup, &labels_cache));
        CHECK(found == 1);
        CHECK(memcmp(fp[0]->tweak, zero, 64) == 0);
        CHECK(fp[0]->found_with_label == 1);
        {
            unsigned char found_label_ser[65];
            CHECK(secp512k1_silentpayments_recipient_label_serialize(CTX, found_label_ser, &fp[0]->label));
            CHECK(memcmp(found_label_ser, labels_cache.entries[0].label, 65) == 0);
        }
        memcpy(labels_cache.entries[0].label_tweak, secp512k1_group_order_bytes, 64);
        CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, &found, output_xonly_ptrs, 1, ALICE_SECKEY, &ps, &spk, &label_lookup, &labels_cache));
    }

    n_f = 0;
    labels_cache.entries_used = 0;
    CHECK(secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, &p, &label_lookup, &labels_cache));
    CHECK(secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, &p, &label_lookup, NULL));
    CHECK(secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, &p, NULL, NULL));

    {
        secp512k1_silentpayments_found_output *original_ptr = fp[0];
        fp[0] = NULL;
        CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, &p, NULL, NULL));
        fp[0] = original_ptr;
    }
    {
        secp512k1_xonly_pubkey const *original_ptr = tp[0];
        tp[0] = NULL;
        CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, &p, NULL, NULL));
        tp[0] = original_ptr;
    }

    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_scan_outputs(CTX, NULL, &n_f, tp, 1, ALICE_SECKEY, &ps, &p, &label_lookup, &labels_cache));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, NULL, tp, 1, ALICE_SECKEY, &ps, &p, &label_lookup, &labels_cache));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, NULL, 1, ALICE_SECKEY, &ps, &p, &label_lookup, &labels_cache));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, NULL, &ps, &p, &label_lookup, &labels_cache));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, NULL, &p, &label_lookup, &labels_cache));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, NULL, &label_lookup, &labels_cache));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, &p, NULL, &labels_cache));
    n_f = 1;
    CHECK(secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 0, ALICE_SECKEY, &ps, &p, &label_lookup, &labels_cache) == 0);
    CHECK(n_f == 0);
    n_f = 1;
    CHECK(secp512k1_silentpayments_recipient_scan_outputs(CTX, NULL, &n_f, NULL, 0, ALICE_SECKEY, &ps, &p, &label_lookup, &labels_cache) == 0);
    CHECK(n_f == 0);

    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, &malformed_p, NULL, NULL));
    CHECK(secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, MALFORMED_SECKEY, &ps, &p, NULL, NULL) == 0);
    memset(&ps, 0, sizeof(ps));
    CHECK_ILLEGAL(CTX, secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, 1, ALICE_SECKEY, &ps, &p, NULL, NULL));
}

static void test_recipient_scan_label_precedes_direct_match(void) {
    static const unsigned char sender_seckey[64] = { 1 };
    static const unsigned char scan_seckey[64] = { 2 };
    static const unsigned char spend_seckey[64] = { 3 };
    secp512k1_pubkey sender_pubkey, scan_pubkey, unlabeled_spend_pubkey, labeled_spend_pubkey;
    const secp512k1_pubkey *prevout_pubkeys[1];
    const unsigned char *sender_seckeys[1];
    secp512k1_silentpayments_prevouts_summary prevouts_summary;
    secp512k1_silentpayments_label label;
    secp512k1_silentpayments_recipient recipient;
    const secp512k1_silentpayments_recipient *recipients[1];
    secp512k1_xonly_pubkey labeled_output, direct_output;
    secp512k1_xonly_pubkey *generated_outputs[1];
    const secp512k1_xonly_pubkey *tx_outputs[2];
    secp512k1_silentpayments_found_output found_output[2];
    secp512k1_silentpayments_found_output *found_outputs[2];
    struct labels_cache cache;
    unsigned char found_label[65];
    uint32_t n_found_outputs;

    CHECK(secp512k1_ec_pubkey_create(CTX, &sender_pubkey, sender_seckey));
    CHECK(secp512k1_ec_pubkey_create(CTX, &scan_pubkey, scan_seckey));
    CHECK(secp512k1_ec_pubkey_create(CTX, &unlabeled_spend_pubkey, spend_seckey));
    prevout_pubkeys[0] = &sender_pubkey;
    sender_seckeys[0] = sender_seckey;
    CHECK(secp512k1_silentpayments_recipient_prevouts_summary_create(
        CTX, &prevouts_summary, SMALLEST_OUTPOINT, NULL, 0, prevout_pubkeys, 1));

    memset(&cache, 0, sizeof(cache));
    CHECK(secp512k1_silentpayments_recipient_label_create(
        CTX, &label, cache.entries[0].label_tweak, scan_seckey, 1));
    CHECK(secp512k1_silentpayments_recipient_label_serialize(CTX, cache.entries[0].label, &label));
    cache.entries_used = 1;
    CHECK(secp512k1_silentpayments_recipient_create_labeled_spend_pubkey(
        CTX, &labeled_spend_pubkey, &unlabeled_spend_pubkey, &label));

    recipient.scan_pubkey = scan_pubkey;
    recipient.spend_pubkey = labeled_spend_pubkey;
    recipient.index = 0;
    recipients[0] = &recipient;
    generated_outputs[0] = &labeled_output;
    CHECK(secp512k1_silentpayments_sender_create_outputs(
        CTX, generated_outputs, recipients, 1, SMALLEST_OUTPOINT, NULL, 0, sender_seckeys, 1));
    recipient.spend_pubkey = unlabeled_spend_pubkey;
    generated_outputs[0] = &direct_output;
    CHECK(secp512k1_silentpayments_sender_create_outputs(
        CTX, generated_outputs, recipients, 1, SMALLEST_OUTPOINT, NULL, 0, sender_seckeys, 1));
    CHECK(secp512k1_xonly_pubkey_cmp(CTX, &labeled_output, &direct_output) != 0);

    tx_outputs[0] = &labeled_output;
    tx_outputs[1] = &direct_output;
    found_outputs[0] = &found_output[0];
    found_outputs[1] = &found_output[1];
    CHECK(secp512k1_silentpayments_recipient_scan_outputs(
        CTX, found_outputs, &n_found_outputs, tx_outputs, 2, scan_seckey, &prevouts_summary,
        &unlabeled_spend_pubkey, label_lookup, &cache));
    CHECK(n_found_outputs == 1);
    CHECK(secp512k1_xonly_pubkey_cmp(CTX, &found_output[0].output, &labeled_output) == 0);
    CHECK(found_output[0].found_with_label);
    CHECK(secp512k1_silentpayments_recipient_label_serialize(CTX, found_label, &found_output[0].label));
    CHECK(memcmp(found_label, cache.entries[0].label, sizeof(found_label)) == 0);
}

static void test_recipient_scan_label_batch_index(void) {
    enum { N_OUTPUTS = 2 * LABEL_BATCH_SIZE + 1 };
    secp512k1_silentpayments_prevouts_summary ps;
    secp512k1_silentpayments_found_output f[N_OUTPUTS];
    secp512k1_silentpayments_found_output *fp[N_OUTPUTS];
    secp512k1_xonly_pubkey t, filler;
    secp512k1_xonly_pubkey const *tp[N_OUTPUTS];
    secp512k1_pubkey p, filler_p;
    secp512k1_pubkey p_neg;
    struct labels_cache cache;
    uint32_t n_f;
    size_t i, k;

    prevouts_summary_create_bob(&ps, &t, &p);
    labels_cache_set_neg_output_tweak(&cache);

    CHECK(secp512k1_ec_pubkey_create(CTX, &filler_p, ALICE_SECKEY));
    CHECK(secp512k1_xonly_pubkey_from_pubkey(CTX, &filler, NULL, &filler_p));
    p_neg = p;
    CHECK(secp512k1_ec_pubkey_negate(CTX, &p_neg));
    for (i = 0; i < N_OUTPUTS; i++) {
        fp[i] = &f[i];
    }
    for (k = 0; k < N_OUTPUTS; k++) {
        for (i = 0; i < N_OUTPUTS; i++) {
            tp[i] = &filler;
        }
        tp[k] = &t;
        CHECK(secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, N_OUTPUTS, ALICE_SECKEY, &ps, &p, &label_lookup, &cache));
        CHECK(n_f == 1);
        CHECK(secp512k1_xonly_pubkey_cmp(CTX, &f[0].output, &t) == 0);
        CHECK(f[0].found_with_label);
        CHECK(secp512k1_silentpayments_recipient_scan_outputs(CTX, fp, &n_f, tp, N_OUTPUTS, ALICE_SECKEY, &ps, &p_neg, &label_lookup, &cache));
        CHECK(n_f == 1);
        CHECK(secp512k1_xonly_pubkey_cmp(CTX, &f[0].output, &t) == 0);
        CHECK(f[0].found_with_label);
    }
}

void run_silentpayments_test_vector_send(const struct bip352_test_vector *test) {
    static secp512k1_silentpayments_recipient recipients[MAX_OUTPUTS_PER_TEST_CASE];
    static const secp512k1_silentpayments_recipient *recipient_ptrs[MAX_OUTPUTS_PER_TEST_CASE];
    static secp512k1_xonly_pubkey generated_outputs[MAX_OUTPUTS_PER_TEST_CASE];
    static secp512k1_xonly_pubkey *generated_output_ptrs[MAX_OUTPUTS_PER_TEST_CASE];
    static secp512k1_keypair keypairs[MAX_INPUTS_PER_TEST_CASE];
    static secp512k1_keypair const *keypair_ptrs[MAX_INPUTS_PER_TEST_CASE];
    static unsigned char const *seckeys[MAX_INPUTS_PER_TEST_CASE];
    unsigned char created_output[64];
    size_t i, j, k;
    int match, ret;

    j = 0;
    for (i = 0; i < test->num_recipient_entries; i++) {
        size_t c;
        secp512k1_pubkey scan_pubkey, spend_pubkey;
        CHECK(secp512k1_ec_pubkey_parse(CTX, &scan_pubkey, test->recipient_pubkeys[i].scan_pubkey, 65));
        CHECK(secp512k1_ec_pubkey_parse(CTX, &spend_pubkey, test->recipient_pubkeys[i].spend_pubkey, 65));
        for (c = 0; c < test->recipient_pubkeys[i].count; c++) {
            recipients[j].scan_pubkey = scan_pubkey;
            recipients[j].spend_pubkey = spend_pubkey;
            recipients[j].index = j;
            recipient_ptrs[j] = &recipients[j];
            generated_output_ptrs[j] = &generated_outputs[j];
            j++;
        }
    }
    CHECK(j == test->num_outputs);
    for (i = 0; i < test->num_plain_inputs; i++) {
        seckeys[i] = test->plain_seckeys[i];
    }
    for (i = 0; i < test->num_taproot_inputs; i++) {
        CHECK(secp512k1_keypair_create(CTX, &keypairs[i], test->taproot_seckeys[i]));
        keypair_ptrs[i] = &keypairs[i];
    }
    {
        int32_t ecount = 0;
        secp512k1_context_set_illegal_callback(CTX, counting_callback_fn, &ecount);
        ret = secp512k1_silentpayments_sender_create_outputs(CTX,
            generated_output_ptrs,
            recipient_ptrs,
            test->num_outputs,
            test->outpoint_smallest,
            test->num_taproot_inputs > 0 ? keypair_ptrs : NULL, test->num_taproot_inputs,
            test->num_plain_inputs > 0 ? seckeys : NULL, test->num_plain_inputs
        );
        secp512k1_context_set_illegal_callback(CTX, NULL, NULL);
        CHECK(ecount == ((test->num_taproot_inputs + test->num_plain_inputs) == 0));
    }
    if (test->num_recipient_outputs == 0) {
        CHECK(!ret);
        return;
    }
    CHECK(ret);

    match = 0;
    for (i = 0; i < test->num_output_sets; i++) {
        size_t n_matches = 0;
        for (j = 0; j < test->num_outputs; j++) {
            CHECK(secp512k1_xonly_pubkey_serialize(CTX, created_output, &generated_outputs[j]));
            for (k = 0; k < test->num_recipient_outputs; k++) {
                if (memcmp(created_output, test->recipient_outputs[i][k], 64) == 0) {
                    n_matches++;
                    break;
                }
            }
        }
        if (n_matches == test->num_recipient_outputs) {
            match = 1;
            break;
        }
    }
    CHECK(match);
}

void run_silentpayments_test_vector_receive(const struct bip352_test_vector *test, const struct bip352_receive_subtest *subtest) {
    static secp512k1_pubkey pubkeys_objs[MAX_INPUTS_PER_TEST_CASE];
    static secp512k1_xonly_pubkey xonly_pubkeys_objs[MAX_INPUTS_PER_TEST_CASE];
    static secp512k1_xonly_pubkey tx_output_objs[MAX_OUTPUTS_PER_TEST_CASE];
    static secp512k1_silentpayments_found_output found_output_objs[MAX_OUTPUTS_PER_TEST_CASE];
    static secp512k1_pubkey const *pubkeys[MAX_INPUTS_PER_TEST_CASE];
    static secp512k1_xonly_pubkey const *xonly_pubkeys[MAX_INPUTS_PER_TEST_CASE];
    static secp512k1_xonly_pubkey const *tx_outputs[MAX_OUTPUTS_PER_TEST_CASE];
    static secp512k1_silentpayments_found_output *found_outputs[MAX_OUTPUTS_PER_TEST_CASE];
    secp512k1_pubkey recipient_scan_pubkey;
    secp512k1_pubkey recipient_spend_pubkey;
    secp512k1_silentpayments_label label;
    size_t i, j;
    int ret;
    uint32_t n_found = 0;
    unsigned char found_output[64];
    secp512k1_silentpayments_prevouts_summary prevouts_summary;

    for (i = 0; i < test->num_plain_inputs; i++) {
        CHECK(secp512k1_ec_pubkey_parse(CTX, &pubkeys_objs[i], test->plain_pubkeys[i], 65));
        pubkeys[i] = &pubkeys_objs[i];
    }
    for (i = 0; i < test->num_taproot_inputs; i++) {
        CHECK(secp512k1_xonly_pubkey_parse(CTX, &xonly_pubkeys_objs[i], test->xonly_pubkeys[i]));
        xonly_pubkeys[i] = &xonly_pubkeys_objs[i];
    }
    ret = secp512k1_silentpayments_recipient_prevouts_summary_create(CTX, &prevouts_summary,
        test->outpoint_smallest,
        xonly_pubkeys, test->num_taproot_inputs,
        pubkeys, test->num_plain_inputs
    );
    if (!ret) {
        CHECK(subtest->num_found_output_pubkeys == 0);
        return;
    }
    for (i = 0; i < subtest->num_to_scan_outputs; i++) {
        CHECK(secp512k1_xonly_pubkey_parse(CTX, &tx_output_objs[i], subtest->to_scan_outputs[i]));
        tx_outputs[i] = &tx_output_objs[i];
        found_outputs[i] = &found_output_objs[i];
    }

    CHECK(secp512k1_ec_pubkey_create(CTX, &recipient_scan_pubkey, subtest->scan_seckey));
    CHECK(secp512k1_ec_pubkey_create(CTX, &recipient_spend_pubkey, subtest->spend_seckey));

    labels_cache.entries_used = 0;
    for (i = 0; i < subtest->num_labels; i++) {
        unsigned int m = subtest->label_integers[i];
        struct label_cache_entry *cache_entry = &labels_cache.entries[labels_cache.entries_used];
        CHECK(secp512k1_silentpayments_recipient_label_create(CTX, &label, cache_entry->label_tweak, subtest->scan_seckey, m));
        CHECK(secp512k1_silentpayments_recipient_label_serialize(CTX, cache_entry->label, &label));
        labels_cache.entries_used++;
    }
    CHECK(secp512k1_silentpayments_recipient_scan_outputs(CTX,
        found_outputs, &n_found,
        tx_outputs, subtest->num_to_scan_outputs,
        subtest->scan_seckey,
        &prevouts_summary,
        &recipient_spend_pubkey,
        label_lookup, &labels_cache)
    );
    if (subtest->full_check) {
#ifdef ENABLE_MODULE_SCHNORRSIG
        static unsigned char found_signatures[MAX_OUTPUTS_PER_TEST_CASE][128];
        /* sha512("message") */
        static unsigned char MSG64[64] = {0xf8,0xda,0xf5,0x7a,0x33,0x47,0xcc,0x4d,0x6b,0x9d,0x57,0x5b,0x31,0xfe,0x60,0x77,0xe2,0xcb,0x48,0x7f,0x60,0xa9,0x62,0x33,0xc0,0x8c,0xb4,0x79,0xdb,0xf3,0x15,0x38,0xcc,0x91,0x5e,0xc6,0xd4,0x8b,0xdb,0xaa,0x96,0xdd,0xc1,0xa1,0x6d,0xb4,0xf4,0xf9,0x6f,0x37,0x27,0x6c,0xfc,0xb3,0x51,0x0b,0x82,0x46,0x24,0x17,0x70,0xd5,0x95,0x2c};
        /* sha512("random auxiliary data") */
        static unsigned char AUX64[64] = {0x44,0x77,0x79,0x02,0x13,0x8c,0x06,0x5f,0xd4,0x9b,0xff,0x3b,0x5a,0x2c,0xa6,0xc6,0xb5,0xb3,0x10,0x17,0xd2,0xed,0x09,0x9f,0xe0,0x69,0x95,0xab,0xf1,0x16,0x3c,0x9c,0x6c,0x4d,0x98,0xa0,0xcc,0x80,0x10,0x14,0x1a,0xdf,0x2d,0x51,0x65,0x09,0x8f,0x8f,0x7d,0xfb,0x8d,0x97,0xd2,0x2e,0x8a,0x75,0x1f,0x69,0x15,0x32,0x0f,0xc6,0x13,0x10};
        for (i = 0; i < n_found; i++) {
            unsigned char full_seckey[64];
            secp512k1_keypair keypair;
            unsigned char signature[128];
            memcpy(&full_seckey, subtest->spend_seckey, 64);
            CHECK(secp512k1_ec_seckey_tweak_add(CTX, full_seckey, found_outputs[i]->tweak));
            CHECK(secp512k1_keypair_create(CTX, &keypair, full_seckey));
            CHECK(secp512k1_schnorrsig_sign64(CTX, signature, MSG64, &keypair, AUX64));
            memcpy(found_signatures[i], signature, 128);
        }
#endif

        for (i = 0; i < n_found; i++) {
            int match = 0;
            CHECK(secp512k1_xonly_pubkey_serialize(CTX, found_output, &found_outputs[i]->output));
            for (j = 0; j < subtest->num_found_output_pubkeys; j++) {
                if (memcmp(&found_output, subtest->found_output_pubkeys[j], 64) == 0) {
                    CHECK(memcmp(found_outputs[i]->tweak, subtest->found_seckey_tweaks[j], 64) == 0);
#ifdef ENABLE_MODULE_SCHNORRSIG
                    CHECK(memcmp(found_signatures[i], subtest->found_signatures[j], 128) == 0);
#endif
                    match = 1;
                    break;
                }
            }
            CHECK(match);

            if (subtest->num_labels == 0) {
                CHECK(!found_outputs[i]->found_with_label);
            } else if (found_outputs[i]->found_with_label) {
                unsigned char found_label_ser[65];
                const unsigned char *found_label_tweak;
                CHECK(secp512k1_silentpayments_recipient_label_serialize(CTX, found_label_ser, &found_outputs[i]->label));
                found_label_tweak = label_lookup(found_label_ser, &labels_cache);
                CHECK(found_label_tweak != NULL);
            }
        }
    } else {
        for (i = 0; i < n_found; i++) {
            for (j = i + 1; j < n_found; j++) {
                CHECK(secp512k1_xonly_pubkey_cmp(CTX, &found_outputs[i]->output, &found_outputs[j]->output) != 0);
            }
        }
    }
    CHECK(n_found == subtest->num_found_output_pubkeys);
}

static void silentpayments_sha512_tag_test(void) {
    secp512k1_sha512 sha;
    {
        /* "BIP0352-512/Inputs" */
        static const unsigned char tag[] = {'B','I','P','0','3','5','2','-','5','1','2','/','I','n','p','u','t','s'};
        secp512k1_silentpayments_sha512_init_inputs(&sha);
        test_sha512_tag_midstate(&CTX->hash_ctx, &sha, tag, sizeof(tag));
    }
    {
        /* "BIP0352-512/SharedSecret" */
        static const unsigned char tag[] = {'B','I','P','0','3','5','2','-','5','1','2','/','S','h','a','r','e','d','S','e','c','r','e','t'};
        secp512k1_silentpayments_sha512_init_sharedsecret(&sha);
        test_sha512_tag_midstate(&CTX->hash_ctx, &sha, tag, sizeof(tag));
    }
    {
        /* "BIP0352-512/Label" */
        static const unsigned char tag[] = {'B','I','P','0','3','5','2','-','5','1','2','/','L','a','b','e','l'};
        secp512k1_silentpayments_sha512_init_label(&sha);
        test_sha512_tag_midstate(&CTX->hash_ctx, &sha, tag, sizeof(tag));
    }
}

void run_silentpayments_test_vectors(void) {
    size_t i, j;

    for (i = 0; i < ARRAY_SIZE(bip352_test_vectors); i++) {
        const struct bip352_test_vector *test = &bip352_test_vectors[i];
        run_silentpayments_test_vector_send(test);
        for (j = 0; j < test->num_receive_subtests; j++) {
            run_silentpayments_test_vector_receive(test, &test->receive_subtests[j]);
        }
    }
}

/* --- Test registry --- */
static const struct tf_test_entry tests_silentpayments[] = {
    CASE1(test_recipient_sort),
    CASE1(test_send_api),
    CASE1(test_label_api),
    CASE1(test_recipient_api),
    CASE1(test_recipient_scan_label_precedes_direct_match),
    CASE1(test_recipient_scan_label_batch_index),
    CASE1(run_silentpayments_test_vectors),
    CASE1(silentpayments_sha512_tag_test),
};

#endif

/*************************************************************************
 * To the extent possible under law, the author(s) have dedicated all    *
 * copyright and related and neighboring rights to the software in this  *
 * file to the public domain worldwide. This software is distributed     *
 * without any warranty. For the CC0 Public Domain Dedication, see       *
 * EXAMPLES_COPYING or https://creativecommons.org/publicdomain/zero/1.0 *
 *************************************************************************/

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <secp384k1_extrakeys.h>
#include <secp384k1_silentpayments.h>

#include "examples_util.h"

#define N_INPUTS  2
#define N_OUTPUTS 3

/* Static data for Bob and Carol's Silent Payments addresses */
static unsigned char smallest_outpoint[68] = {
    0x53, 0xf0, 0x59, 0xeb, 0xf5, 0x8c, 0x4c, 0x7b,
    0x0a, 0x7f, 0xd8, 0x67, 0x4e, 0x40, 0x15, 0xbe,
    0x3c, 0xa9, 0x63, 0xb3, 0x35, 0x3f, 0x76, 0xaf,
    0xaf, 0x7d, 0x9f, 0x3a, 0xa7, 0x38, 0x89, 0xd7,
    0x11, 0xc0, 0x13, 0xe8, 0xe1, 0xd6, 0xb6, 0x85,
    0x72, 0xac, 0xb7, 0x59, 0x78, 0x0a, 0xb3, 0xfe,
    0x8c, 0x11, 0xe2, 0x06, 0xce, 0x6b, 0xc6, 0x45,
    0x85, 0xc2, 0x2e, 0x4e, 0x52, 0x1b, 0x1c, 0x0e,
    0x00, 0x00, 0x00, 0x00
};
static unsigned char bob_scan_key[64] = {
    0xcd, 0xf4, 0x40, 0x06, 0x22, 0xd0, 0x3b, 0xe0,
    0xcb, 0xe6, 0x3a, 0x90, 0x85, 0x53, 0x92, 0xdd,
    0x0d, 0x0c, 0x99, 0x66, 0xc3, 0x9f, 0xc9, 0x5c,
    0xa1, 0x48, 0x24, 0xfd, 0x11, 0xb2, 0x6e, 0x5f,
    0x1b, 0xc6, 0x61, 0x7d, 0x00, 0x4c, 0x9b, 0x62,
    0x35, 0xf5, 0x7d, 0x3f, 0xbf, 0xbf, 0x33, 0x75,
    0xf3, 0xff, 0x39, 0x15, 0xfa, 0xa8, 0xb8, 0xc9,
    0x09, 0xdb, 0x2a, 0xc3, 0x85, 0x44, 0x97, 0x83
};
static unsigned char bob_spend_key[64] = {
    0x59, 0x16, 0xbb, 0x4c, 0x68, 0x43, 0x1c, 0x41,
    0x2b, 0x03, 0xa4, 0x7a, 0xf3, 0x27, 0xee, 0xbd,
    0xde, 0xe7, 0xde, 0x9c, 0xec, 0xea, 0x22, 0x00,
    0x86, 0xb2, 0x82, 0x88, 0xeb, 0x71, 0xb3, 0xa0,
    0x62, 0xc1, 0x34, 0x84, 0x6e, 0xfe, 0x8b, 0x34,
    0x37, 0x6a, 0x0f, 0xa4, 0x56, 0xea, 0x2a, 0x49,
    0xa5, 0x4b, 0xeb, 0x4f, 0x77, 0x75, 0x92, 0x1e,
    0x6c, 0x6f, 0xe9, 0x65, 0x34, 0x4f, 0xf4, 0x47
};
static unsigned char bob_scan_and_spend_pubkeys[2][65] = {
    {
        0x02, 0xae, 0x6f, 0xd1, 0x82, 0x4d, 0x5a, 0xe6,
        0x0f, 0x6b, 0xa5, 0x63, 0x20, 0x04, 0xc9, 0x58,
        0x0c, 0x95, 0x84, 0xa2, 0x46, 0x4e, 0x56, 0x08,
        0x6b, 0x9e, 0x36, 0x53, 0x5a, 0x03, 0xb8, 0x78,
        0x28, 0x76, 0xee, 0xd1, 0x9b, 0x67, 0x41, 0xec,
        0xdf, 0x08, 0xeb, 0xf6, 0x66, 0x6b, 0x2f, 0xc4,
        0x14, 0xc4, 0x93, 0x15, 0xf5, 0x56, 0x28, 0x18,
        0xc4, 0x85, 0x0b, 0x37, 0xd9, 0xb7, 0x00, 0x3f,
        0x2c
    },
    {
        0x02, 0x08, 0x71, 0x77, 0x7e, 0x07, 0x92, 0x1d,
        0xda, 0x0f, 0xf5, 0xa1, 0xb8, 0xc9, 0x06, 0x28,
        0xff, 0xe0, 0x97, 0x1a, 0xfa, 0x66, 0xf4, 0xcf,
        0x7e, 0x91, 0x77, 0xec, 0x87, 0x1d, 0xf2, 0xe0,
        0x4d, 0x05, 0xec, 0xe7, 0x46, 0xcb, 0xdf, 0xc2,
        0x32, 0x33, 0xc2, 0xeb, 0x99, 0x9f, 0x82, 0x5c,
        0xe3, 0xb4, 0x7d, 0xa0, 0xc7, 0xaa, 0x0b, 0x90,
        0xb1, 0xdb, 0x99, 0xb9, 0x1f, 0xc9, 0x33, 0xe1,
        0xaa
    }
};
static unsigned char carol_scan_key[64] = {
    0xab, 0x72, 0x25, 0x53, 0x7e, 0x65, 0x14, 0xad,
    0x95, 0xca, 0x97, 0xbb, 0xd9, 0x0d, 0x19, 0xa1,
    0x2a, 0xbd, 0x23, 0x89, 0x40, 0xa1, 0x87, 0x91,
    0xe5, 0xee, 0x13, 0xef, 0xf1, 0x19, 0x42, 0x37,
    0x53, 0x23, 0x7d, 0x85, 0xa7, 0xc2, 0x3e, 0xc1,
    0xbd, 0x4a, 0x18, 0x59, 0x20, 0x97, 0xd0, 0xa6,
    0x71, 0xc9, 0xee, 0xf0, 0x62, 0x7d, 0x50, 0xf6,
    0xcd, 0xb3, 0x26, 0x07, 0x5a, 0x39, 0x78, 0x0e
};
static unsigned char carol_address[2][65] = {
    {
        0x03, 0x8f, 0xc9, 0xdb, 0x7a, 0xc3, 0x05, 0xbe,
        0x8d, 0x5c, 0xe0, 0xe7, 0x77, 0x28, 0x39, 0x3b,
        0xdd, 0x7e, 0x47, 0x86, 0xf2, 0xc8, 0xae, 0xf6,
        0x29, 0x3e, 0x74, 0xa0, 0xec, 0xdc, 0x57, 0x3a,
        0xc7, 0x62, 0x86, 0x9d, 0x05, 0xd5, 0x0d, 0x06,
        0x73, 0xab, 0xef, 0x6c, 0x3e, 0xa9, 0xcb, 0x5f,
        0xac, 0x8d, 0x45, 0x43, 0x70, 0xe3, 0x86, 0x4b,
        0xb2, 0xad, 0xba, 0x17, 0xa8, 0x9e, 0x20, 0x39,
        0xfc
    },
    {
        0x03, 0x95, 0x23, 0xe1, 0xc0, 0xfc, 0x59, 0x0f,
        0xf3, 0x5f, 0xf6, 0x3d, 0xc2, 0xdd, 0xb1, 0xdf,
        0xe1, 0x79, 0x70, 0x6d, 0x79, 0x66, 0xb0, 0x7e,
        0x6f, 0xc0, 0x05, 0xd2, 0x09, 0xaf, 0xd2, 0xe6,
        0x03, 0x84, 0xd5, 0x51, 0x9f, 0xfd, 0xce, 0xd5,
        0x3e, 0xf1, 0x2b, 0x63, 0x1a, 0xe2, 0xce, 0x13,
        0x56, 0x7e, 0xac, 0x8f, 0x36, 0x0b, 0xb4, 0xc3,
        0xa3, 0x80, 0xd3, 0x04, 0x97, 0xc2, 0xa5, 0xf6,
        0x1b
    }
};

/** Labels
 *
 *  The structs and callback function are implemented here as a demonstration
 *  of how the label lookup callback is meant to query a label cache and return
 *  the label tweak when a match is found. This is for demonstration purposes
 *  only and not optimized. In production, it is expected that the
 *  caller will be using a much more performant data structure for storing and
 *  querying labels, like e.g. a hash table with O(1) lookup cost.
 *
 *  Recipients not using labels can ignore these steps and simply pass `NULL`
 *  for the label_lookup and label_context arguments:
 *
 *      secp384k1_silentpayments_recipient_scan_outputs(..., NULL, NULL);
 */

struct label_cache_entry {
    unsigned char label[65];
    unsigned char label_tweak[64];
};

struct labels_cache {
    size_t entries_used;
    struct label_cache_entry entries[5];
};

const unsigned char* label_lookup(
    const unsigned char* label65,
    const void* cache_ptr
) {
    const struct labels_cache* cache = (const struct labels_cache*)cache_ptr;
    size_t i;
    for (i = 0; i < cache->entries_used; i++) {
        if (memcmp(cache->entries[i].label, label65, 65) == 0) {
            return cache->entries[i].label_tweak;
        }
    }
    return NULL;
}

int main(void) {
    unsigned char randomize[64];
    unsigned char serialized_xonly[64];
    secp384k1_xonly_pubkey tx_inputs[N_INPUTS];
    const secp384k1_xonly_pubkey *tx_input_ptrs[N_INPUTS];
    secp384k1_xonly_pubkey tx_outputs[N_OUTPUTS];
    secp384k1_xonly_pubkey *tx_output_ptrs[N_OUTPUTS];
    secp384k1_silentpayments_found_output found_outputs[N_OUTPUTS];
    secp384k1_silentpayments_found_output *found_output_ptrs[N_OUTPUTS];
    secp384k1_silentpayments_prevouts_summary prevouts_summary;
    secp384k1_pubkey unlabeled_spend_pubkey;
    struct labels_cache bob_labels_cache;
    unsigned char bob_address[2][65];
    int ret;
    size_t i;
    uint32_t n_found_outputs;

    /* Before we can call actual API functions, we need to create a "context" */
    secp384k1_context* ctx = secp384k1_context_create(SECP384K1_CONTEXT_NONE);
    if (!fill_random(randomize, sizeof(randomize))) {
        printf("Failed to generate randomness\n");
        return EXIT_FAILURE;
    }
    /* Randomizing the context is recommended to protect against side-channel
     * leakage. See `secp384k1_context_randomize` in secp384k1.h for more
     * information about it. This should never fail. */
    ret = secp384k1_context_randomize(ctx, randomize);
    assert(ret);

    /* Set up the pointer arrays. These will be used for sending and scanning. */
    for (i = 0; i < N_INPUTS; i++) {
        tx_input_ptrs[i] = &tx_inputs[i];
    }
    for (i = 0; i < N_OUTPUTS; i++) {
        tx_output_ptrs[i] = &tx_outputs[i];
        found_output_ptrs[i] = &found_outputs[i];
    }

    /*** Create a labeled Silent Payments address (Bob) ***/
    {
        size_t len = 65;
        secp384k1_silentpayments_label label;
        secp384k1_pubkey labeled_spend_pubkey;
        /* Per BIP-352, the label integer value m = 0 is reserved for the receiver's own
         * change, so only values m >= 1 must be used for publishing addresses. */
        uint32_t m = 1;

        /* Load Bob's spend public key */
        ret = secp384k1_ec_pubkey_parse(ctx,
            &unlabeled_spend_pubkey,
            bob_scan_and_spend_pubkeys[1],
            65
        );
        assert(ret);
        /* Create a (label_tweak, label) pair and add them to the labels cache.
         *
         * Bob MUST keep track of all of the labels he has used by adding them
         * to the labels cache. Otherwise, he will not find outputs sent to his
         * labeled addresses when scanning. */
        ret = secp384k1_silentpayments_recipient_label_create(ctx,
            &label,
            bob_labels_cache.entries[0].label_tweak,
            bob_scan_key,
            m
        );
        if (!ret) {
            printf("Something went wrong, event with negligible probability happened.\n");
            return EXIT_FAILURE;
        }
        ret = secp384k1_silentpayments_recipient_label_serialize(ctx, bob_labels_cache.entries[0].label, &label);
        assert(ret);
        bob_labels_cache.entries_used = 1;
        /* Now that the labels cache has been updated, Bob creates his labeled
         * Silent Payments address and publishes it.
         */
        ret = secp384k1_silentpayments_recipient_create_labeled_spend_pubkey(ctx, &labeled_spend_pubkey, &unlabeled_spend_pubkey, &label);
        if (!ret) {
            printf("Something went wrong, event with negligible probability happened.\n");
            return EXIT_FAILURE;
        }
        memcpy(bob_address[0], bob_scan_and_spend_pubkeys[0], 65);
        ret = secp384k1_ec_pubkey_serialize(ctx,
            bob_address[1],
            &len,
            &labeled_spend_pubkey,
            SECP384K1_EC_COMPRESSED
        );
        assert(ret);
    }
    /*** Sending (Alice) ***/
    {
        secp384k1_keypair sender_keypairs[N_INPUTS];
        const secp384k1_keypair *sender_keypair_ptrs[N_INPUTS];
        secp384k1_silentpayments_recipient recipients[N_OUTPUTS];
        const secp384k1_silentpayments_recipient *recipient_ptrs[N_OUTPUTS];
        /* 2D array for holding multiple public key pairs. The second index, i.e., [2],
         * is to represent the spend and scan public keys. */
        unsigned char (*sp_addresses[N_OUTPUTS])[2][65];
        unsigned char seckey[64];

        /*** Generate secret keys for the sender ***
         *
         * In this example, only taproot inputs are used but the function can be
         * called with a mix of taproot seckeys and plain seckeys. Taproot
         * seckeys are passed as keypairs to allow the sending function to check
         * if the secret keys need to be negated without needing to do an
         * expensive pubkey generation. This is not needed for plain seckeys
         * since there is no need for negation.
         *
         * The public key from each input keypair is saved in the `tx_inputs`
         * array. This array will be used later in the example to represent the
         * public keys the recipient will extract from the transaction inputs.
         *
         * If the secret key is zero or out of range (bigger than secp384k1's
         * order), fail. Note that the probability of this happening is
         * negligible. */
        for (i = 0; i < N_INPUTS; i++) {
            if (!fill_random(seckey, sizeof(seckey))) {
                printf("Failed to generate randomness\n");
                return EXIT_FAILURE;
            }
            /* Try to create a keypair with a valid context, it should only fail
             * if the secret key is zero or out of range. */
            if (secp384k1_keypair_create(ctx, &sender_keypairs[i], seckey)) {
                sender_keypair_ptrs[i] = &sender_keypairs[i];
                ret = secp384k1_keypair_xonly_pub(
                    ctx,
                    &tx_inputs[i],
                    NULL,
                    &sender_keypairs[i]
                );
                assert(ret);
            } else {
                printf("Failed to create keypair\n");
                return EXIT_FAILURE;
            }
        }
        /*** Create the recipient objects ***/

        /* Alice is sending to Bob and Carol in this transaction:
         *
         *     1. One output to Bob's labeled address
         *     2. Two outputs for Carol
         *
         * To create multiple outputs for Carol, Alice simply passes Carol's
         * Silent Payments address multiple times.
         */
        sp_addresses[0] = &carol_address;
        sp_addresses[1] = &bob_address;
        sp_addresses[2] = &carol_address;
        for (i = 0; i < N_OUTPUTS; i++) {
            ret = secp384k1_ec_pubkey_parse(ctx,
                &recipients[i].scan_pubkey,
                (*(sp_addresses[i]))[0],
                65
            );
            ret &= secp384k1_ec_pubkey_parse(ctx,
                &recipients[i].spend_pubkey,
                (*(sp_addresses[i]))[1],
                65
            );
            if (!ret) {
                printf("Something went wrong, this is not a valid Silent Payments address.\n");
                return EXIT_FAILURE;
            }

            /* Alice creates the recipient objects and adds the index of the
             * original ordering (the ordering of the `sp_addresses` array) to
             * each object. This index is used to return the generated outputs
             * in the original ordering so that Alice can match up the generated
             * outputs with the correct amounts.
             */
            recipients[i].index = i;
            recipient_ptrs[i] = &recipients[i];
        }
        ret = secp384k1_silentpayments_sender_create_outputs(ctx,
            tx_output_ptrs,
            recipient_ptrs, N_OUTPUTS,
            smallest_outpoint,
            sender_keypair_ptrs, N_INPUTS,
            NULL, 0
        );
        if (!ret) {
            printf("Something went wrong, group limit exceeded or input secret keys sum to zero.\n");
            return EXIT_FAILURE;
        }
        printf("Alice created the following outputs for Bob and Carol:\n");
        for (i = 0; i < N_OUTPUTS; i++) {
            printf("    ");
            ret = secp384k1_xonly_pubkey_serialize(ctx,
                serialized_xonly,
                &tx_outputs[i]
            );
            assert(ret);
            print_hex(serialized_xonly, sizeof(serialized_xonly));
        }
        /* It's best practice to try to clear secrets from memory after using
         * them. This is done because some bugs can allow an attacker to leak
         * memory, for example through "out of bounds" array access (see
         * Heartbleed), or the OS swapping them to disk. Hence, we overwrite the
         * secret key buffer with zeros.
         *
         * Here we are preventing these writes from being optimized out, as any
         * good compiler will remove any writes that aren't used. */
        secure_erase(seckey, sizeof(seckey));
        for (i = 0; i < N_INPUTS; i++) {
            secure_erase(&sender_keypairs[i], sizeof(sender_keypairs[i]));
        }
    }

    /*** Receiving ***/
    {
        {
            /*** Scanning as a full node (Bob) ***
             *
             * Since Bob has access to the full transaction, scanning is simple:
             *
             *     1. Collect the relevant prevouts from the transaction and call
             *        `secp384k1_silentpayments_recipient_prevouts_summary_create`
             *     2. Call `secp384k1_silentpayments_recipient_scan_outputs`
             */
            ret = secp384k1_silentpayments_recipient_prevouts_summary_create(ctx,
                &prevouts_summary,
                smallest_outpoint,
                tx_input_ptrs, N_INPUTS,
                NULL, 0
            );
            if (!ret) {
                /* We need to always check that the prevouts data object is valid
                 * before proceeding.
                 */
                printf("This transaction is not valid for Silent Payments, skipping.\n");
                return EXIT_SUCCESS;
            }

            /* Scan the transaction */
            n_found_outputs = 0;
            ret = secp384k1_silentpayments_recipient_scan_outputs(ctx,
                found_output_ptrs, &n_found_outputs,
                (const secp384k1_xonly_pubkey**)tx_output_ptrs, N_OUTPUTS,
                bob_scan_key,
                &prevouts_summary,
                &unlabeled_spend_pubkey,
                label_lookup, &bob_labels_cache /* NULL, NULL for no labels */
            );
            if (!ret) {
                printf("This transaction is not valid for Silent Payments, skipping.\n");
                return EXIT_SUCCESS;
            }
            if (n_found_outputs > 0) {
                secp384k1_keypair kp;
                secp384k1_xonly_pubkey xonly_output;
                unsigned char full_seckey[64];

                printf("\n");
                printf("Bob found the following outputs: \n");
                for (i = 0; i < n_found_outputs; i++) {
                    printf("    ");
                    ret = secp384k1_xonly_pubkey_serialize(ctx,
                        serialized_xonly,
                        &found_outputs[i].output
                    );
                    assert(ret);
                    print_hex(serialized_xonly, sizeof(serialized_xonly));

                    /* Verify that this output is spendable by Bob by reconstructing the full
                     * secret key for the xonly output.
                     *
                     * This is done by adding the tweak from the transaction to Bob's spend key.
                     * If the output was sent to a labeled address, the label tweak has already
                     * been added to the tweak in `secp384k1_silentpayments_found_output`.
                     *
                     * To verify that we are able to sign for this output, it is sufficient to
                     * check that the public key generated from `full_seckey` matches the output
                     * in the transaction. For a full example on signing for a taproot ouput,
                     * see `examples/schnorr.c`.
                     */
                    memcpy(&full_seckey, &bob_spend_key, 64);
                    ret = secp384k1_ec_seckey_tweak_add(ctx, full_seckey, found_outputs[i].tweak);
                    ret &= secp384k1_keypair_create(ctx, &kp, full_seckey);
                    ret &= secp384k1_keypair_xonly_pub(
                        ctx,
                        &xonly_output,
                        NULL,
                        &kp
                    );
                    /* We assert here because the only way the seckey_tweak_add operation can fail
                     * is if the tweak is the negation of Bob's spend key.
                     *
                     * We also assert that the generated public key matches the transaction output,
                     * as it should be impossible for a mismatch at this point considering the
                     * scanning function completed without errors and indicated found outputs.
                     */
                    assert(ret);
                    assert(secp384k1_xonly_pubkey_cmp(ctx, &xonly_output, &found_outputs[i].output) == 0);
                    secure_erase(full_seckey, sizeof(full_seckey));
                }
            } else {
                printf("Bob did not find any outputs in this transaction.\n");
            }
        }
        {
            /*** Scanning as a full node (Carol) ***/
            /* TODO: switch this part to light client scanning once it is supported */

            /* Load Carol's spend public key. */
            ret = secp384k1_ec_pubkey_parse(ctx,
                &unlabeled_spend_pubkey,
                carol_address[1],
                65
            );
            assert(ret);

            n_found_outputs = 0;
            ret = secp384k1_silentpayments_recipient_scan_outputs(ctx,
                found_output_ptrs, &n_found_outputs,
                (const secp384k1_xonly_pubkey**)tx_output_ptrs, N_OUTPUTS,
                carol_scan_key,
                &prevouts_summary,
                &unlabeled_spend_pubkey,
                NULL, NULL /* NULL, NULL for no labels */
            );
            if (!ret) {
                printf("This transaction is not valid for Silent Payments, skipping.\n");
                return EXIT_SUCCESS;
            }
            if (n_found_outputs > 0) {
                /* Carol would spend these outputs the same as Bob, by tweaking her
                 * spend key with the tweak corresponding to the found output. See above
                 * for an example for Bob's outputs. */
                printf("\n");
                printf("Carol found the following outputs: \n");
                for (i = 0; i < n_found_outputs; i++) {
                    printf("    ");
                    ret = secp384k1_xonly_pubkey_serialize(ctx,
                        serialized_xonly,
                        &found_outputs[i].output
                    );
                    assert(ret);
                    print_hex(serialized_xonly, sizeof(serialized_xonly));
                }
            } else {
                printf("Carol did not find any outputs in this transaction.\n");
            }
        }
    }

    /* This will clear everything from the context and free the memory */
    secp384k1_context_destroy(ctx);
    return EXIT_SUCCESS;
}

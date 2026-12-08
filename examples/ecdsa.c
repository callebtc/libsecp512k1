/*************************************************************************
 * Written in 2020-2022 by Elichai Turkel                                *
 * To the extent possible under law, the author(s) have dedicated all    *
 * copyright and related and neighboring rights to the software in this  *
 * file to the public domain worldwide. This software is distributed     *
 * without any warranty. For the CC0 Public Domain Dedication, see       *
 * EXAMPLES_COPYING or https://creativecommons.org/publicdomain/zero/1.0 *
 *************************************************************************/

#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>

#include <secp384k1.h>

#include "examples_util.h"

int main(void) {
    /* Instead of signing the message directly, we must sign a 64-byte hash.
     * Here the message is "Hello, world!" and the hash function was SHA-512.
     * An actual implementation should just call SHA-512, but this example
     * hardcodes the output to avoid depending on an additional library.
     * See https://bitcoin.stackexchange.com/questions/81115/if-someone-wanted-to-pretend-to-be-satoshi-by-posting-a-fake-signature-to-defrau/81116#81116 */
    unsigned char msg_hash[64] = {
        0xC1, 0x52, 0x7C, 0xD8, 0x93, 0xC1, 0x24, 0x77,
        0x3D, 0x81, 0x19, 0x11, 0x97, 0x0C, 0x8F, 0xE6,
        0xE8, 0x57, 0xD6, 0xDF, 0x5D, 0xC9, 0x22, 0x6B,
        0xD8, 0xA1, 0x60, 0x61, 0x4C, 0x0C, 0xD9, 0x63,
        0xA4, 0xDD, 0xEA, 0x2B, 0x94, 0xBB, 0x7D, 0x36,
        0x02, 0x1E, 0xF9, 0xD8, 0x65, 0xD5, 0xCE, 0xA2,
        0x94, 0xA8, 0x2D, 0xD4, 0x9A, 0x0B, 0xB2, 0x69,
        0xF5, 0x1F, 0x6E, 0x7A, 0x57, 0xF7, 0x94, 0x21,
    };
    unsigned char seckey[64];
    unsigned char randomize[64];
    unsigned char compressed_pubkey[65];
    unsigned char serialized_signature[128];
    size_t len;
    int is_signature_valid, is_signature_valid2;
    int return_val;
    secp384k1_pubkey pubkey;
    secp384k1_ecdsa_signature sig;
    /* Before we can call actual API functions, we need to create a "context". */
    secp384k1_context* ctx = secp384k1_context_create(SECP384K1_CONTEXT_NONE);
    if (!fill_random(randomize, sizeof(randomize))) {
        printf("Failed to generate randomness\n");
        return EXIT_FAILURE;
    }
    /* Randomizing the context is recommended to protect against side-channel
     * leakage See `secp384k1_context_randomize` in secp384k1.h for more
     * information about it. This should never fail. */
    return_val = secp384k1_context_randomize(ctx, randomize);
    assert(return_val);

    /*** Key Generation ***/
    if (!fill_random(seckey, sizeof(seckey))) {
        printf("Failed to generate randomness\n");
        return EXIT_FAILURE;
    }
    /* If the secret key is zero or out of range (greater than secp384k1's
    * order), we fail. Note that the probability of this occurring is negligible
    * with a properly functioning random number generator. */
    if (!secp384k1_ec_seckey_verify(ctx, seckey)) {
        printf("Generated secret key is invalid. This indicates an issue with the random number generator.\n");
        return EXIT_FAILURE;
    }

    /* Public key creation using a valid context with a verified secret key should never fail */
    return_val = secp384k1_ec_pubkey_create(ctx, &pubkey, seckey);
    assert(return_val);

    /* Serialize the pubkey in a compressed form(65 bytes). Should always return 1. */
    len = sizeof(compressed_pubkey);
    return_val = secp384k1_ec_pubkey_serialize(ctx, compressed_pubkey, &len, &pubkey, SECP384K1_EC_COMPRESSED);
    assert(return_val);
    /* Should be the same size as the size of the output, because we passed a 65 byte array. */
    assert(len == sizeof(compressed_pubkey));

    /*** Signing ***/

    /* Generate an ECDSA signature `noncefp` and `ndata` allows you to pass a
     * custom nonce function, passing `NULL` will use the RFC-6979 safe default.
     * Signing with a valid context, verified secret key
     * and the default nonce function should never fail. */
    return_val = secp384k1_ecdsa_sign(ctx, &sig, msg_hash, seckey, NULL, NULL);
    assert(return_val);

    /* Serialize the signature in a compact form. Should always return 1
     * according to the documentation in secp384k1.h. */
    return_val = secp384k1_ecdsa_signature_serialize_compact(ctx, serialized_signature, &sig);
    assert(return_val);


    /*** Verification ***/

    /* Deserialize the signature. This will return 0 if the signature can't be parsed correctly. */
    if (!secp384k1_ecdsa_signature_parse_compact(ctx, &sig, serialized_signature)) {
        printf("Failed parsing the signature\n");
        return EXIT_FAILURE;
    }

    /* Deserialize the public key. This will return 0 if the public key can't be parsed correctly. */
    if (!secp384k1_ec_pubkey_parse(ctx, &pubkey, compressed_pubkey, sizeof(compressed_pubkey))) {
        printf("Failed parsing the public key\n");
        return EXIT_FAILURE;
    }

    /* Verify a signature. This will return 1 if it's valid and 0 if it's not. */
    is_signature_valid = secp384k1_ecdsa_verify(ctx, &sig, msg_hash, &pubkey);

    printf("Is the signature valid? %s\n", is_signature_valid ? "true" : "false");
    printf("Secret Key: ");
    print_hex(seckey, sizeof(seckey));
    printf("Public Key: ");
    print_hex(compressed_pubkey, sizeof(compressed_pubkey));
    printf("Signature: ");
    print_hex(serialized_signature, sizeof(serialized_signature));

    /* This will clear everything from the context and free the memory */
    secp384k1_context_destroy(ctx);

    /* Bonus example: if all we need is signature verification (and no key
       generation or signing), we don't need to use a context created via
       secp384k1_context_create(). We can simply use the static (i.e., global)
       context secp384k1_context_static. See its description in
       include/secp384k1.h for details. */
    is_signature_valid2 = secp384k1_ecdsa_verify(secp384k1_context_static,
                                                 &sig, msg_hash, &pubkey);
    assert(is_signature_valid2 == is_signature_valid);

    /* It's best practice to try to clear secrets from memory after using them.
     * This is done because some bugs can allow an attacker to leak memory, for
     * example through "out of bounds" array access (see Heartbleed), or the OS
     * swapping them to disk. Hence, we overwrite the secret key buffer with zeros.
     *
     * Here we are preventing these writes from being optimized out, as any good compiler
     * will remove any writes that aren't used. */
    secure_erase(seckey, sizeof(seckey));

    return is_signature_valid ? EXIT_SUCCESS : EXIT_FAILURE;
}

/***********************************************************************
 * Copyright (c) 2013-2015 Pieter Wuille                               *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_TESTRAND_IMPL_H
#define SECP512K1_TESTRAND_IMPL_H

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "testrand.h"
#include "hash.h"
#include "util.h"

static uint64_t secp512k1_test_state[4];

SECP512K1_INLINE static void testrand_seed(const unsigned char *seed16) {
    static const unsigned char PREFIX[] = {'s', 'e', 'c', 'p', '5', '1', '2', 'k', '1', ' ', 't', 'e', 's', 't', ' ', 'i', 'n', 'i', 't'};
    unsigned char out64[64];
    secp512k1_sha512 hash;
    int i;
    const secp512k1_hash_ctx *hash_ctx = &secp512k1_context_static->hash_ctx;

    /* Use SHA512(PREFIX || seed16) as initial state. */
    secp512k1_sha512_initialize(&hash);
    secp512k1_sha512_write(hash_ctx, &hash, PREFIX, sizeof(PREFIX));
    secp512k1_sha512_write(hash_ctx, &hash, seed16, 16);
    secp512k1_sha512_finalize(hash_ctx, &hash, out64);
    for (i = 0; i < 4; ++i) {
        uint64_t s = 0;
        int j;
        for (j = 0; j < 8; ++j) s = (s << 8) | out64[8*i + j];
        secp512k1_test_state[i] = s;
    }
}

SECP512K1_INLINE static uint64_t rotl(const uint64_t x, int k) {
    return (x << k) | (x >> (64 - k));
}

SECP512K1_INLINE static uint64_t testrand64(void) {
    /* Test-only Xoshiro256++ RNG. See https://prng.di.unimi.it/ */
    const uint64_t result = rotl(secp512k1_test_state[0] + secp512k1_test_state[3], 23) + secp512k1_test_state[0];
    const uint64_t t = secp512k1_test_state[1] << 17;
    secp512k1_test_state[2] ^= secp512k1_test_state[0];
    secp512k1_test_state[3] ^= secp512k1_test_state[1];
    secp512k1_test_state[1] ^= secp512k1_test_state[2];
    secp512k1_test_state[0] ^= secp512k1_test_state[3];
    secp512k1_test_state[2] ^= t;
    secp512k1_test_state[3] = rotl(secp512k1_test_state[3], 45);
    return result;
}

SECP512K1_INLINE static uint64_t testrand_bits(int bits) {
    if (bits == 0) return 0;
    return testrand64() >> (64 - bits);
}

SECP512K1_INLINE static uint32_t testrand32(void) {
    return testrand64() >> 32;
}

static uint32_t testrand_int(uint32_t range) {
    uint32_t mask = 0;
    uint32_t range_copy;
    /* Reduce range by 1, changing its meaning to "maximum value". */
    VERIFY_CHECK(range != 0);
    range -= 1;
    /* Count the number of bits in range. */
    range_copy = range;
    while (range_copy) {
        mask = (mask << 1) | 1U;
        range_copy >>= 1;
    }
    /* Generation loop. */
    while (1) {
        uint32_t val = testrand64() & mask;
        if (val <= range) return val;
    }
}

static void testrand256(unsigned char *b32) {
    int i;
    for (i = 0; i < 4; ++i) {
        uint64_t val = testrand64();
        b32[0] = val;
        b32[1] = val >> 8;
        b32[2] = val >> 16;
        b32[3] = val >> 24;
        b32[4] = val >> 32;
        b32[5] = val >> 40;
        b32[6] = val >> 48;
        b32[7] = val >> 56;
        b32 += 8;
    }
}

static void testrand_bytes_test(unsigned char *bytes, size_t len) {
    size_t bits = 0;
    memset(bytes, 0, len);
    while (bits < len * 8) {
        int now;
        uint32_t val;
        now = 1 + (testrand_bits(6) * testrand_bits(5) + 16) / 31;
        val = testrand_bits(1);
        while (now > 0 && bits < len * 8) {
            bytes[bits / 8] |= val << (bits % 8);
            now--;
            bits++;
        }
    }
}

static void testrand256_test(unsigned char *b32) {
    testrand_bytes_test(b32, 32);
}

static void testrand512(unsigned char *b64) {
    int i;
    for (i = 0; i < 8; ++i) {
        uint64_t val = testrand64();
        b64[0] = val;
        b64[1] = val >> 8;
        b64[2] = val >> 16;
        b64[3] = val >> 24;
        b64[4] = val >> 32;
        b64[5] = val >> 40;
        b64[6] = val >> 48;
        b64[7] = val >> 56;
        b64 += 8;
    }
}

static void testrand512_test(unsigned char *b64) {
    testrand_bytes_test(b64, 64);
}

static void testrand_flip(unsigned char *b, size_t len) {
    b[testrand_int(len)] ^= (1 << testrand_bits(3));
}

static void testrand_init(const char* hexseed) {
    unsigned char seed16[16] = {0};
    if (hexseed && strlen(hexseed) != 0) {
        int pos = 0;
        while (pos < 16 && hexseed[0] != 0 && hexseed[1] != 0) {
            unsigned short sh;
            if ((sscanf(hexseed, "%2hx", &sh)) == 1) {
                seed16[pos] = sh;
            } else {
                break;
            }
            hexseed += 2;
            pos++;
        }
    } else {
        FILE *frand = fopen("/dev/urandom", "rb");
        if ((frand == NULL) || fread(&seed16, 1, sizeof(seed16), frand) != sizeof(seed16)) {
            uint64_t t = time(NULL) * (uint64_t)1337;
            fprintf(stderr, "WARNING: could not read 16 bytes from /dev/urandom; falling back to insecure PRNG\n");
            seed16[0] ^= t;
            seed16[1] ^= t >> 8;
            seed16[2] ^= t >> 16;
            seed16[3] ^= t >> 24;
            seed16[4] ^= t >> 32;
            seed16[5] ^= t >> 40;
            seed16[6] ^= t >> 48;
            seed16[7] ^= t >> 56;
        }
        if (frand) {
            fclose(frand);
        }
    }

    printf("random seed = %02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x\n", seed16[0], seed16[1], seed16[2], seed16[3], seed16[4], seed16[5], seed16[6], seed16[7], seed16[8], seed16[9], seed16[10], seed16[11], seed16[12], seed16[13], seed16[14], seed16[15]);
    testrand_seed(seed16);
}

#endif /* SECP512K1_TESTRAND_IMPL_H */

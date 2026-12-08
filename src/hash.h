/***********************************************************************
 * Copyright (c) 2014 Pieter Wuille                                    *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_HASH_H
#define SECP512K1_HASH_H

#include <stdlib.h>
#include <stdint.h>

#include "../include/secp512k1.h"

typedef struct {
    secp512k1_sha512_compression_function fn_sha512_compression;
} secp512k1_hash_ctx;

static void secp512k1_hash_ctx_init(secp512k1_hash_ctx *hash_ctx);

typedef struct {
    uint64_t s[8];
    unsigned char buf[128];
    uint64_t bytes;
} secp512k1_sha512;

static void secp512k1_sha512_initialize(secp512k1_sha512 *hash);
/* Initialize a SHA512 hash state with a precomputed midstate.
 * The byte counter must be a multiple of 128, i.e., there must be no unwritten
 * bytes in the buffer. */
static void secp512k1_sha512_initialize_midstate(secp512k1_sha512 *hash, uint64_t bytes, const uint64_t state[8]);
static void secp512k1_sha512_write(const secp512k1_hash_ctx *hash_ctx, secp512k1_sha512 *hash, const unsigned char *data, size_t size);
static void secp512k1_sha512_finalize(const secp512k1_hash_ctx *hash_ctx, secp512k1_sha512 *hash, unsigned char *out64);
static void secp512k1_sha512_clear(secp512k1_sha512 *hash);

typedef struct {
    secp512k1_sha512 inner, outer;
} secp512k1_hmac_sha512;

static void secp512k1_hmac_sha512_initialize(const secp512k1_hash_ctx *hash_ctx, secp512k1_hmac_sha512 *hash, const unsigned char *key, size_t size);
static void secp512k1_hmac_sha512_write(const secp512k1_hash_ctx *hash_ctx, secp512k1_hmac_sha512 *hash, const unsigned char *data, size_t size);
static void secp512k1_hmac_sha512_finalize(const secp512k1_hash_ctx *hash_ctx, secp512k1_hmac_sha512 *hash, unsigned char *out64);
static void secp512k1_hmac_sha512_clear(secp512k1_hmac_sha512 *hash);

typedef struct {
    unsigned char v[64];
    unsigned char k[64];
    int retry;
} secp512k1_rfc6979_hmac_sha512;

static void secp512k1_rfc6979_hmac_sha512_initialize(const secp512k1_hash_ctx *hash_ctx, secp512k1_rfc6979_hmac_sha512 *rng, const unsigned char *key, size_t keylen);
static void secp512k1_rfc6979_hmac_sha512_generate(const secp512k1_hash_ctx *hash_ctx, secp512k1_rfc6979_hmac_sha512 *rng, unsigned char *out, size_t outlen);
static void secp512k1_rfc6979_hmac_sha512_finalize(secp512k1_rfc6979_hmac_sha512 *rng);
static void secp512k1_rfc6979_hmac_sha512_clear(secp512k1_rfc6979_hmac_sha512 *rng);

#endif /* SECP512K1_HASH_H */

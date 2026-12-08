/***********************************************************************
 * Copyright (c) 2014 Pieter Wuille                                    *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP384K1_HASH_H
#define SECP384K1_HASH_H

#include <stdlib.h>
#include <stdint.h>

#include "../include/secp384k1.h"

typedef struct {
    secp384k1_sha512_compression_function fn_sha512_compression;
} secp384k1_hash_ctx;

static void secp384k1_hash_ctx_init(secp384k1_hash_ctx *hash_ctx);

typedef struct {
    uint64_t s[8];
    unsigned char buf[128];
    uint64_t bytes;
} secp384k1_sha512;

static void secp384k1_sha512_initialize(secp384k1_sha512 *hash);
/* Initialize a SHA512 hash state with a precomputed midstate.
 * The byte counter must be a multiple of 128, i.e., there must be no unwritten
 * bytes in the buffer. */
static void secp384k1_sha512_initialize_midstate(secp384k1_sha512 *hash, uint64_t bytes, const uint64_t state[8]);
static void secp384k1_sha512_write(const secp384k1_hash_ctx *hash_ctx, secp384k1_sha512 *hash, const unsigned char *data, size_t size);
static void secp384k1_sha512_finalize(const secp384k1_hash_ctx *hash_ctx, secp384k1_sha512 *hash, unsigned char *out64);
static void secp384k1_sha512_clear(secp384k1_sha512 *hash);

typedef struct {
    secp384k1_sha512 inner, outer;
} secp384k1_hmac_sha512;

static void secp384k1_hmac_sha512_initialize(const secp384k1_hash_ctx *hash_ctx, secp384k1_hmac_sha512 *hash, const unsigned char *key, size_t size);
static void secp384k1_hmac_sha512_write(const secp384k1_hash_ctx *hash_ctx, secp384k1_hmac_sha512 *hash, const unsigned char *data, size_t size);
static void secp384k1_hmac_sha512_finalize(const secp384k1_hash_ctx *hash_ctx, secp384k1_hmac_sha512 *hash, unsigned char *out64);
static void secp384k1_hmac_sha512_clear(secp384k1_hmac_sha512 *hash);

typedef struct {
    unsigned char v[64];
    unsigned char k[64];
    int retry;
} secp384k1_rfc6979_hmac_sha512;

static void secp384k1_rfc6979_hmac_sha512_initialize(const secp384k1_hash_ctx *hash_ctx, secp384k1_rfc6979_hmac_sha512 *rng, const unsigned char *key, size_t keylen);
static void secp384k1_rfc6979_hmac_sha512_generate(const secp384k1_hash_ctx *hash_ctx, secp384k1_rfc6979_hmac_sha512 *rng, unsigned char *out, size_t outlen);
static void secp384k1_rfc6979_hmac_sha512_finalize(secp384k1_rfc6979_hmac_sha512 *rng);
static void secp384k1_rfc6979_hmac_sha512_clear(secp384k1_rfc6979_hmac_sha512 *rng);

#endif /* SECP384K1_HASH_H */

/***********************************************************************
 * Copyright (c) 2020 Pieter Wuille                                    *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_SELFTEST_H
#define SECP512K1_SELFTEST_H

#include "hash.h"

#include <string.h>

/* Check that the compiler does not miscompile memcmp.
 *
 * GCC 9.2 to 9.5, 10.1 and 10.2 may stop comparing at the first zero
 * byte of a constant array when optimizing with -O2 or -O3, see
 * https://gcc.gnu.org/bugzilla/show_bug.cgi?id=95189 (fixed in GCC 10.3).
 * On affected compilers, building with -fno-builtin-memcmp works around
 * the bug.
 */
static int secp512k1_selftest_memcmp(void) {
    char a[] = "\0abc";
    /* volatile is required to trigger the bug. */
    volatile int res = memcmp(a, "\0\0\0\0", 4);
    return res != 0;
}

static int secp512k1_selftest_sha512(secp512k1_sha512_compression_function fn_compression) {
    secp512k1_hash_ctx hash_ctx;
    static const char *input63 = "For this sample, this 63-byte string will be used as input data";
    static const unsigned char output64[64] = {
        0xb3, 0xde, 0x4a, 0xfb, 0xc5, 0x16, 0xd2, 0x47, 0x8f, 0xe9, 0xb5, 0x18, 0xd0, 0x63, 0xbd, 0xa6,
        0xc8, 0xdd, 0x65, 0xfc, 0x38, 0x40, 0x2d, 0xd8, 0x1d, 0x1e, 0xb7, 0x36, 0x4e, 0x72, 0xfb, 0x6e,
        0x66, 0x63, 0xcf, 0x6d, 0x27, 0x71, 0xc8, 0xf5, 0xa6, 0xda, 0x09, 0x60, 0x17, 0x12, 0xfb, 0x3d,
        0x2a, 0x36, 0xc6, 0xff, 0xea, 0x3e, 0x28, 0xb0, 0x81, 0x8b, 0x05, 0xb0, 0xa8, 0x66, 0x07, 0x66,
    };
    unsigned char out[64];
    secp512k1_sha512 hasher;
    secp512k1_sha512_initialize(&hasher);
    hash_ctx.fn_sha512_compression = fn_compression;
    secp512k1_sha512_write(&hash_ctx, &hasher, (const unsigned char*)input63, 63);
    secp512k1_sha512_finalize(&hash_ctx, &hasher, out);
    if (memcmp(out, output64, 64) != 0) {
        return 0;
    }
    if (fn_compression != secp512k1_sha512_transform && !secp512k1_sha512_smoke_test(fn_compression)) {
        return 0;
    }
    return 1;
}

static int secp512k1_selftest_passes(void) {
    return secp512k1_selftest_memcmp()
        /* Use default sha512 compression */
        && secp512k1_selftest_sha512(secp512k1_sha512_transform);
}

#endif /* SECP512K1_SELFTEST_H */

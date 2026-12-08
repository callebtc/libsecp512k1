/***********************************************************************
 * Copyright (c) 2015 Pieter Wuille, Andrew Poelstra                   *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_MODULE_ECDH_BENCH_H
#define SECP512K1_MODULE_ECDH_BENCH_H

#include "../../../include/secp512k1_ecdh.h"

typedef struct {
    const secp512k1_context *ctx;
    secp512k1_pubkey point;
    unsigned char scalar[64];
} bench_ecdh_data;

static void bench_ecdh_setup(void* arg) {
    int i;
    bench_ecdh_data *data = (bench_ecdh_data*)arg;
    const unsigned char point[] = {
        0x03,
        0xed, 0x0f, 0x7a, 0x1b, 0xae, 0x43, 0xb1, 0x26,
        0x04, 0xfc, 0xbd, 0x95, 0x93, 0x80, 0xef, 0x4b,
        0x72, 0x4b, 0x44, 0x1d, 0xcd, 0xf9, 0x8e, 0x8f,
        0xa6, 0x10, 0x95, 0x06, 0x69, 0x2c, 0x8b, 0xd7,
        0x31, 0xf6, 0x82, 0x2f, 0xf0, 0xa7, 0x93, 0x14,
        0x6a, 0xd5, 0x47, 0x39, 0x72, 0x0b, 0x2c, 0xc7,
        0x38, 0xdd, 0x12, 0xb8, 0x3f, 0x4a, 0x1d, 0xe6,
        0x23, 0x6d, 0x91, 0x79, 0x4c, 0x8a, 0x57, 0xb5
    };

    for (i = 0; i < 64; i++) {
        data->scalar[i] = i + 1;
    }
    CHECK(secp512k1_ec_pubkey_parse(data->ctx, &data->point, point, sizeof(point)) == 1);
}

static void bench_ecdh(void* arg, int iters) {
    int i;
    unsigned char res[64];
    bench_ecdh_data *data = (bench_ecdh_data*)arg;

    for (i = 0; i < iters; i++) {
        CHECK(secp512k1_ecdh(data->ctx, res, &data->point, data->scalar, NULL, NULL) == 1);
    }
}

static void run_ecdh_bench(int iters, int argc, char** argv) {
    bench_ecdh_data data;
    int d = argc == 1;

    data.ctx = secp512k1_context_static;

    if (d || have_flag(argc, argv, "ecdh")) run_benchmark("ecdh", bench_ecdh, bench_ecdh_setup, NULL, &data, 10, iters);
}

#endif /* SECP512K1_MODULE_ECDH_BENCH_H */

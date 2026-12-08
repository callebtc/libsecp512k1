/***********************************************************************
 * Copyright (c) 2014-2015 Pieter Wuille                               *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/
#include <stdio.h>
#include <stdlib.h>

#include "secp512k1.c"
#include "../include/secp512k1.h"

#include "assumptions.h"
#include "util.h"
#include "hash_impl.h"
#include "field_impl.h"
#include "group_impl.h"
#include "scalar_impl.h"
#include "ecmult_impl.h"
#include "bench.h"

static void help(const char *executable_path, int default_iters) {
    printf("Benchmarks various internal routines.\n");
    printf("\n");
    printf("The default number of iterations for each benchmark is %d. This can be\n", default_iters);
    printf("customized using the SECP512K1_BENCH_ITERS environment variable.\n");
    printf("\n");
    printf("Usage: %s [args]\n", executable_path);
    printf("By default, all benchmarks will be run.\n");
    printf("args:\n");
    printf("    help       : display this help and exit\n");
    printf("    scalar     : all scalar operations (add, half, inverse, mul, negate, split)\n");
    printf("    field      : all field operations (half, inverse, issquare, mul, normalize, sqr, sqrt)\n");
    printf("    group      : all group operations (add, double, to_affine)\n");
    printf("    ecmult     : all point multiplication operations (ecmult_wnaf) \n");
    printf("    hash       : all hash algorithms (hmac, rng6979, sha512)\n");
    printf("    context    : all context object operations (context_create)\n");
    printf("\n");
}

typedef struct {
    const secp512k1_context* ctx;
    secp512k1_scalar scalar[2];
    secp512k1_fe fe[4];
    secp512k1_ge ge[2];
    secp512k1_gej gej[2];
    unsigned char data[128];
    int wnaf[512];
} bench_inv;

static void bench_setup(void* arg) {
    bench_inv *data = (bench_inv*)arg;

    static const unsigned char init[4][64] = {
        /* Initializer for scalar[0], fe[0], first half of data, the X coordinate of ge[0],
           and the (implied affine) X coordinate of gej[0]. */
        {
            0xd5, 0xfe, 0xb7, 0x03, 0xac, 0xa9, 0x5c, 0x2c,
            0xf2, 0xd8, 0xb4, 0x4a, 0x30, 0xef, 0x64, 0xd6,
            0x76, 0x80, 0x62, 0x98, 0x98, 0x2d, 0x29, 0xaa,
            0xaa, 0xe7, 0xb1, 0xeb, 0xdd, 0xf2, 0x9f, 0xc6,
            0x8a, 0x1c, 0xb0, 0xb1, 0xa6, 0x87, 0xac, 0x5e,
            0x26, 0x5c, 0xae, 0x72, 0xd2, 0xe4, 0xf5, 0x27,
            0xcc, 0xd5, 0x20, 0x7f, 0x2e, 0x1b, 0x03, 0x98,
            0xd4, 0x12, 0x35, 0xf3, 0x72, 0x64, 0xde, 0x13
        },
        /* Initializer for scalar[1], fe[1], second half of data, the X coordinate of ge[1],
           and the (implied affine) X coordinate of gej[1]. */
        {
            0xef, 0xe7, 0x0e, 0x08, 0xf8, 0x38, 0xe3, 0x98,
            0xaf, 0x7e, 0xa5, 0xaa, 0xf9, 0x36, 0x35, 0xde,
            0xe4, 0x35, 0x64, 0x9f, 0x56, 0xed, 0x01, 0x8e,
            0xbc, 0x61, 0xe7, 0x89, 0x97, 0x42, 0x39, 0xe4,
            0x3c, 0xcc, 0x36, 0x4e, 0xe3, 0x7b, 0x02, 0x45,
            0x49, 0x2e, 0x68, 0x24, 0x26, 0xfd, 0xcf, 0xbf,
            0x31, 0xf5, 0x48, 0x20, 0xb0, 0x32, 0xed, 0x02,
            0x78, 0x17, 0x33, 0x34, 0x7f, 0xcd, 0xe9, 0x5c
        },
        /* Initializer for fe[2] and the Z coordinate of gej[0]. */
        {
            0x7b, 0xd2, 0xf9, 0x22, 0xf8, 0x55, 0x68, 0xfc,
            0xaf, 0x33, 0xe4, 0xd6, 0x89, 0x3b, 0xb4, 0xf9,
            0x1e, 0xb4, 0x77, 0x33, 0x33, 0x9b, 0x6f, 0x37,
            0x37, 0xd3, 0x92, 0x6b, 0x02, 0x71, 0xb9, 0x2c,
            0x30, 0xb7, 0x9c, 0x4b, 0x4f, 0x12, 0x0e, 0xd2,
            0x38, 0xf1, 0xf6, 0x3e, 0x41, 0x2e, 0x84, 0x92,
            0xbe, 0xe5, 0x37, 0x06, 0x7b, 0xf5, 0x35, 0x9b,
            0x8f, 0xaa, 0x2c, 0x84, 0x8a, 0x09, 0xdd, 0xa7
        },
        /* Initializer for fe[3] and the Z coordinate of gej[1]. */
        {
            0x61, 0x03, 0x8f, 0x73, 0x91, 0x5f, 0xf1, 0x4d,
            0xaf, 0x47, 0x9f, 0x3a, 0x6d, 0xe1, 0x7d, 0xec,
            0x35, 0x28, 0x63, 0x16, 0x34, 0x4a, 0x4c, 0xed,
            0x14, 0x7a, 0x92, 0x3a, 0xb0, 0x93, 0x3a, 0xee,
            0x5d, 0xc9, 0x0d, 0x1a, 0x81, 0x88, 0x93, 0xbf,
            0xeb, 0xc7, 0xaf, 0x30, 0x6c, 0x1c, 0xab, 0xc4,
            0xc9, 0xe5, 0x7b, 0xba, 0xd5, 0xb4, 0x02, 0x13,
            0x08, 0x50, 0x78, 0xac, 0xcb, 0xc4, 0x5f, 0x1b
        }
    };

    /* Customize context if needed */
    data->ctx = secp512k1_context_static;

    secp512k1_scalar_set_b64(&data->scalar[0], init[0], NULL);
    secp512k1_scalar_set_b64(&data->scalar[1], init[1], NULL);
    secp512k1_fe_set_b64_limit(&data->fe[0], init[0]);
    secp512k1_fe_set_b64_limit(&data->fe[1], init[1]);
    secp512k1_fe_set_b64_limit(&data->fe[2], init[2]);
    secp512k1_fe_set_b64_limit(&data->fe[3], init[3]);
    CHECK(secp512k1_ge_set_xo_var(&data->ge[0], &data->fe[0], 0));
    CHECK(secp512k1_ge_set_xo_var(&data->ge[1], &data->fe[1], 1));
    secp512k1_gej_set_ge(&data->gej[0], &data->ge[0]);
    secp512k1_gej_rescale(&data->gej[0], &data->fe[2]);
    secp512k1_gej_set_ge(&data->gej[1], &data->ge[1]);
    secp512k1_gej_rescale(&data->gej[1], &data->fe[3]);
    memcpy(data->data, init[0], 64);
    memcpy(data->data + 64, init[1], 64);
}

static void bench_scalar_add(void* arg, int iters) {
    int i, j = 0;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        j += secp512k1_scalar_add(&data->scalar[0], &data->scalar[0], &data->scalar[1]);
    }
    CHECK(j <= iters);
}

static void bench_scalar_negate(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp512k1_scalar_negate(&data->scalar[0], &data->scalar[0]);
    }
}

static void bench_scalar_half(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;
    secp512k1_scalar s = data->scalar[0];

    for (i = 0; i < iters; i++) {
        secp512k1_scalar_half(&s, &s);
    }

    data->scalar[0] = s;
}

static void bench_scalar_mul(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp512k1_scalar_mul(&data->scalar[0], &data->scalar[0], &data->scalar[1]);
    }
}

static void bench_scalar_split(void* arg, int iters) {
    int i, j = 0;
    bench_inv *data = (bench_inv*)arg;
    secp512k1_scalar tmp;

    for (i = 0; i < iters; i++) {
        secp512k1_scalar_split_lambda(&tmp, &data->scalar[1], &data->scalar[0]);
        j += secp512k1_scalar_add(&data->scalar[0], &tmp, &data->scalar[1]);
    }
    CHECK(j <= iters);
}

static void bench_scalar_inverse(void* arg, int iters) {
    int i, j = 0;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp512k1_scalar_inverse(&data->scalar[0], &data->scalar[0]);
        j += secp512k1_scalar_add(&data->scalar[0], &data->scalar[0], &data->scalar[1]);
    }
    CHECK(j <= iters);
}

static void bench_scalar_inverse_var(void* arg, int iters) {
    int i, j = 0;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp512k1_scalar_inverse_var(&data->scalar[0], &data->scalar[0]);
        j += secp512k1_scalar_add(&data->scalar[0], &data->scalar[0], &data->scalar[1]);
    }
    CHECK(j <= iters);
}

static void bench_field_half(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp512k1_fe_half(&data->fe[0]);
    }
}

static void bench_field_normalize(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp512k1_fe_normalize(&data->fe[0]);
    }
}

static void bench_field_normalize_var(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    /* Note that this benchmark measures the optimistic path. The worst-case path with the final
       reduction is very unlikely to be needed, so this is representative of the common case. */
    for (i = 0; i < iters; i++) {
        secp512k1_fe_normalize_var(&data->fe[0]);
    }
}

static void bench_field_normalize_weak(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp512k1_fe_normalize_weak(&data->fe[0]);
    }
}

static void bench_field_mul(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp512k1_fe_mul(&data->fe[0], &data->fe[0], &data->fe[1]);
    }
}

static void bench_field_sqr(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp512k1_fe_sqr(&data->fe[0], &data->fe[0]);
    }
}

static void bench_field_inverse(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp512k1_fe_inv(&data->fe[0], &data->fe[0]);
        secp512k1_fe_add(&data->fe[0], &data->fe[1]);
    }
}

static void bench_field_inverse_var(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp512k1_fe_inv_var(&data->fe[0], &data->fe[0]);
        secp512k1_fe_add(&data->fe[0], &data->fe[1]);
    }
}

static void bench_field_sqrt(void* arg, int iters) {
    int i, j = 0;
    bench_inv *data = (bench_inv*)arg;
    secp512k1_fe t;

    for (i = 0; i < iters; i++) {
        t = data->fe[0];
        j += secp512k1_fe_sqrt(&data->fe[0], &t);
        secp512k1_fe_add(&data->fe[0], &data->fe[1]);
    }
    CHECK(j <= iters);
}

static void bench_field_is_square_var(void* arg, int iters) {
    int i, j = 0;
    bench_inv *data = (bench_inv*)arg;
    secp512k1_fe t = data->fe[0];

    for (i = 0; i < iters; i++) {
        j += secp512k1_fe_is_square_var(&t);
        secp512k1_fe_add(&t, &data->fe[1]);
        secp512k1_fe_normalize_var(&t);
    }
    CHECK(j <= iters);
}

static void bench_group_double_var(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp512k1_gej_double_var(&data->gej[0], &data->gej[0], NULL);
    }
}

static void bench_group_add_var(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp512k1_gej_add_var(&data->gej[0], &data->gej[0], &data->gej[1], NULL);
    }
}

static void bench_group_add_affine(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp512k1_gej_add_ge(&data->gej[0], &data->gej[0], &data->ge[1]);
    }
}

static void bench_group_add_affine_var(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp512k1_gej_add_ge_var(&data->gej[0], &data->gej[0], &data->ge[1], NULL);
    }
}

static void bench_group_add_zinv_var(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        secp512k1_gej_add_zinv_var(&data->gej[0], &data->gej[0], &data->ge[1], &data->gej[0].y);
    }
}

static void bench_group_to_affine_var(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; ++i) {
        secp512k1_ge_set_gej_var(&data->ge[1], &data->gej[0]);
        /* Use the output affine X/Y coordinates to vary the input X/Y/Z coordinates.
           Note that the resulting coordinates will generally not correspond to a point
           on the curve, but this is not a problem for the code being benchmarked here.
           Adding and normalizing have less overhead than EC operations (which could
           guarantee the point remains on the curve). */
        secp512k1_fe_add(&data->gej[0].x, &data->ge[1].y);
        secp512k1_fe_add(&data->gej[0].y, &data->fe[2]);
        secp512k1_fe_add(&data->gej[0].z, &data->ge[1].x);
        secp512k1_fe_normalize_var(&data->gej[0].x);
        secp512k1_fe_normalize_var(&data->gej[0].y);
        secp512k1_fe_normalize_var(&data->gej[0].z);
    }
}

static void bench_ecmult_wnaf(void* arg, int iters) {
    int i, bits = 0, overflow = 0;
    bench_inv *data = (bench_inv*)arg;

    for (i = 0; i < iters; i++) {
        bits += secp512k1_ecmult_wnaf(data->wnaf, 512, &data->scalar[0], WINDOW_A);
        overflow += secp512k1_scalar_add(&data->scalar[0], &data->scalar[0], &data->scalar[1]);
    }
    CHECK(overflow >= 0);
    CHECK(bits <= 512*iters);
}

static void bench_sha512(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;
    secp512k1_sha512 sha;
    const secp512k1_hash_ctx *hash_ctx = &data->ctx->hash_ctx;

    for (i = 0; i < iters; i++) {
        secp512k1_sha512_initialize(&sha);
        secp512k1_sha512_write(hash_ctx, &sha, data->data, 64);
        secp512k1_sha512_finalize(hash_ctx, &sha, data->data);
    }
}

static void bench_hmac_sha512(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;
    secp512k1_hmac_sha512 hmac;
    const secp512k1_hash_ctx *hash_ctx = &data->ctx->hash_ctx;

    for (i = 0; i < iters; i++) {
        secp512k1_hmac_sha512_initialize(hash_ctx, &hmac, data->data, 64);
        secp512k1_hmac_sha512_write(hash_ctx, &hmac, data->data, 64);
        secp512k1_hmac_sha512_finalize(hash_ctx, &hmac, data->data);
    }
}

static void bench_rfc6979_hmac_sha512(void* arg, int iters) {
    int i;
    bench_inv *data = (bench_inv*)arg;
    secp512k1_rfc6979_hmac_sha512 rng;
    const secp512k1_hash_ctx *hash_ctx = &data->ctx->hash_ctx;

    for (i = 0; i < iters; i++) {
        secp512k1_rfc6979_hmac_sha512_initialize(hash_ctx, &rng, data->data, 128);
        secp512k1_rfc6979_hmac_sha512_generate(hash_ctx, &rng, data->data, 64);
    }
}

static void bench_context(void* arg, int iters) {
    int i;
    (void)arg;
    for (i = 0; i < iters; i++) {
        secp512k1_context_destroy(secp512k1_context_create(SECP512K1_CONTEXT_NONE));
    }
}

int main(int argc, char **argv) {
    bench_inv data;
    int d = argc == 1; /* default */
    int default_iters = 20000;
    int iters = get_iters(default_iters);
    if (iters == 0) {
        help(argv[0], default_iters);
        return EXIT_FAILURE;
    }

    if (argc > 1) {
        if (have_flag(argc, argv, "-h")
           || have_flag(argc, argv, "--help")
           || have_flag(argc, argv, "help")) {
            help(argv[0], default_iters);
            return EXIT_SUCCESS;
        }
    }

    print_output_table_header_row();

    if (d || have_flag(argc, argv, "scalar") || have_flag(argc, argv, "half")) run_benchmark("scalar_half", bench_scalar_half, bench_setup, NULL, &data, 10, iters*100);
    if (d || have_flag(argc, argv, "scalar") || have_flag(argc, argv, "add")) run_benchmark("scalar_add", bench_scalar_add, bench_setup, NULL, &data, 10, iters*100);
    if (d || have_flag(argc, argv, "scalar") || have_flag(argc, argv, "negate")) run_benchmark("scalar_negate", bench_scalar_negate, bench_setup, NULL, &data, 10, iters*100);
    if (d || have_flag(argc, argv, "scalar") || have_flag(argc, argv, "mul")) run_benchmark("scalar_mul", bench_scalar_mul, bench_setup, NULL, &data, 10, iters*10);
    if (d || have_flag(argc, argv, "scalar") || have_flag(argc, argv, "split")) run_benchmark("scalar_split", bench_scalar_split, bench_setup, NULL, &data, 10, iters);
    if (d || have_flag(argc, argv, "scalar") || have_flag(argc, argv, "inverse")) run_benchmark("scalar_inverse", bench_scalar_inverse, bench_setup, NULL, &data, 10, iters);
    if (d || have_flag(argc, argv, "scalar") || have_flag(argc, argv, "inverse")) run_benchmark("scalar_inverse_var", bench_scalar_inverse_var, bench_setup, NULL, &data, 10, iters);

    if (d || have_flag(argc, argv, "field") || have_flag(argc, argv, "half")) run_benchmark("field_half", bench_field_half, bench_setup, NULL, &data, 10, iters*100);
    if (d || have_flag(argc, argv, "field") || have_flag(argc, argv, "normalize")) run_benchmark("field_normalize", bench_field_normalize, bench_setup, NULL, &data, 10, iters*100);
    if (d || have_flag(argc, argv, "field") || have_flag(argc, argv, "normalize")) run_benchmark("field_normalize_var", bench_field_normalize_var, bench_setup, NULL, &data, 10, iters*100);
    if (d || have_flag(argc, argv, "field") || have_flag(argc, argv, "normalize")) run_benchmark("field_normalize_weak", bench_field_normalize_weak, bench_setup, NULL, &data, 10, iters*100);
    if (d || have_flag(argc, argv, "field") || have_flag(argc, argv, "sqr")) run_benchmark("field_sqr", bench_field_sqr, bench_setup, NULL, &data, 10, iters*10);
    if (d || have_flag(argc, argv, "field") || have_flag(argc, argv, "mul")) run_benchmark("field_mul", bench_field_mul, bench_setup, NULL, &data, 10, iters*10);
    if (d || have_flag(argc, argv, "field") || have_flag(argc, argv, "inverse")) run_benchmark("field_inverse", bench_field_inverse, bench_setup, NULL, &data, 10, iters);
    if (d || have_flag(argc, argv, "field") || have_flag(argc, argv, "inverse")) run_benchmark("field_inverse_var", bench_field_inverse_var, bench_setup, NULL, &data, 10, iters);
    if (d || have_flag(argc, argv, "field") || have_flag(argc, argv, "issquare")) run_benchmark("field_is_square_var", bench_field_is_square_var, bench_setup, NULL, &data, 10, iters);
    if (d || have_flag(argc, argv, "field") || have_flag(argc, argv, "sqrt")) run_benchmark("field_sqrt", bench_field_sqrt, bench_setup, NULL, &data, 10, iters);

    if (d || have_flag(argc, argv, "group") || have_flag(argc, argv, "double")) run_benchmark("group_double_var", bench_group_double_var, bench_setup, NULL, &data, 10, iters*10);
    if (d || have_flag(argc, argv, "group") || have_flag(argc, argv, "add")) run_benchmark("group_add_var", bench_group_add_var, bench_setup, NULL, &data, 10, iters*10);
    if (d || have_flag(argc, argv, "group") || have_flag(argc, argv, "add")) run_benchmark("group_add_affine", bench_group_add_affine, bench_setup, NULL, &data, 10, iters*10);
    if (d || have_flag(argc, argv, "group") || have_flag(argc, argv, "add")) run_benchmark("group_add_affine_var", bench_group_add_affine_var, bench_setup, NULL, &data, 10, iters*10);
    if (d || have_flag(argc, argv, "group") || have_flag(argc, argv, "add")) run_benchmark("group_add_zinv_var", bench_group_add_zinv_var, bench_setup, NULL, &data, 10, iters*10);
    if (d || have_flag(argc, argv, "group") || have_flag(argc, argv, "to_affine")) run_benchmark("group_to_affine_var", bench_group_to_affine_var, bench_setup, NULL, &data, 10, iters);

    if (d || have_flag(argc, argv, "ecmult") || have_flag(argc, argv, "wnaf")) run_benchmark("ecmult_wnaf", bench_ecmult_wnaf, bench_setup, NULL, &data, 10, iters);

    if (d || have_flag(argc, argv, "hash") || have_flag(argc, argv, "sha512")) run_benchmark("hash_sha512", bench_sha512, bench_setup, NULL, &data, 10, iters);
    if (d || have_flag(argc, argv, "hash") || have_flag(argc, argv, "hmac")) run_benchmark("hash_hmac_sha512", bench_hmac_sha512, bench_setup, NULL, &data, 10, iters);
    if (d || have_flag(argc, argv, "hash") || have_flag(argc, argv, "rng6979")) run_benchmark("hash_rfc6979_hmac_sha512", bench_rfc6979_hmac_sha512, bench_setup, NULL, &data, 10, iters);

    if (d || have_flag(argc, argv, "context")) run_benchmark("context_create", bench_context, bench_setup, NULL, &data, 10, iters);

    return EXIT_SUCCESS;
}

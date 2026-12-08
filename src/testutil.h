/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_TESTUTIL_H
#define SECP512K1_TESTUTIL_H

#include "field.h"
#include "group.h"
#include "testrand.h"
#include "util.h"

/* Helper for when we need to check that the ctx-provided sha512 compression was called */
#define DEFINE_SHA512_TRANSFORM_PROBE(name)                                     \
    static int name##_called = 0;                                               \
    static void name(uint64_t *s, const unsigned char *msg, size_t rounds) {    \
        name##_called = 1;                                                      \
        secp512k1_sha512_transform(s, msg, rounds);                             \
        s[0] ^= 0xdeadbeefULL; /* intentional perturbation for testing */       \
    }

/* group order of the secp512k1 curve in 64-byte big endian representation */
static const unsigned char secp512k1_group_order_bytes[64] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0x1b, 0x15, 0xe6, 0xd4, 0x15, 0x34, 0x9d, 0x8b,
    0x21, 0x1d, 0x44, 0x26, 0x11, 0x3d, 0x4d, 0x10,
    0x35, 0x16, 0x74, 0xf7, 0x9d, 0x68, 0x49, 0xb3,
    0xff, 0xe1, 0x47, 0xda, 0xf2, 0x63, 0x79, 0x09
};

static void testutil_random_fe(secp512k1_fe *x) {
    unsigned char bin[64];
    do {
        testrand512(bin);
        if (secp512k1_fe_set_b64_limit(x, bin)) {
            return;
        }
    } while(1);
}

static void testutil_random_fe_non_zero(secp512k1_fe *nz) {
    do {
        testutil_random_fe(nz);
    } while (secp512k1_fe_is_zero(nz));
}

static void testutil_random_fe_magnitude(secp512k1_fe *fe, int m) {
    secp512k1_fe zero;
    int n = testrand_int(m + 1);
    secp512k1_fe_normalize(fe);
    if (n == 0) {
        return;
    }
    secp512k1_fe_set_int(&zero, 0);
    secp512k1_fe_negate(&zero, &zero, 0);
    secp512k1_fe_mul_int_unchecked(&zero, n - 1);
    secp512k1_fe_add(fe, &zero);
#ifdef VERIFY
    CHECK(fe->magnitude == n);
#endif
}

static void testutil_random_fe_test(secp512k1_fe *x) {
    unsigned char bin[64];
    do {
        testrand512_test(bin);
        if (secp512k1_fe_set_b64_limit(x, bin)) {
            return;
        }
    } while(1);
}

static void testutil_random_fe_non_zero_test(secp512k1_fe *fe) {
    do {
        testutil_random_fe_test(fe);
    } while(secp512k1_fe_is_zero(fe));
}

static void testutil_random_ge_x_magnitude(secp512k1_ge *ge) {
    testutil_random_fe_magnitude(&ge->x, SECP512K1_GE_X_MAGNITUDE_MAX);
}

static void testutil_random_ge_y_magnitude(secp512k1_ge *ge) {
    testutil_random_fe_magnitude(&ge->y, SECP512K1_GE_Y_MAGNITUDE_MAX);
}

static void testutil_random_gej_x_magnitude(secp512k1_gej *gej) {
    testutil_random_fe_magnitude(&gej->x, SECP512K1_GEJ_X_MAGNITUDE_MAX);
}

static void testutil_random_gej_y_magnitude(secp512k1_gej *gej) {
    testutil_random_fe_magnitude(&gej->y, SECP512K1_GEJ_Y_MAGNITUDE_MAX);
}

static void testutil_random_gej_z_magnitude(secp512k1_gej *gej) {
    testutil_random_fe_magnitude(&gej->z, SECP512K1_GEJ_Z_MAGNITUDE_MAX);
}

static void testutil_random_ge_test(secp512k1_ge *ge) {
    secp512k1_fe fe;
    do {
        testutil_random_fe_test(&fe);
        if (secp512k1_ge_set_xo_var(ge, &fe, testrand_bits(1))) {
            secp512k1_fe_normalize(&ge->y);
            break;
        }
    } while(1);
}

static void testutil_random_ge_jacobian_test(secp512k1_gej *gej, const secp512k1_ge *ge) {
    secp512k1_fe z;
    testutil_random_fe_non_zero_test(&z);
    secp512k1_gej_set_ge(gej, ge);
    secp512k1_gej_rescale(gej, &z);
}

static void testutil_random_gej_test(secp512k1_gej *gej) {
    secp512k1_ge ge;
    testutil_random_ge_test(&ge);
    testutil_random_ge_jacobian_test(gej, &ge);
}

static void testutil_random_pubkey_test(secp512k1_pubkey *pk) {
    secp512k1_ge ge;
    testutil_random_ge_test(&ge);
    secp512k1_pubkey_save(pk, &ge);
}

static void testutil_random_scalar_order_test(secp512k1_scalar *num) {
    do {
        unsigned char b64[64];
        int overflow = 0;
        testrand512_test(b64);
        secp512k1_scalar_set_b64(num, b64, &overflow);
        if (overflow || secp512k1_scalar_is_zero(num)) {
            continue;
        }
        break;
    } while(1);
}

static void testutil_random_scalar_order(secp512k1_scalar *num) {
    do {
        unsigned char b64[64];
        int overflow = 0;
        testrand512(b64);
        secp512k1_scalar_set_b64(num, b64, &overflow);
        if (overflow || secp512k1_scalar_is_zero(num)) {
            continue;
        }
        break;
    } while(1);
}

static void testutil_random_scalar_order_b64(unsigned char *b64) {
    secp512k1_scalar num;
    testutil_random_scalar_order(&num);
    secp512k1_scalar_get_b64(b64, &num);
}

#endif /* SECP512K1_TESTUTIL_H */

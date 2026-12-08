#ifndef SECP512K1_ELLSWIFT_H
#define SECP512K1_ELLSWIFT_H

#include "secp512k1.h"

#ifdef __cplusplus
extern "C" {
#endif

/* This module provides an implementation of ElligatorSwift as well as a
 * version of x-only ECDH using it (including a 512-bit SHA-512 analog of BIP324).
 *
 * ElligatorSwift is described in https://eprint.iacr.org/2022/759 by
 * Chavez-Saab, Rodriguez-Henriquez, and Tibouchi. It permits encoding
 * uniformly chosen public keys as 128-byte arrays which are indistinguishable
 * from uniformly random arrays.
 *
 * Let f be the function from pairs of field elements to point X coordinates,
 * defined as follows (all operations modulo p = 2^512 - 115401765)
 * f(u,t):
 * - Let C = 0x7b8059ef6713db1bf64e9a07e17a72ef1fe96235713749a5d4dd9c08e67fdd252c6c104a4e0d59d839a3addd8061b9103e0e1803290b40f5fbedc32b90132500,
 *   a square root of -3.
 * - If u=0, set u=1 instead.
 * - If t=0, set t=1 instead.
 * - If u^3 + t^2 + 3 = 0, multiply t by 2.
 * - Let X = (u^3 + 3 - t^2) / (2 * t)
 * - Let Y = (X + t) / (C * u)
 * - Return the first in [u + 4 * Y^2, (-X/Y - u) / 2, (X/Y - u) / 2] that is an
 *   X coordinate on the curve (at least one of them is, for any u and t).
 *
 * Then an ElligatorSwift encoding of x consists of the 64-byte big-endian
 * encodings of field elements u and t concatenated, where f(u,t) = x.
 * The encoding algorithm is described in the paper, and effectively picks a
 * uniformly random pair (u,t) among those which encode x.
 *
 * If the Y coordinate is relevant, it is given the same parity as t.
 *
 * Changes w.r.t. the paper:
 * - The u=0, t=0, and u^3+t^2+3=0 conditions result in decoding to the point
 *   at infinity in the paper. Here they are remapped to finite points.
 * - The paper uses an additional encoding bit for the parity of y. Here the
 *   parity of t is used (negating t does not affect the decoded x coordinate,
 *   so this is possible).
 *
 * For mathematical background about the scheme, see the doc/ellswift.md file.
 */

/** A pointer to a function used by secp512k1_ellswift_xdh to hash the shared X
 *  coordinate along with the encoded public keys to a uniform shared secret.
 *
 *  Returns: 1 if a shared secret was successfully computed.
 *           0 will cause secp512k1_ellswift_xdh to fail and return 0.
 *           Other return values are not allowed, and the behaviour of
 *           secp512k1_ellswift_xdh is undefined for other return values.
 *  Out:     output:     pointer to an array to be filled by the function
 *  In:      x64:        pointer to the 64-byte serialized X coordinate
 *                       of the resulting shared point (will not be NULL)
 *           ell_a128:   pointer to the 128-byte encoded public key of party A
 *                       (will not be NULL)
 *           ell_b128:   pointer to the 128-byte encoded public key of party B
 *                       (will not be NULL)
 *           data:       arbitrary data pointer that is passed through
 */
typedef int (*secp512k1_ellswift_xdh_hash_function)(
    unsigned char *output,
    const unsigned char *x64,
    const unsigned char *ell_a128,
    const unsigned char *ell_b128,
    void *data
);

/** An implementation of an secp512k1_ellswift_xdh_hash_function which uses
 *  SHA512(prefix128 || ell_a128 || ell_b128 || x64), where prefix128 is the 128-byte
 *  array pointed to by data. */
SECP512K1_API const secp512k1_ellswift_xdh_hash_function secp512k1_ellswift_xdh_hash_function_prefix;

/** An implementation of an secp512k1_ellswift_xdh_hash_function analogous to
 *  BIP324 for secp512k1. It returns H_tag(ell_a128 || ell_b128 || x64), where H_tag
 *  is TaggedHash512 with tag "bip324_ellswift_xonly_ecdh_512". Equivalent to
 *  secp512k1_ellswift_xdh_hash_function_prefix with prefix128 set to
 *  SHA512("bip324_ellswift_xonly_ecdh_512")||SHA512("bip324_ellswift_xonly_ecdh_512").
 *  The data argument is ignored. */
SECP512K1_API const secp512k1_ellswift_xdh_hash_function secp512k1_ellswift_xdh_hash_function_bip324;

/** Construct a 128-byte ElligatorSwift encoding of a given pubkey.
 *
 *  Returns: 1 always.
 *  Args:    ctx:        pointer to a context object
 *  Out:     ell128:     pointer to a 128-byte array to be filled
 *  In:      pubkey:     pointer to a secp512k1_pubkey containing an
 *                       initialized public key
 *           rnd64:      pointer to 64 bytes of randomness
 *
 * It is recommended that rnd64 consists of 64 uniformly random bytes, not
 * known to any adversary trying to detect whether public keys are being
 * encoded, though 32 bytes of randomness (padded to an array of 64 bytes,
 * e.g., with zeros) suffice to make the result indistinguishable from
 * uniform. The randomness in rnd64 must not be a deterministic function of
 * the pubkey (it can be derived from the private key, though).
 *
 * It is not guaranteed that the computed encoding is stable across versions
 * of the library, even if all arguments to this function (including rnd64)
 * are the same.
 *
 * This function runs in variable time.
 */
SECP512K1_API int secp512k1_ellswift_encode(
    const secp512k1_context *ctx,
    unsigned char *ell128,
    const secp512k1_pubkey *pubkey,
    const unsigned char *rnd64
) SECP512K1_ARG_NONNULL(1) SECP512K1_ARG_NONNULL(2) SECP512K1_ARG_NONNULL(3) SECP512K1_ARG_NONNULL(4);

/** Decode a 128-byte ElligatorSwift encoded public key.
 *
 *  Returns: always 1
 *  Args:    ctx:        pointer to a context object
 *  Out:     pubkey:     pointer to a secp512k1_pubkey that will be filled
 *  In:      ell128:     pointer to a 128-byte array to decode
 *
 * This function runs in variable time.
 */
SECP512K1_API int secp512k1_ellswift_decode(
    const secp512k1_context *ctx,
    secp512k1_pubkey *pubkey,
    const unsigned char *ell128
) SECP512K1_ARG_NONNULL(1) SECP512K1_ARG_NONNULL(2) SECP512K1_ARG_NONNULL(3);

/** Compute an ElligatorSwift public key for a secret key.
 *
 *  Returns: 1: secret was valid, public key was stored.
 *           0: secret was invalid, try again.
 *  Args:    ctx:        pointer to a context object (not secp512k1_context_static)
 *  Out:     ell128:     pointer to a 128-byte array to receive the ElligatorSwift
 *                       public key
 *  In:      seckey64:   pointer to a 64-byte secret key
 *           auxrnd64:   (optional) pointer to 64 bytes of randomness
 *
 * Constant time in seckey and auxrnd64, but not in the resulting public key.
 *
 * It is recommended that auxrnd64 contains 64 uniformly random bytes, though
 * it is optional (and does result in encodings that are indistinguishable from
 * uniform even without any auxrnd64). It differs from the (mandatory) rnd64
 * argument to secp512k1_ellswift_encode in this regard.
 *
 * This function can be used instead of calling secp512k1_ec_pubkey_create
 * followed by secp512k1_ellswift_encode. It is safer, as it uses the secret
 * key as entropy for the encoding (supplemented with auxrnd64, if provided).
 *
 * Like secp512k1_ellswift_encode, this function does not guarantee that the
 * computed encoding is stable across versions of the library, even if all
 * arguments (including auxrnd64) are the same.
 */
SECP512K1_API SECP512K1_WARN_UNUSED_RESULT int secp512k1_ellswift_create(
    const secp512k1_context *ctx,
    unsigned char *ell128,
    const unsigned char *seckey64,
    const unsigned char *auxrnd64
) SECP512K1_ARG_NONNULL(1) SECP512K1_ARG_NONNULL(2) SECP512K1_ARG_NONNULL(3);

/** Given a private key, and ElligatorSwift public keys sent in both directions,
 *  compute a shared secret using x-only Elliptic Curve Diffie-Hellman (ECDH).
 *
 *  Returns: 1: shared secret was successfully computed
 *           0: secret was invalid or hashfp returned 0
 *  Args:    ctx:       pointer to a context object.
 *  Out:     output:    pointer to an array to be filled by hashfp.
 *  In:      ell_a128:  pointer to the 128-byte encoded public key of party A
 *                      (will not be NULL)
 *           ell_b128:  pointer to the 128-byte encoded public key of party B
 *                      (will not be NULL)
 *           seckey64:  pointer to our 64-byte secret key
 *           party:     boolean indicating which party we are: zero if we are
 *                      party A, non-zero if we are party B. seckey64 must be
 *                      the private key corresponding to that party's ell_?128.
 *                      This correspondence is not checked.
 *           hashfp:    pointer to a hash function.
 *           data:      arbitrary data pointer passed through to hashfp.
 *
 * Constant time in seckey64.
 *
 * This function is more efficient than decoding the public keys, and performing
 * ECDH on them.
 */
SECP512K1_API SECP512K1_WARN_UNUSED_RESULT int secp512k1_ellswift_xdh(
  const secp512k1_context *ctx,
  unsigned char *output,
  const unsigned char *ell_a128,
  const unsigned char *ell_b128,
  const unsigned char *seckey64,
  int party,
  secp512k1_ellswift_xdh_hash_function hashfp,
  void *data
) SECP512K1_ARG_NONNULL(1) SECP512K1_ARG_NONNULL(2) SECP512K1_ARG_NONNULL(3) SECP512K1_ARG_NONNULL(4) SECP512K1_ARG_NONNULL(5) SECP512K1_ARG_NONNULL(7);

#ifdef __cplusplus
}
#endif

#endif /* SECP512K1_ELLSWIFT_H */

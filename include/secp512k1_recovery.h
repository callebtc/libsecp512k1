#ifndef SECP512K1_RECOVERY_H
#define SECP512K1_RECOVERY_H

#include "secp512k1.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque data structure that holds a parsed ECDSA signature,
 *  supporting pubkey recovery.
 *
 *  The exact representation of data inside is implementation defined and not
 *  guaranteed to be portable between different platforms or versions. It is
 *  however guaranteed to be 129 bytes in size, and can be safely copied/moved.
 *  If you need to convert to a format suitable for storage or transmission, use
 *  the secp512k1_ecdsa_signature_serialize_* and
 *  secp512k1_ecdsa_signature_parse_* functions.
 *
 *  Furthermore, it is guaranteed that identical signatures (including their
 *  recoverability) will have identical representation, so they can be
 *  memcmp'ed.
 */
typedef struct secp512k1_ecdsa_recoverable_signature {
    unsigned char data[129];
} secp512k1_ecdsa_recoverable_signature;

/** Parse a compact ECDSA signature (128 bytes + recovery id).
 *
 *  Returns: 1 when the signature could be parsed, 0 otherwise
 *  Args: ctx:      pointer to a context object
 *  Out:  sig:      pointer to a signature object
 *  In:   input128: pointer to a 128-byte compact signature
 *        recid:    the recovery id (0, 1, 2 or 3)
 */
SECP512K1_API int secp512k1_ecdsa_recoverable_signature_parse_compact(
    const secp512k1_context *ctx,
    secp512k1_ecdsa_recoverable_signature *sig,
    const unsigned char *input128,
    int recid
) SECP512K1_ARG_NONNULL(1) SECP512K1_ARG_NONNULL(2) SECP512K1_ARG_NONNULL(3);

/** Convert a recoverable signature into a normal signature.
 *
 *  Returns: 1
 *  Args: ctx:    pointer to a context object.
 *  Out:  sig:    pointer to a normal signature.
 *  In:   sigin:  pointer to a recoverable signature.
 */
SECP512K1_API int secp512k1_ecdsa_recoverable_signature_convert(
    const secp512k1_context *ctx,
    secp512k1_ecdsa_signature *sig,
    const secp512k1_ecdsa_recoverable_signature *sigin
) SECP512K1_ARG_NONNULL(1) SECP512K1_ARG_NONNULL(2) SECP512K1_ARG_NONNULL(3);

/** Serialize an ECDSA signature in compact format (128 bytes + recovery id).
 *
 *  Returns: 1
 *  Args: ctx:       pointer to a context object.
 *  Out:  output128: pointer to a 128-byte array of the compact signature.
 *        recid:     pointer to an integer to hold the recovery id.
 *  In:   sig:       pointer to an initialized signature object.
 */
SECP512K1_API int secp512k1_ecdsa_recoverable_signature_serialize_compact(
    const secp512k1_context *ctx,
    unsigned char *output128,
    int *recid,
    const secp512k1_ecdsa_recoverable_signature *sig
) SECP512K1_ARG_NONNULL(1) SECP512K1_ARG_NONNULL(2) SECP512K1_ARG_NONNULL(3) SECP512K1_ARG_NONNULL(4);

/** Create a recoverable ECDSA signature.
 *
 *  Returns: 1: signature created
 *           0: the nonce generation function failed, or the secret key was invalid.
 *  Args:    ctx:       pointer to a context object (not secp512k1_context_static).
 *  Out:     sig:       pointer to a signature object.
 *  In:      msghash64: the 64-byte message hash being signed.
 *           seckey:    pointer to a 64-byte secret key.
 *           noncefp:   pointer to a nonce generation function. If NULL,
 *                      secp512k1_nonce_function_default is used.
 *           ndata:     pointer to arbitrary data used by the nonce generation function
 *                      (can be NULL for secp512k1_nonce_function_default).
 */
SECP512K1_API int secp512k1_ecdsa_sign_recoverable(
    const secp512k1_context *ctx,
    secp512k1_ecdsa_recoverable_signature *sig,
    const unsigned char *msghash64,
    const unsigned char *seckey,
    secp512k1_nonce_function noncefp,
    const void *ndata
) SECP512K1_ARG_NONNULL(1) SECP512K1_ARG_NONNULL(2) SECP512K1_ARG_NONNULL(3) SECP512K1_ARG_NONNULL(4);

/** Recover an ECDSA public key from a signature.
 *
 *  Successful public key recovery guarantees that the signature, after normalization,
 *  passes `secp512k1_ecdsa_verify`. Thus, explicit verification is not necessary.
 *
 *  However, a recoverable signature that successfully passes `secp512k1_ecdsa_recover`,
 *  when converted to a non-recoverable signature (using
 *  `secp512k1_ecdsa_recoverable_signature_convert`), is not guaranteed to be
 *  normalized and thus not guaranteed to pass `secp512k1_ecdsa_verify`. If a
 *  normalized signature is required, call `secp512k1_ecdsa_signature_normalize`
 *  after `secp512k1_ecdsa_recoverable_signature_convert`.
 *
 *  Returns: 1: public key successfully recovered
 *           0: otherwise.
 *  Args:    ctx:       pointer to a context object.
 *  Out:     pubkey:    pointer to the recovered public key.
 *  In:      sig:       pointer to initialized signature that supports pubkey recovery.
 *           msghash64: the 64-byte message hash assumed to be signed.
 */
SECP512K1_API SECP512K1_WARN_UNUSED_RESULT int secp512k1_ecdsa_recover(
    const secp512k1_context *ctx,
    secp512k1_pubkey *pubkey,
    const secp512k1_ecdsa_recoverable_signature *sig,
    const unsigned char *msghash64
) SECP512K1_ARG_NONNULL(1) SECP512K1_ARG_NONNULL(2) SECP512K1_ARG_NONNULL(3) SECP512K1_ARG_NONNULL(4);

#ifdef __cplusplus
}
#endif

#endif /* SECP512K1_RECOVERY_H */

/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef SECP512K1_MODULE_MUSIG_SESSION_H
#define SECP512K1_MODULE_MUSIG_SESSION_H

#include "../../../include/secp512k1.h"
#include "../../../include/secp512k1_musig.h"

#include "../../scalar.h"

typedef struct {
    int fin_nonce_parity;
    unsigned char fin_nonce[64];
    secp512k1_scalar noncecoef;
    secp512k1_scalar challenge;
    secp512k1_scalar s_part;
} secp512k1_musig_session_internal;

static int secp512k1_musig_session_load(const secp512k1_context* ctx, secp512k1_musig_session_internal *session_i, const secp512k1_musig_session *session);

#endif

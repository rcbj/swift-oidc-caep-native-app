/*
 * SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
 * SPDX-License-Identifier: MIT
 *
 * ECDSA verification on secp256k1 (ES256K, RFC 8812) with libsecp256k1.
 */
/* First: the vendored names this file calls are the prefixed ones (scripts/gen-c-prefix.sh). */
#include "oidccaep_prefix.h"
#include <string.h>
#include "oidccaep_crypto.h"
#include "vendor/secp256k1/include/secp256k1.h"

int oidccaep_secp256k1_verify(const uint8_t *pk, size_t pk_len,
                              const uint8_t digest[32],
                              const uint8_t *sig, size_t sig_len)
{
    uint8_t point[65];
    secp256k1_pubkey pubkey;
    secp256k1_ecdsa_signature signature;
    const secp256k1_context *ctx = secp256k1_context_static;

    if (pk_len != 64 || sig_len != 64)
        return 0;
    point[0] = 0x04;
    memcpy(point + 1, pk, 64);
    if (!secp256k1_ec_pubkey_parse(ctx, &pubkey, point, sizeof(point)))
        return 0;
    /* Fails when r or s is zero or not below the group order. */
    if (!secp256k1_ecdsa_signature_parse_compact(ctx, &signature, sig))
        return 0;
    /* libsecp256k1 accepts only low-s signatures; JWS does not require low s, and s and n - s
     * are equally valid ECDSA signatures, so normalise first. */
    secp256k1_ecdsa_signature_normalize(ctx, &signature, &signature);
    return secp256k1_ecdsa_verify(ctx, &signature, digest, &pubkey) == 1;
}

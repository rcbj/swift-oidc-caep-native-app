/*
 * SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
 * SPDX-License-Identifier: MIT
 *
 * ML-DSA-44/65/87 key generation, signing and verification (FIPS 204) with mldsa-native, built as one translation unit
 * holding all three parameter sets (mldsa-native's "monolithic multi-level" build).
 */
#include <string.h>
#include "oidccaep_crypto.h"

#define MLD_CONFIG_FILE "oidccaep_mldsa_config.h"

#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLD_CONFIG_PARAMETER_SET 44
#include "vendor/mldsa-native/mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MULTILEVEL_WITH_SHARED

#define MLD_CONFIG_MULTILEVEL_NO_SHARED
#define MLD_CONFIG_PARAMETER_SET 65
#include "vendor/mldsa-native/mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLD_CONFIG_PARAMETER_SET 87
#include "vendor/mldsa-native/mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET

#define MLD_CONFIG_PARAMETER_SET 44
#include "vendor/mldsa-native/mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H
#define MLD_CONFIG_PARAMETER_SET 65
#include "vendor/mldsa-native/mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H
#define MLD_CONFIG_PARAMETER_SET 87
#include "vendor/mldsa-native/mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

int oidccaep_mldsa_verify(int level,
                          const uint8_t *pk, size_t pk_len,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *sig, size_t sig_len,
                          const uint8_t *ctx, size_t ctx_len)
{
    if (ctx_len > 255)
        return 0;
    switch (level) {
    case 44:
        if (pk_len != 1312 || sig_len != 2420)
            return 0;
        return oidccaep_mldsa44_verify(sig, msg, msg_len, ctx, ctx_len, pk) == 0;
    case 65:
        if (pk_len != 1952 || sig_len != 3309)
            return 0;
        return oidccaep_mldsa65_verify(sig, msg, msg_len, ctx, ctx_len, pk) == 0;
    case 87:
        if (pk_len != 2592 || sig_len != 4627)
            return 0;
        return oidccaep_mldsa87_verify(sig, msg, msg_len, ctx, ctx_len, pk) == 0;
    default:
        return 0;
    }
}

/* FIPS 204 table 2: public key, private key and signature sizes. */
static int mldsa_sizes(int level, size_t *pk, size_t *sk, size_t *sig)
{
    switch (level) {
    case 44: *pk = 1312; *sk = 2560; *sig = 2420; return 1;
    case 65: *pk = 1952; *sk = 4032; *sig = 3309; return 1;
    case 87: *pk = 2592; *sk = 4896; *sig = 4627; return 1;
    default: return 0;
    }
}

static int mldsa_keypair(int level, uint8_t *pk, uint8_t *sk, const uint8_t seed[32])
{
    switch (level) {
    case 44: return oidccaep_mldsa44_keypair_internal(pk, sk, seed) == 0;
    case 65: return oidccaep_mldsa65_keypair_internal(pk, sk, seed) == 0;
    case 87: return oidccaep_mldsa87_keypair_internal(pk, sk, seed) == 0;
    default: return 0;
    }
}

int oidccaep_mldsa_public_key(int level, const uint8_t seed[32], uint8_t *pk, size_t pk_len)
{
    uint8_t sk[4896];
    size_t pkn, skn, sign;
    int ok;
    if (!mldsa_sizes(level, &pkn, &skn, &sign) || pk_len != pkn)
        return 0;
    ok = mldsa_keypair(level, pk, sk, seed);
    memset(sk, 0, sizeof(sk));
    return ok;
}

int oidccaep_mldsa_sign(int level, const uint8_t seed[32],
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t *ctx, size_t ctx_len,
                        const uint8_t rnd[32],
                        uint8_t *sig, size_t sig_len)
{
    uint8_t pk[2592], sk[4896], pre[257];
    size_t pkn, skn, sign;
    int ok = 0;
    if (!mldsa_sizes(level, &pkn, &skn, &sign) || sig_len != sign || ctx_len > 255)
        return 0;
    if (!mldsa_keypair(level, pk, sk, seed))
        goto done;
    /* Pure ML-DSA.Sign (FIPS 204 algorithm 2): M' = 0 || len(ctx) || ctx || M. */
    pre[0] = 0;
    pre[1] = (uint8_t)ctx_len;
    if (ctx_len)
        memcpy(pre + 2, ctx, ctx_len);
    switch (level) {
    case 44: ok = oidccaep_mldsa44_signature_internal(sig, msg, msg_len, pre, ctx_len + 2, rnd, sk, 0) == 0; break;
    case 65: ok = oidccaep_mldsa65_signature_internal(sig, msg, msg_len, pre, ctx_len + 2, rnd, sk, 0) == 0; break;
    case 87: ok = oidccaep_mldsa87_signature_internal(sig, msg, msg_len, pre, ctx_len + 2, rnd, sk, 0) == 0; break;
    }
done:
    memset(sk, 0, sizeof(sk));
    return ok;
}

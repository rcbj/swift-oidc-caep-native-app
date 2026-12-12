/*
 * SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
 * SPDX-License-Identifier: MIT
 *
 * ML-DSA-44/65/87 verification (FIPS 204) with mldsa-native, built as one translation unit
 * holding all three parameter sets (mldsa-native's "monolithic multi-level" build).
 */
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

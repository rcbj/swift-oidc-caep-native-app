/*
 * SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
 * SPDX-License-Identifier: MIT
 *
 * SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s verification (FIPS 205) with slhdsa-c, and
 * SHAKE256 (FIPS 202) from the same library.
 */
/* First: the vendored names this file calls are the prefixed ones (scripts/gen-c-prefix.sh). */
#include "oidccaep_prefix.h"
#include "oidccaep_crypto.h"
#include "vendor/slhdsa-c/slh_dsa.h"
#include "vendor/slhdsa-c/sha3_api.h"

int oidccaep_slhdsa_128s_verify(int shake,
                                const uint8_t *pk, size_t pk_len,
                                const uint8_t *msg, size_t msg_len,
                                const uint8_t *sig, size_t sig_len,
                                const uint8_t *ctx, size_t ctx_len)
{
    const slh_param_t *prm = shake ? &slh_dsa_shake_128s : &slh_dsa_sha2_128s;
    if (pk_len != slh_pk_sz(prm) || sig_len != slh_sig_sz(prm) || ctx_len > 255)
        return 0;
    return slh_verify(msg, msg_len, sig, sig_len, ctx, ctx_len, pk, prm) == 1;
}

void oidccaep_shake256(uint8_t *out, size_t out_len, const uint8_t *msg, size_t msg_len)
{
    sha3_var_t c;
    shake256_init(&c);
    shake_update(&c, msg, msg_len);
    shake_out(&c, out, out_len);
}

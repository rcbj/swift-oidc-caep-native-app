/*
 * SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
 * SPDX-License-Identifier: MIT
 *
 * PureEdDSA verification on Ed448 (RFC 8032 section 5.2.7, empty context), using the
 * curve448 point and scalar arithmetic vendored from OpenSSL (vendor/openssl/curve448)
 * and SHAKE256 from slhdsa-c. OpenSSL's own eddsa.c is not vendored: it hashes through
 * OpenSSL's EVP layer. The checks below follow RFC 8032: S must be below the group order L,
 * A and R must decode, and [4][S]B == [4]R + [4][k]A (the curve448 decoder multiplies by the
 * cofactor ratio, as OpenSSL's verifier does).
 */
/* First: the vendored names this file calls are the prefixed ones (scripts/gen-c-prefix.sh). */
#include "oidccaep_prefix.h"
#include <string.h>
#include <openssl/crypto.h>
#include "vendor/openssl/curve448/curve448_local.h"
#include "vendor/openssl/curve448/word.h"
#include "vendor/openssl/curve448/ed448.h"
#include "vendor/slhdsa-c/sha3_api.h"
#include "oidccaep_crypto.h"

int oidccaep_ed448_verify(const uint8_t *pk, size_t pk_len,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *sig, size_t sig_len)
{
    /* L, little-endian, 57 octets. */
    static const uint8_t order[57] = {
        0xF3, 0x44, 0x58, 0xAB, 0x92, 0xC2, 0x78, 0x23, 0x55, 0x8F, 0xC5, 0x8D,
        0x72, 0xC2, 0x6C, 0x21, 0x90, 0x36, 0xD6, 0xAE, 0x49, 0xDB, 0x4E, 0xC4,
        0xE9, 0x23, 0xCA, 0x7C, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x3F, 0x00
    };
    /* dom4(0, "") = "SigEd448" || 0x00 || 0x00 */
    static const uint8_t dom[10] = { 'S', 'i', 'g', 'E', 'd', '4', '4', '8', 0x00, 0x00 };
    curve448_point_t pk_point, r_point;
    curve448_scalar_t challenge, response;
    uint8_t k[114];
    sha3_var_t h;
    int i;

    if (pk_len != 57 || sig_len != 114)
        return 0;
    /* S (the second 57 octets) must be below L. */
    for (i = 56; i >= 0; i--) {
        if (sig[57 + i] > order[i])
            return 0;
        if (sig[57 + i] < order[i])
            break;
    }
    if (i < 0)
        return 0;
    if (ossl_curve448_point_decode_like_eddsa_and_mul_by_ratio(pk_point, pk) != C448_SUCCESS)
        return 0;
    if (ossl_curve448_point_decode_like_eddsa_and_mul_by_ratio(r_point, sig) != C448_SUCCESS)
        return 0;

    /* k = SHAKE256(dom4(0, "") || R || A || M, 114) */
    shake256_init(&h);
    shake_update(&h, dom, sizeof(dom));
    shake_update(&h, sig, 57);
    shake_update(&h, pk, 57);
    shake_update(&h, msg, msg_len);
    shake_out(&h, k, sizeof(k));
    ossl_curve448_scalar_decode_long(challenge, k, sizeof(k));
    ossl_curve448_scalar_sub(challenge, ossl_curve448_scalar_zero, challenge);
    ossl_curve448_scalar_decode_long(response, sig + 57, 57);

    /* pk_point = [S]B - [k]A, compared with R */
    ossl_curve448_base_double_scalarmul_non_secret(pk_point, response, pk_point, challenge);
    return ossl_curve448_point_eq(pk_point, r_point) == C448_TRUE;
}

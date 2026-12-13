/*
 * SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
 * SPDX-License-Identifier: MIT
 *
 * PureEdDSA on Ed448 (RFC 8032 sections 5.2.5 to 5.2.7, empty context) and X448 (RFC 7748), using the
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

/* [x]B, encoded like RFC 8032. The encoder multiplies by C448_EDDSA_ENCODE_RATIO, so the
 * scalar is divided by it first. */
static void ed448_base_encode(uint8_t out[57], const curve448_scalar_t x)
{
    curve448_scalar_t y;
    curve448_point_t p;
    unsigned int c;
    curve448_scalar_copy(y, x);
    for (c = 1; c < C448_EDDSA_ENCODE_RATIO; c <<= 1)
        ossl_curve448_scalar_halve(y, y);
    ossl_curve448_precomputed_scalarmul(p, ossl_curve448_precomputed_base, y);
    ossl_curve448_point_mul_by_ratio_and_encode_like_eddsa(out, p);
    ossl_curve448_scalar_destroy(y);
    ossl_curve448_point_destroy(p);
}

/* RFC 8032 section 5.2.5: h = SHAKE256(priv, 114), s = clamp(h[0..56]). */
static void ed448_expand(const uint8_t priv[57], uint8_t h[114], curve448_scalar_t s)
{
    shake256(h, 114, priv, 57);
    h[0] &= 0xFC;
    h[56] = 0;
    h[55] |= 0x80;
    ossl_curve448_scalar_decode_long(s, h, 57);
}

int oidccaep_ed448_public_key(const uint8_t priv[57], uint8_t pk[57])
{
    uint8_t h[114];
    curve448_scalar_t s;
    ed448_expand(priv, h, s);
    ed448_base_encode(pk, s);
    OPENSSL_cleanse(h, sizeof(h));
    ossl_curve448_scalar_destroy(s);
    return 1;
}

/* PureEdDSA signing on Ed448 with an empty context (RFC 8032 section 5.2.6). */
int oidccaep_ed448_sign(const uint8_t priv[57],
                        const uint8_t *msg, size_t msg_len,
                        uint8_t sig[114])
{
    static const uint8_t dom[10] = { 'S', 'i', 'g', 'E', 'd', '4', '4', '8', 0x00, 0x00 };
    uint8_t h[114], pk[57], digest[114];
    curve448_scalar_t s, r, k;
    sha3_var_t c;

    ed448_expand(priv, h, s);
    ed448_base_encode(pk, s);
    /* r = SHAKE256(dom4 || prefix || M, 114) mod L; R = [r]B */
    shake256_init(&c);
    shake_update(&c, dom, sizeof(dom));
    shake_update(&c, h + 57, 57);
    shake_update(&c, msg, msg_len);
    shake_out(&c, digest, sizeof(digest));
    ossl_curve448_scalar_decode_long(r, digest, sizeof(digest));
    ed448_base_encode(sig, r);
    /* k = SHAKE256(dom4 || R || A || M, 114) mod L; S = (r + k * s) mod L */
    shake256_init(&c);
    shake_update(&c, dom, sizeof(dom));
    shake_update(&c, sig, 57);
    shake_update(&c, pk, 57);
    shake_update(&c, msg, msg_len);
    shake_out(&c, digest, sizeof(digest));
    ossl_curve448_scalar_decode_long(k, digest, sizeof(digest));
    ossl_curve448_scalar_mul(k, k, s);
    ossl_curve448_scalar_add(k, k, r);
    ossl_curve448_scalar_encode(sig + 57, k);
    sig[113] = 0;
    OPENSSL_cleanse(h, sizeof(h));
    ossl_curve448_scalar_destroy(s);
    ossl_curve448_scalar_destroy(r);
    ossl_curve448_scalar_destroy(k);
    return 1;
}

/* X448 (RFC 7748): 0 when the result is all zero (a small-order peer key). */
int oidccaep_x448(uint8_t out[56], const uint8_t priv[56], const uint8_t peer[56])
{
    return ossl_x448_int(out, peer, priv) == C448_SUCCESS;
}

void oidccaep_x448_public_key(uint8_t pk[56], const uint8_t priv[56])
{
    ossl_x448_derive_public_key(pk, priv);
}

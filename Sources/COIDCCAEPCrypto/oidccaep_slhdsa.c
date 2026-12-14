/*
 * SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
 * SPDX-License-Identifier: MIT
 *
 * SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s key generation, signing and verification (FIPS 205)
 * with slhdsa-c, and SHA3-256, SHAKE256, cSHAKE256 and KMAC256 (FIPS 202, SP 800-185) over the
 * same library's Keccak permutation.
 */
/* First: the vendored names this file calls are the prefixed ones (scripts/gen-c-prefix.sh). */
#include "oidccaep_prefix.h"
#include <string.h>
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

int oidccaep_slhdsa_128s_keygen(int shake, const uint8_t seed[48], uint8_t sk[64], uint8_t pk[32])
{
    const slh_param_t *prm = shake ? &slh_dsa_shake_128s : &slh_dsa_sha2_128s;
    /* SK.seed || SK.prf || PK.seed, 16 octets each (FIPS 205 algorithm 18). */
    return slh_keygen_internal(sk, pk, seed, seed + 16, seed + 32, prm) == 0;
}

int oidccaep_slhdsa_128s_sign(int shake, const uint8_t sk[64],
                              const uint8_t *msg, size_t msg_len,
                              const uint8_t *ctx, size_t ctx_len,
                              const uint8_t addrnd[16],
                              uint8_t *sig, size_t sig_len)
{
    const slh_param_t *prm = shake ? &slh_dsa_shake_128s : &slh_dsa_sha2_128s;
    if (sig_len != slh_sig_sz(prm) || ctx_len > 255)
        return 0;
    return slh_sign(sig, msg, msg_len, ctx, ctx_len, sk, addrnd, prm) == sig_len;
}

void oidccaep_sha3_256(uint8_t out[32], const uint8_t *msg, size_t msg_len)
{
    sha3(out, 32, msg, msg_len);
}

/* SP 800-185 left_encode / right_encode of x. */
static size_t encode_len(uint8_t *out, uint64_t x, int left)
{
    uint8_t b[8];
    size_t n = 0, i;
    do {
        b[n++] = (uint8_t)(x & 0xFF);
        x >>= 8;
    } while (x && n < 8);
    i = 0;
    if (left)
        out[i++] = (uint8_t)n;
    while (n)
        out[i++] = b[--n];
    if (!left) {
        out[i] = (uint8_t)i;
        i++;
    }
    return i;
}

/* A cSHAKE256 sponge: rate 136 octets. */
typedef struct {
    uint64_t s[25];
    size_t pos;
} oidccaep_sponge;

static void sponge_absorb(oidccaep_sponge *c, const uint8_t *in, size_t len)
{
    while (len) {
        size_t n = 136 - c->pos;
        if (n > len)
            n = len;
        keccak_f1600_xor_bytes(c->s, in, c->pos, n);
        c->pos += n;
        in += n;
        len -= n;
        if (c->pos == 136) {
            keccak_f1600(c->s);
            c->pos = 0;
        }
    }
}

static void sponge_absorb_encoded_string(oidccaep_sponge *c, const uint8_t *str, size_t len)
{
    uint8_t enc[9];
    size_t n = encode_len(enc, (uint64_t)len * 8, 1);
    sponge_absorb(c, enc, n);
    sponge_absorb(c, str, len);
}

/* Zero-pads the absorbed bytepad() input to a multiple of the rate. */
static void sponge_pad_to_rate(oidccaep_sponge *c)
{
    if (c->pos) {
        keccak_f1600(c->s);
        c->pos = 0;
    }
}

void oidccaep_kmac256(const uint8_t *key, size_t key_len,
                      const uint8_t *msg, size_t msg_len,
                      const uint8_t *custom, size_t custom_len,
                      uint8_t *out, size_t out_len)
{
    static const uint8_t name[4] = { 'K', 'M', 'A', 'C' };
    oidccaep_sponge c;
    uint8_t enc[9], pad = 0x04;
    size_t n;

    memset(&c, 0, sizeof(c));
    /* bytepad(encode_string("KMAC") || encode_string(S), 136) */
    n = encode_len(enc, 136, 1);
    sponge_absorb(&c, enc, n);
    sponge_absorb_encoded_string(&c, name, sizeof(name));
    sponge_absorb_encoded_string(&c, custom, custom_len);
    sponge_pad_to_rate(&c);
    /* bytepad(encode_string(K), 136) */
    n = encode_len(enc, 136, 1);
    sponge_absorb(&c, enc, n);
    sponge_absorb_encoded_string(&c, key, key_len);
    sponge_pad_to_rate(&c);
    /* X || right_encode(L) */
    sponge_absorb(&c, msg, msg_len);
    n = encode_len(enc, (uint64_t)out_len * 8, 0);
    sponge_absorb(&c, enc, n);
    /* cSHAKE domain bits 00, then pad10*1. */
    keccak_f1600_xor_bytes(c.s, &pad, c.pos, 1);
    pad = 0x80;
    keccak_f1600_xor_bytes(c.s, &pad, 135, 1);
    keccak_f1600(c.s);
    while (out_len) {
        n = out_len < 136 ? out_len : 136;
        keccak_f1600_extract_bytes(c.s, out, 0, n);
        out += n;
        out_len -= n;
        if (out_len)
            keccak_f1600(c.s);
    }
    memset(&c, 0, sizeof(c));
}

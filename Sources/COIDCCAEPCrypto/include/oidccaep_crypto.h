/*
 * SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
 * SPDX-License-Identifier: MIT
 *
 * Signature verification the platform crypto (CryptoKit / swift-crypto) does not offer on
 * every platform this package supports (macOS 13 and later, Linux): ML-DSA (FIPS 204),
 * SLH-DSA (FIPS 205), Ed448 (RFC 8032) and ECDSA on secp256k1, plus SHAKE256.
 * Implemented by vendored C libraries (vendor/, see VENDORED.txt); this header and the
 * oidccaep_*.c glue are the package's own code.
 *
 * Every verify function returns 1 when the signature is valid and 0 otherwise (including
 * for a key or signature of the wrong length). They are verification only: no keys are
 * generated and nothing is signed.
 */
#ifndef OIDCCAEP_CRYPTO_H
#define OIDCCAEP_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ML-DSA-44, -65 or -87 (level 44, 65 or 87): pure ML-DSA.Verify with the context string `ctx`
 * (0..255 octets; an empty context is ctx_len 0). */
int oidccaep_mldsa_verify(int level,
                          const uint8_t *pk, size_t pk_len,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *sig, size_t sig_len,
                          const uint8_t *ctx, size_t ctx_len);

/* SLH-DSA-SHA2-128s (shake = 0) or SLH-DSA-SHAKE-128s (shake = 1): pure slh_verify with the
 * context string `ctx`. */
int oidccaep_slhdsa_128s_verify(int shake,
                                const uint8_t *pk, size_t pk_len,
                                const uint8_t *msg, size_t msg_len,
                                const uint8_t *sig, size_t sig_len,
                                const uint8_t *ctx, size_t ctx_len);

/* PureEdDSA on Ed448 with an empty context (RFC 8032 section 5.2.7): 57-octet public key,
 * 114-octet signature. */
int oidccaep_ed448_verify(const uint8_t *pk, size_t pk_len,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *sig, size_t sig_len);

/* ECDSA on secp256k1 over a 32-octet message digest. `pk` is the uncompressed point x || y
 * (64 octets), `sig` is r || s (64 octets). A high-s signature is accepted, as JWS (RFC 8812)
 * does not require low s. */
int oidccaep_secp256k1_verify(const uint8_t *pk, size_t pk_len,
                              const uint8_t digest[32],
                              const uint8_t *sig, size_t sig_len);

/* SHAKE256 (FIPS 202) of `msg`, `out_len` octets. */
void oidccaep_shake256(uint8_t *out, size_t out_len, const uint8_t *msg, size_t msg_len);

#ifdef __cplusplus
}
#endif

#endif /* OIDCCAEP_CRYPTO_H */

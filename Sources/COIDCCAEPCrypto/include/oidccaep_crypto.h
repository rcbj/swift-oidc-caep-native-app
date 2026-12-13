/*
 * SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
 * SPDX-License-Identifier: MIT
 *
 * Cryptography the platform (CryptoKit / swift-crypto) does not offer on every platform this
 * package supports (macOS 13 and later, Linux): ML-DSA (FIPS 204), SLH-DSA (FIPS 205), Ed448
 * (RFC 8032) and ECDSA on secp256k1, for verification and for DPoP signing; ML-KEM (FIPS 203)
 * and X448 (RFC 7748), for JWE decryption; SHA3-256, SHAKE256 and KMAC256 (FIPS 202, SP 800-185).
 * Implemented by vendored C libraries (vendor/, see VENDORED.txt); this header and the
 * oidccaep_*.c glue are the package's own code.
 *
 * Every verify function returns 1 when the signature is valid and 0 otherwise (including
 * for a key or signature of the wrong length). Every other int-returning function returns 1 on
 * success and 0 on failure. Randomness is always the caller's (no function here reads an RNG).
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

/* SHA3-256 (FIPS 202). */
void oidccaep_sha3_256(uint8_t out[32], const uint8_t *msg, size_t msg_len);

/* KMAC256(K, X, L, S) (SP 800-185 section 4), L = out_len * 8 bits. */
void oidccaep_kmac256(const uint8_t *key, size_t key_len,
                      const uint8_t *msg, size_t msg_len,
                      const uint8_t *custom, size_t custom_len,
                      uint8_t *out, size_t out_len);

/* ML-DSA-44/65/87 public key (`pk_len` must be its size) from the 32-octet seed (FIPS 204
 * ML-DSA.KeyGen_internal). */
int oidccaep_mldsa_public_key(int level, const uint8_t seed[32], uint8_t *pk, size_t pk_len);

/* Pure ML-DSA.Sign with context `ctx` and the 32-octet `rnd` (hedged when random, deterministic
 * when zero); `sig_len` must be the signature size. */
int oidccaep_mldsa_sign(int level, const uint8_t seed[32],
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t *ctx, size_t ctx_len,
                        const uint8_t rnd[32],
                        uint8_t *sig, size_t sig_len);

/* SLH-DSA-SHA2-128s / SLH-DSA-SHAKE-128s key pair from SK.seed || SK.prf || PK.seed (48 octets):
 * the 64-octet private key and the 32-octet public key (FIPS 205 algorithm 18). */
int oidccaep_slhdsa_128s_keygen(int shake, const uint8_t seed[48], uint8_t sk[64], uint8_t pk[32]);

/* Pure SLH-DSA signing with context `ctx`; `addrnd` (16 octets) randomizes it, or NULL for the
 * deterministic variant. `sig_len` must be 7856. */
int oidccaep_slhdsa_128s_sign(int shake, const uint8_t sk[64],
                              const uint8_t *msg, size_t msg_len,
                              const uint8_t *ctx, size_t ctx_len,
                              const uint8_t addrnd[16],
                              uint8_t *sig, size_t sig_len);

/* Ed448 public key of a 57-octet private key, and PureEdDSA signing with an empty context. */
int oidccaep_ed448_public_key(const uint8_t priv[57], uint8_t pk[57]);
int oidccaep_ed448_sign(const uint8_t priv[57], const uint8_t *msg, size_t msg_len, uint8_t sig[114]);

/* X448 (RFC 7748): the shared secret of `priv` and `peer` (56 octets each); 0 when the peer
 * key is of small order. */
int oidccaep_x448(uint8_t out[56], const uint8_t priv[56], const uint8_t peer[56]);
void oidccaep_x448_public_key(uint8_t pk[56], const uint8_t priv[56]);

/* secp256k1: the x || y public key of a 32-octet private key, and ECDSA signing of a 32-octet
 * digest to r || s (RFC 6979 nonce, low s); `seed` (32 octets) randomizes the context. */
int oidccaep_secp256k1_public_key(const uint8_t sk[32], uint8_t pk[64]);
int oidccaep_secp256k1_sign(const uint8_t sk[32], const uint8_t digest[32],
                            const uint8_t seed[32], uint8_t sig[64]);

/* ML-KEM-512/768/1024 (level 512, 768 or 1024). Sizes of the encapsulation key, the
 * decapsulation key and the ciphertext. */
int oidccaep_mlkem_sizes(int level, size_t *pk_len, size_t *sk_len, size_t *ct_len);
/* ML-KEM.KeyGen_internal from the 64-octet seed d || z. */
int oidccaep_mlkem_keypair(int level, uint8_t *pk, uint8_t *sk, const uint8_t seed[64]);
/* ML-KEM.Encaps_internal with the 32-octet `coins` (tests and senders). */
int oidccaep_mlkem_encaps(int level, uint8_t *ct, uint8_t ss[32], const uint8_t *pk, const uint8_t coins[32]);
/* ML-KEM.Decaps (implicit rejection: a bad ciphertext gives a pseudo-random secret). */
int oidccaep_mlkem_decaps(int level, uint8_t ss[32], const uint8_t *ct, const uint8_t *sk);

#ifdef __cplusplus
}
#endif

#endif /* OIDCCAEP_CRYPTO_H */

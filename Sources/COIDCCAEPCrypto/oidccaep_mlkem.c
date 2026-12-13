/*
 * SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
 * SPDX-License-Identifier: MIT
 *
 * ML-KEM-512/768/1024 (FIPS 203) with mlkem-native, built as one translation unit holding
 * all three parameter sets (mlkem-native's "monolithic multi-level" build).
 */
#include "oidccaep_crypto.h"

#define MLK_CONFIG_FILE "oidccaep_mlkem_config.h"

#define MLK_CONFIG_MULTILEVEL_WITH_SHARED
#define MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLK_CONFIG_PARAMETER_SET 512
#include "vendor/mlkem-native/mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MULTILEVEL_WITH_SHARED

#define MLK_CONFIG_MULTILEVEL_NO_SHARED
#define MLK_CONFIG_PARAMETER_SET 768
#include "vendor/mlkem-native/mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLK_CONFIG_PARAMETER_SET 1024
#include "vendor/mlkem-native/mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET

#define MLK_CONFIG_PARAMETER_SET 512
#include "vendor/mlkem-native/mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H
#define MLK_CONFIG_PARAMETER_SET 768
#include "vendor/mlkem-native/mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H
#define MLK_CONFIG_PARAMETER_SET 1024
#include "vendor/mlkem-native/mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

int oidccaep_mlkem_sizes(int level, size_t *pk_len, size_t *sk_len, size_t *ct_len)
{
    switch (level) {
    case 512: *pk_len = 800; *sk_len = 1632; *ct_len = 768; return 1;
    case 768: *pk_len = 1184; *sk_len = 2400; *ct_len = 1088; return 1;
    case 1024: *pk_len = 1568; *sk_len = 3168; *ct_len = 1568; return 1;
    default: return 0;
    }
}

int oidccaep_mlkem_keypair(int level, uint8_t *pk, uint8_t *sk, const uint8_t seed[64])
{
    switch (level) {
    case 512: return oidccaep_mlkem512_keypair_derand(pk, sk, seed) == 0;
    case 768: return oidccaep_mlkem768_keypair_derand(pk, sk, seed) == 0;
    case 1024: return oidccaep_mlkem1024_keypair_derand(pk, sk, seed) == 0;
    default: return 0;
    }
}

int oidccaep_mlkem_encaps(int level, uint8_t *ct, uint8_t ss[32], const uint8_t *pk, const uint8_t coins[32])
{
    switch (level) {
    case 512: return oidccaep_mlkem512_enc_derand(ct, ss, pk, coins) == 0;
    case 768: return oidccaep_mlkem768_enc_derand(ct, ss, pk, coins) == 0;
    case 1024: return oidccaep_mlkem1024_enc_derand(ct, ss, pk, coins) == 0;
    default: return 0;
    }
}

int oidccaep_mlkem_decaps(int level, uint8_t ss[32], const uint8_t *ct, const uint8_t *sk)
{
    switch (level) {
    case 512: return oidccaep_mlkem512_dec(ss, ct, sk) == 0;
    case 768: return oidccaep_mlkem768_dec(ss, ct, sk) == 0;
    case 1024: return oidccaep_mlkem1024_dec(ss, ct, sk) == 0;
    default: return 0;
    }
}

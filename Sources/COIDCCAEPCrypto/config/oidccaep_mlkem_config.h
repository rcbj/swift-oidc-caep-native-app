/*
 * SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
 * SPDX-License-Identifier: MIT
 *
 * mlkem-native configuration (see vendor/mlkem-native/mlkem_native.c and its
 * mlkem_native_config.h upstream): ML-KEM-512, -768 and -1024 in one translation unit
 * (oidccaep_mlkem.c), the portable C back end, internal functions static. Deterministic key
 * generation from the 64-octet d || z seed, deterministic encapsulation and decapsulation; the
 * randomized API (which would need a randombytes() function) is left out.
 */
#ifndef MLK_CONFIG_H
#define MLK_CONFIG_H

#ifndef MLK_CONFIG_PARAMETER_SET
#define MLK_CONFIG_PARAMETER_SET 768
#endif
#define MLK_CONFIG_NAMESPACE_PREFIX oidccaep_mlkem
#define MLK_CONFIG_MULTILEVEL_BUILD
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
#define MLK_CONFIG_NO_RANDOMIZED_API

#endif /* MLK_CONFIG_H */

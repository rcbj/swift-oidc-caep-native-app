/*
 * SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
 * SPDX-License-Identifier: MIT
 *
 * mldsa-native configuration (see vendor/mldsa-native/mldsa_native.c and its
 * mldsa_native_config.h upstream): all three parameter sets in one translation unit
 * (oidccaep_mldsa.c), the portable C back end, internal functions static. Key generation from a
 * seed, signing with caller-supplied randomness and verification; the randomized API (which
 * would need a randombytes() function) is left out: the Swift caller supplies the randomness.
 */
#ifndef MLD_CONFIG_H
#define MLD_CONFIG_H

#ifndef MLD_CONFIG_PARAMETER_SET
#define MLD_CONFIG_PARAMETER_SET 44
#endif
#define MLD_CONFIG_NAMESPACE_PREFIX oidccaep_mldsa
#define MLD_CONFIG_MULTILEVEL_BUILD
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static
#define MLD_CONFIG_NO_RANDOMIZED_API

#endif /* MLD_CONFIG_H */

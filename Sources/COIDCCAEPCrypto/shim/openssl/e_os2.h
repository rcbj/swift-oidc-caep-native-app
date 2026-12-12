/*
 * SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
 * SPDX-License-Identifier: MIT
 *
 * Stand-in for the OpenSSL header of the same name, providing only what the vendored
 * curve448 code (vendor/openssl/curve448) uses. Not part of OpenSSL.
 */
#ifndef OIDCCAEP_SHIM_E_OS2_H
#define OIDCCAEP_SHIM_E_OS2_H
#include <stdint.h>
#include <stddef.h>
#define ossl_inline inline
#if defined(__GNUC__) || defined(__clang__)
#define __owur __attribute__((__warn_unused_result__))
#else
#define __owur
#endif
#endif

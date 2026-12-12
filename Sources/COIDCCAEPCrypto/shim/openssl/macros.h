/*
 * SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
 * SPDX-License-Identifier: MIT
 *
 * Stand-in for the OpenSSL header of the same name, providing only what the vendored
 * curve448 code (vendor/openssl/curve448) uses. Not part of OpenSSL.
 */
#ifndef OIDCCAEP_SHIM_MACROS_H
#define OIDCCAEP_SHIM_MACROS_H
#define NON_EMPTY_TRANSLATION_UNIT static void *dummy = &dummy;
#endif

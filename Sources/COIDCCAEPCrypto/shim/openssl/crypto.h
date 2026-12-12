/*
 * SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
 * SPDX-License-Identifier: MIT
 *
 * Stand-in for the OpenSSL header of the same name, providing only what the vendored
 * curve448 code (vendor/openssl/curve448) uses. Not part of OpenSSL.
 */
#ifndef OIDCCAEP_SHIM_CRYPTO_H
#define OIDCCAEP_SHIM_CRYPTO_H
#include <openssl/e_os2.h>
#include <string.h>
typedef struct oidccaep_ossl_lib_ctx OSSL_LIB_CTX;
/* Wipes memory in a way the compiler does not remove. */
static inline void OPENSSL_cleanse(void *ptr, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--)
        *p++ = 0;
}
#endif

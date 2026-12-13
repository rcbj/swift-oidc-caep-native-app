#!/bin/sh
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
#
# Refreshes the C code vendored in Sources/COIDCCAEPCrypto/vendor from its upstream
# repositories, at the versions pinned below. Only the files the library compiles are
# copied, with each project's licence. Then scripts/gen-c-prefix.sh regenerates the symbol
# prefixing (config/oidccaep_prefix.h, prefixed/), which needs a C compiler and nm. Nothing else in
# the target is touched: the glue (Sources/COIDCCAEPCrypto/*.c, include/, shim/) is this
# repository's own code.
#
#   scripts/vendor-c-crypto.sh
#
# To update one project, change its pin, run the script, then run the unit suite
# (`docker build --target test .`), which checks every algorithm against the
# iya-sts interop vectors, and update the table in Sources/COIDCCAEPCrypto/VENDORED.txt.
set -eu

MLDSA_NATIVE_REF=v2.1.0                                     # pq-code-package/mldsa-native
MLKEM_NATIVE_REF=v2.1.0                                     # pq-code-package/mlkem-native
SLHDSA_C_REF=4d41884ab277ad7511fdc54123744a565b79b9a1       # pq-code-package/slhdsa-c (no releases yet)
SECP256K1_REF=v0.8.0                                        # bitcoin-core/secp256k1
OPENSSL_REF=openssl-3.5.10                                  # openssl/openssl (curve448 only)

root=$(cd "$(dirname "$0")/.." && pwd)
dest="$root/Sources/COIDCCAEPCrypto/vendor"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fetch() { # url ref dir [sparse paths...]
    url=$1 ref=$2 dir=$3
    shift 3
    git init -q "$work/$dir"
    git -C "$work/$dir" remote add origin "$url"
    if [ $# -gt 0 ]; then
        git -C "$work/$dir" sparse-checkout set --no-cone "$@"
    fi
    git -C "$work/$dir" fetch -q --depth 1 --filter=blob:none origin "$ref"
    git -C "$work/$dir" checkout -q FETCH_HEAD
}

rm -rf "$dest"
mkdir -p "$dest"

# ML-DSA-44/65/87 (FIPS 204). The portable C back end only; the native back ends are left out.
fetch https://github.com/pq-code-package/mldsa-native.git "$MLDSA_NATIVE_REF" mldsa /mldsa /LICENSE
mkdir -p "$dest/mldsa-native/src/fips202"
cp "$work/mldsa/LICENSE" "$dest/mldsa-native/"
cp "$work/mldsa/mldsa/mldsa_native.c" "$work/mldsa/mldsa/mldsa_native.h" "$dest/mldsa-native/"
cp "$work/mldsa/mldsa/src/"*.c "$work/mldsa/mldsa/src/"*.h "$work/mldsa/mldsa/src/"*.inc "$dest/mldsa-native/src/"
cp "$work/mldsa/mldsa/src/fips202/"*.c "$work/mldsa/mldsa/src/fips202/"*.h "$dest/mldsa-native/src/fips202/"

# ML-KEM-512/768/1024 (FIPS 203). The portable C back end only, like mldsa-native.
fetch https://github.com/pq-code-package/mlkem-native.git "$MLKEM_NATIVE_REF" mlkem /mlkem /LICENSE
mkdir -p "$dest/mlkem-native/src/fips202"
cp "$work/mlkem/LICENSE" "$dest/mlkem-native/"
cp "$work/mlkem/mlkem/mlkem_native.c" "$work/mlkem/mlkem/mlkem_native.h" "$dest/mlkem-native/"
cp "$work/mlkem/mlkem/src/"*.c "$work/mlkem/mlkem/src/"*.h "$work/mlkem/mlkem/src/"*.inc "$dest/mlkem-native/src/"
cp "$work/mlkem/mlkem/src/fips202/"*.c "$work/mlkem/mlkem/src/fips202/"*.h "$dest/mlkem-native/src/fips202/"

# SLH-DSA (FIPS 205), every parameter set; also the SHA-3/SHAKE the glue uses.
fetch https://github.com/pq-code-package/slhdsa-c.git "$SLHDSA_C_REF" slhdsa
mkdir -p "$dest/slhdsa-c"
cp "$work/slhdsa/LICENSE" "$work/slhdsa/"*.c "$work/slhdsa/"*.h "$dest/slhdsa-c/"

# secp256k1 ECDSA (ES256K).
fetch https://github.com/bitcoin-core/secp256k1.git "$SECP256K1_REF" secp256k1
mkdir -p "$dest/secp256k1/src" "$dest/secp256k1/include"
cp "$work/secp256k1/COPYING" "$dest/secp256k1/"
cp "$work/secp256k1/include/"*.h "$dest/secp256k1/include/"
cp "$work/secp256k1/src/"*.h "$dest/secp256k1/src/"
cp "$work/secp256k1/src/secp256k1.c" "$work/secp256k1/src/precomputed_ecmult.c" "$work/secp256k1/src/precomputed_ecmult_gen.c" "$dest/secp256k1/src/"

# Ed448 (RFC 8032): OpenSSL's curve448 arithmetic (from Mike Hamburg's libdecaf). eddsa.c is
# left out: it hashes through EVP; the glue's own verify uses the point and scalar functions.
fetch https://github.com/openssl/openssl.git "$OPENSSL_REF" openssl /crypto/ec/curve448 /include/internal/constant_time.h /include/internal/numbers.h /LICENSE.txt
mkdir -p "$dest/openssl/curve448/arch_32" "$dest/openssl/curve448/arch_64" "$dest/openssl/include/internal"
cp "$work/openssl/LICENSE.txt" "$dest/openssl/"
c448="$work/openssl/crypto/ec/curve448"
cp "$c448/curve448.c" "$c448/curve448_tables.c" "$c448/scalar.c" "$c448/f_generic.c" "$c448/"*.h "$dest/openssl/curve448/"
cp "$c448/arch_32/"* "$dest/openssl/curve448/arch_32/"
cp "$c448/arch_64/"* "$dest/openssl/curve448/arch_64/"
cp "$work/openssl/include/internal/constant_time.h" "$work/openssl/include/internal/numbers.h" "$dest/openssl/include/internal/"

# Rename every global symbol of the refreshed code to oidccaep_* (config/oidccaep_prefix.h and
# the wrappers in prefixed/), so the target never exports the upstream names.
"$root/scripts/gen-c-prefix.sh"

echo "Vendored into $dest:"
echo "  mldsa-native $MLDSA_NATIVE_REF ($(git -C "$work/mldsa" rev-parse HEAD))"
echo "  mlkem-native $MLKEM_NATIVE_REF ($(git -C "$work/mlkem" rev-parse HEAD))"
echo "  slhdsa-c     $SLHDSA_C_REF"
echo "  secp256k1    $SECP256K1_REF ($(git -C "$work/secp256k1" rev-parse HEAD))"
echo "  openssl      $OPENSSL_REF ($(git -C "$work/openssl" rev-parse HEAD))"

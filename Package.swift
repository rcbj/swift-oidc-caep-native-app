// swift-tools-version:6.2
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The reusable library only. The sample app is a package of its own (Demo/), which depends on this one
// by path exactly as another app would depend on it by URL.
import PackageDescription

let package = Package(
    name: "swift-oidc-caep-native-app",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "OIDCCAEPClient", targets: ["OIDCCAEPClient"]),
    ],
    dependencies: [
        // Apple's swift-crypto: CryptoKit's API on every platform (it re-exports CryptoKit on Apple
        // platforms), plus _CryptoExtras for RSA signing, verification and RSA-OAEP / AES-CBC decryption.
        // 4.1.0 is the oldest swift-crypto jwt-kit 5.9 accepts.
        .package(url: "https://github.com/apple/swift-crypto.git", "4.1.0"..<"6.0.0"),
        // Vapor's jwt-kit (MIT): the `standard` JOSE provider, which parses and verifies the JWS of the
        // classical algorithms (JOSE/Providers.swift lists which). 5.9.2 or later: earlier releases have
        // published advisories. It needs the Swift 6.2 toolchain.
        .package(url: "https://github.com/vapor/jwt-kit.git", "5.9.2"..<"6.0.0"),
    ],
    targets: [
        // Algorithms CryptoKit / swift-crypto do not offer on macOS 13 and Linux: ML-DSA, SLH-DSA, Ed448,
        // secp256k1 (signing and verification), ML-KEM, X448, SHA3-256 and KMAC256 (JWE decryption),
        // from vendored C libraries (see its VENDORED.txt).
        // Temporary: removed once CryptoKit / swift-crypto provide all of them on the supported macOS versions.
        .target(
            name: "COIDCCAEPCrypto",
            exclude: [
                "VENDORED.txt",
                // Never compiled directly: mldsa-native through oidccaep_mldsa.c (its own namespace
                // prefix), everything else through the generated wrappers in prefixed/, which rename
                // every exported symbol to oidccaep_* (scripts/gen-c-prefix.sh).
                "vendor",
            ],
            cSettings: [
                .headerSearchPath("config"),
                .headerSearchPath("shim"),
                .headerSearchPath("vendor/openssl/include"),
            ]
        ),
        .target(
            name: "OIDCCAEPClient",
            dependencies: [
                "COIDCCAEPCrypto",
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "_CryptoExtras", package: "swift-crypto"),
                .product(name: "JWTKit", package: "jwt-kit"),
            ]
        ),
        .testTarget(
            name: "OIDCCAEPClientTests",
            dependencies: [
                "OIDCCAEPClient",
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "_CryptoExtras", package: "swift-crypto"),
                // Ed448RFC8032Tests calls the C verifier directly as well as through the library.
                "COIDCCAEPCrypto",
            ],
            // The signature interop vectors, read from disk by SignatureVectorTests.
            exclude: ["Fixtures"]
        ),
    ],
    // The 6.2 manifest is for jwt-kit (see above): Swift 6.0 and 6.1 toolchains skip this release rather than
    // fail to resolve it. The sources stay in the Swift 5 language mode they are written in.
    swiftLanguageModes: [.v5]
)

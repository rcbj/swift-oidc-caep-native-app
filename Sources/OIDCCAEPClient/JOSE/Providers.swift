// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The one place a JOSE provider is chosen.
//
// `standard` is Vapor's jwt-kit (StandardJOSE.swift): it parses the token's header, imports the JWK and
// verifies the signature. `iya` is this library's own code (VerificationKey's post-quantum, secp256k1 and
// Ed448 branches, and JWE.swift), kept for what jwt-kit does not provide on macOS 13 and Linux.
//
// jwt-kit has no extension point for an algorithm of our own (`JWTKeyCollection.add(_: JWTSigner)` is
// internal), so the wrapper (verifyJWT in JWS.swift) reads the row for the token's `alg` and the key's
// curve BEFORE calling either provider. Everything above the providers is the wrapper's and is the same for
// both: the allow-list and the `none` refusal, `crit` and `b64`, key selection by `kid` from the JWKS only,
// the key checks (RSA 2048 bits or more, the curve and AKP `alg` must fit), and one claim check after the
// signature (validateClaims), with the same errors and messages for every row.
//
// Moving a row to `standard` later is a change of its `provider` here once the library release named in
// `pendingOn` is out and passes the iya-sts vectors; ProviderTableTests lists every `iya` row with it.

/// Who performs an algorithm.
enum JOSEProvider: String, Sendable {
    /// A maintained JOSE library: jwt-kit.
    case standard
    /// This library's own code, until a maintained library offers the algorithm on every supported platform.
    case iya
}

/// One row of the algorithm table.
struct JOSEAlgorithmRow: Sendable {
    enum Use: String, Sendable {
        /// JWS verification (ID Tokens, signed UserInfo, SETs).
        case verify
        /// JWS signing (DPoP proofs).
        case sign
        /// JWE key management (`alg`).
        case jweAlg
        /// JWE content encryption (`enc`).
        case jweEnc
    }

    let use: Use
    let name: String
    /// For `EdDSA`, the key's `crv`: the two curves have different providers.
    let curve: String?
    let provider: JOSEProvider
    /// For an `iya` row: what has to be released before the row can move to `standard`.
    let pendingOn: String?
}

private let jwtKitNoJWE = "a JOSE library with JWE for Swift on macOS 13 and Linux (jwt-kit 5.9.2 has no JWE)"
private let jwtKitMLDSA = "jwt-kit ML-DSA without macOS 26 (5.9.2 has ML-DSA-65/87 on macOS 26 only, and no ML-DSA-44)"
private let jwtKitDraft = "an RFC for the algorithm and a jwt-kit release that implements it (draft; the wire format is pinned here)"

private func row(_ use: JOSEAlgorithmRow.Use, _ name: String, curve: String? = nil, _ provider: JOSEProvider,
                 pendingOn: String? = nil) -> JOSEAlgorithmRow {
    JOSEAlgorithmRow(use: use, name: name, curve: curve, provider: provider, pendingOn: pendingOn)
}

/// Every algorithm this library verifies, signs, unwraps or decrypts with, and who does it.
let joseAlgorithmTable: [JOSEAlgorithmRow] = {
    var rows: [JOSEAlgorithmRow] = []
    // Verification.
    for alg in ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"] {
        rows.append(row(.verify, alg, .standard))
    }
    rows.append(row(.verify, "EdDSA", curve: "Ed25519", .standard))
    rows.append(row(.verify, "EdDSA", curve: "Ed448", .iya, pendingOn: "jwt-kit Ed448 (5.9.2 has Ed25519 only)"))
    rows.append(row(.verify, "Ed25519", .iya, pendingOn: "jwt-kit support for the RFC 9864 name Ed25519 (5.9.2 knows EdDSA only)"))
    rows.append(row(.verify, "ES256K", .iya, pendingOn: "jwt-kit secp256k1 (5.9.2 has none)"))
    for alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] { rows.append(row(.verify, alg, .iya, pendingOn: jwtKitMLDSA)) }
    for alg in ["SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
                "ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
                "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448"] {
        rows.append(row(.verify, alg, .iya, pendingOn: jwtKitDraft))
    }
    // Signing. DPoP proofs are signed through the public `JWSSigner` protocol, whose signers include the
    // Secure Enclave key and any signer an app supplies; jwt-kit signs only with key material it holds, so
    // every signing row stays with this library's signers (swift-crypto for the classical algorithms).
    let signerAPI = "a jwt-kit API that signs with an external key (a Secure Enclave key, an app's own JWSSigner)"
    for alg in signingAlgorithms { rows.append(row(.sign, alg, .iya, pendingOn: signerAPI)) }
    // Decryption: all of JWE.
    for alg in jweKeyManagementAlgorithms { rows.append(row(.jweAlg, alg, .iya, pendingOn: jwtKitNoJWE)) }
    for enc in jweContentEncryptionAlgorithms { rows.append(row(.jweEnc, enc, .iya, pendingOn: jwtKitNoJWE)) }
    return rows
}()

/// The verification provider for a token's `alg` and a candidate key, or nil for an algorithm with no row.
func jwsVerificationProvider(alg: String, jwk: JSONObject) -> JOSEProvider? {
    let curve = alg == "EdDSA" ? jwk.string("crv") : nil
    return joseAlgorithmTable.first { $0.use == .verify && $0.name == alg && $0.curve == curve }?.provider
}

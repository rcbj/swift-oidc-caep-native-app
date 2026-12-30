// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The `standard` JOSE provider: Vapor's jwt-kit. It is reached only through verifyJWT (and
// verifyJWSSignature) in JWS.swift, for the rows Providers.swift gives it, and only with a key the wrapper
// has already chosen by `kid`, matched to the `alg` and checked (RSA 2048 bits or more).
//
// This is the only file that imports JWTKit, so jwt-kit's names (JWK, ECDSA, Insecure, ...) never meet
// swift-crypto's or this library's anywhere else.

import Foundation
import JWTKit

enum StandardJWS {
    /// The JWK in jwt-kit's form, bound to `alg`. Nil for a key or algorithm jwt-kit does not take.
    static func jwtKitJWK(_ jwk: JSONObject, alg: String) -> JWK? {
        guard let algorithm = JWK.Algorithm(rawValue: alg) else { return nil }
        // One key per collection, so the kid is ours: a token's `kid` that is not this one falls through
        // to the collection's default key, which is this key, the one the wrapper chose.
        let kid = JWKIdentifier(string: "candidate")
        switch jwk.string("kty") {
        case "RSA":
            return .rsa(algorithm, identifier: kid, modulus: jwk.string("n"), exponent: jwk.string("e"))
        case "EC":
            guard let crv = jwk.string("crv").flatMap(ECDSACurve.init(rawValue:)) else { return nil }
            return .ecdsa(algorithm, identifier: kid, x: jwk.string("x"), y: jwk.string("y"), curve: crv)
        case "OKP":
            guard let crv = jwk.string("crv").flatMap(EdDSACurve.init(rawValue:)) else { return nil }
            return .octetKeyPair(algorithm, identifier: kid, x: jwk.string("x"), y: nil, curve: crv)
        default:
            return nil
        }
    }

    /// jwt-kit's verification of the compact JWS `token` with the one key `jwk`: jwt-kit splits the token,
    /// decodes the protected header (`alg`, `kid`) and the signature, and verifies it. The claims set is not
    /// interpreted here (OpaqueClaims): the wrapper's validateClaims checks it after, for every provider.
    static func verify(token: String, jwk: JSONObject, alg: String, signingInput: Data, signature: Data,
                       payload: Data) async -> Bool {
        guard let key = jwtKitJWK(jwk, alg: alg) else { return false }
        let keys = JWTKeyCollection(defaultJWTParser: DefaultJWTParser(jsonDecoder: OpaqueClaimsDecoder()))
        do {
            try await keys.add(jwk: key)
            _ = try await keys.verify(token, as: OpaqueClaims.self)
            return true
        } catch let e as JWTError where e.errorType == .signatureVerificationFailed {
            return false
        } catch let e as JWTError where e.errorType == .malformedToken && e.reason == payloadNotUTF8
                                         && String(data: payload, encoding: .utf8) == nil {
            // jwt-kit refuses a claims set that is not UTF-8 while decoding it, after the signature has been
            // checked. The header reached jwt-kit only as UTF-8 (CompactJWS refuses any other), so this is
            // the payload's error. The wrapper's order is signature first, then "JWT Claims Set must be
            // UTF-8", so for this one error ask jwt-kit's algorithm for the signature alone. Should jwt-kit
            // word the error differently, this case is not taken and the token is refused here instead.
            return await verifySignature(jwk: jwk, alg: alg, signature: signature, input: signingInput)
        } catch {
            // Every other error is a refusal by this key: nothing here accepts on an error.
            return false
        }
    }

    /// jwt-kit's reason for a header or claims set that is not UTF-8 (`base64URLDecodedData`).
    static let payloadNotUTF8 = "Header and payload must be UTF-8 encoded."

    /// jwt-kit's verification of one signature over `input` (DPoP proofs, tests).
    static func verifySignature(jwk: JSONObject, alg: String, signature: Data, input: Data) async -> Bool {
        guard let key = jwtKitJWK(jwk, alg: alg) else { return false }
        let keys = JWTKeyCollection()
        do {
            try await keys.add(jwk: key)
            return try await keys.getKey(for: key.keyIdentifier, alg: alg).verify(signature, signs: input)
        } catch {
            return false
        }
    }
}

/// The claims set as jwt-kit sees it: nothing. The wrapper parses and checks the claims itself.
struct OpaqueClaims: JWTPayload {
    init() {}
    init(from decoder: any Decoder) throws {}
    func encode(to encoder: any Encoder) throws {}
    func verify(using algorithm: some JWTAlgorithm) async throws {}
}

/// jwt-kit's JSON decoder: the header as JSON, the claims set (OpaqueClaims) not at all.
struct OpaqueClaimsDecoder: JWTJSONDecoder {
    func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        if type == OpaqueClaims.self, let claims = OpaqueClaims() as? T { return claims }
        return try JSONDecoder().decode(type, from: data)
    }
}

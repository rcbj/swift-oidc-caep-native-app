// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Every JWS signature iya-sts can make, from the interop vectors in Fixtures/sig-interop-vectors (see its
// README), through the library's public verification paths: the SSF receiver's SET validation and the
// signed UserInfo response. A valid vector must verify, an invalid one (signature flipped, payload altered,
// wrong key, either composite half corrupted) must be refused as a bad signature, and HS* must be refused:
// a public client verifies asymmetric algorithms only.

import Crypto
import Foundation
import XCTest
@testable import OIDCCAEPClient

private let fixtures = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    .appendingPathComponent("Fixtures/sig-interop-vectors")

struct SignatureVector {
    let file: String
    let alg: String
    let valid: Bool
    let body: JSONObject

    var token: String { body.string("token")! }
    var jwks: JSONObject { body["jwks"]!.objectValue! }
    var payload: JSONObject { body["payload"]!.objectValue! }
    var issuer: String { payload.string("iss")! }
    var audience: String { payload.string("aud")! }
    var iat: Date { Date(timeIntervalSince1970: payload["iat"]!.doubleValue!) }
    var isHMAC: Bool { alg.hasPrefix("HS") }

    static func all() throws -> [SignatureVector] {
        let index = try JSONValue.parseObject(Data(contentsOf: fixtures.appendingPathComponent("index.json")))
        return try index["vectors"]!.arrayValue!.compactMap(\.objectValue).filter { $0.string("kind") == "jws" }.map { v in
            let file = v.string("file")!
            return SignatureVector(file: file, alg: v.string("alg")!, valid: v.string("expect") == "valid",
                                   body: try JSONValue.parseObject(Data(contentsOf: fixtures.appendingPathComponent(file))))
        }
    }
}

/// Serves one vector's issuer: OpenID Provider and SSF transmitter metadata, the JWKS, and the vector's
/// token as a signed UserInfo response.
struct VectorIssuer: HTTPTransport {
    let issuer: String
    let jwks: JSONObject
    let userinfoJWT: String

    func send(_ request: HTTPRequest, timeout: TimeInterval) async throws -> HTTPResponse {
        func json(_ o: JSONObject) throws -> HTTPResponse {
            HTTPResponse(url: request.url, status: 200, headers: ["content-type": "application/json"], body: try JSONValue.object(o).jsonData())
        }
        let path = request.url.path
        if path.contains("/.well-known/ssf-configuration") {
            return try json(["issuer": .string(issuer), "jwks_uri": .string("\(issuer)/jwks"),
                             "delivery_methods_supported": [.string(Delivery.poll)]])
        }
        if path.contains("/.well-known/openid-configuration") {
            return try json(["issuer": .string(issuer), "authorization_endpoint": .string("\(issuer)/authorize"),
                             "token_endpoint": .string("\(issuer)/token"), "jwks_uri": .string("\(issuer)/jwks"),
                             "userinfo_endpoint": .string("\(issuer)/userinfo"), "response_types_supported": ["code"],
                             "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["RS256"]])
        }
        if path.hasSuffix("/jwks") { return try json(jwks) }
        if path.hasSuffix("/userinfo") {
            return HTTPResponse(url: request.url, status: 200, headers: ["content-type": "application/jwt"], body: Data(userinfoJWT.utf8))
        }
        return HTTPResponse(url: request.url, status: 404)
    }
}

final class SignatureVectorTests: XCTestCase {
    /// The SSF receiver's verdict on a SET: nil when accepted, else the error.
    func receiverVerdict(token: String, jwks: JSONObject, issuer: String, audience: String, now: Date) async -> OIDCError? {
        let receiver = SSFReceiver(SSFReceiverConfiguration(
            transmitterIssuer: issuer, audience: [audience],
            transport: VectorIssuer(issuer: issuer, jwks: jwks, userinfoJWT: token), now: { now }))
        do {
            let events = try await receiver.validateSet(token)
            return events.count == 1 ? nil : OIDCError.set("expected one event, got \(events.count)")
        } catch let e as OIDCError {
            return e
        } catch {
            return OIDCError.set("\(error)")
        }
    }

    func receiverVerdict(_ v: SignatureVector) async -> OIDCError? {
        await receiverVerdict(token: v.token, jwks: v.jwks, issuer: v.issuer, audience: v.audience, now: v.iat)
    }

    /// Valid and asymmetric: accepted. Invalid: refused for its signature (`invalid_key` with "signature
    /// verification failed"). HS*: refused as an algorithm this receiver cannot verify.
    func testEveryVectorThroughTheSETReceiver() async throws {
        let vectors = try SignatureVector.all()
        XCTAssertEqual(vectors.count, 146)
        for v in vectors {
            let error = await receiverVerdict(v)
            if v.isHMAC {
                XCTAssertEqual(error?.code, "invalid_key", v.file)
                XCTAssertTrue(error?.message.contains("cannot verify") ?? false, "\(v.file): \(String(describing: error))")
            } else if v.valid {
                XCTAssertNil(error, "\(v.file): \(String(describing: error))")
            } else {
                XCTAssertEqual(error?.code, "invalid_key", v.file)
                XCTAssertEqual(error?.message, "signature verification failed", v.file)
            }
        }
    }

    /// The same vectors as a signed UserInfo response (OIDC Core §5.3.2), with `userinfoSignedResponseAlg`
    /// set to the vector's algorithm. The payload is a SET, so a verified one stops at the `sub` check.
    func testEveryVectorAsASignedUserInfoResponse() async throws {
        for v in try SignatureVector.all() {
            await clearDiscoveryCache()
            let client = try await OIDCClient.discover(
                metadataURL: URL(string: "\(v.issuer)/.well-known/openid-configuration")!,
                options: OIDCClientOptions(clientID: v.audience, userinfoSignedResponseAlg: v.alg,
                                           transport: VectorIssuer(issuer: v.issuer, jwks: v.jwks, userinfoJWT: v.token), now: { v.iat }))
            do {
                _ = try await client.userinfo(TokenSet(accessToken: "at"), expectedSub: "user")
                XCTFail("\(v.file): accepted a response without the expected sub")
            } catch let e as OIDCError {
                if v.valid && !v.isHMAC {
                    XCTAssertEqual(e.code, "sub_mismatch", "\(v.file): \(e.message)")
                } else {
                    XCTAssertEqual(e.code, "invalid_userinfo", "\(v.file): \(e.message)")
                    XCTAssertTrue(e.message.contains(v.isHMAC ? "no applicable key" : "signature verification failed"), "\(v.file): \(e.message)")
                }
            }
        }
    }

    /// A token signed in the test under the RFC 9864 name `Ed25519` (iya-sts signs EdDSA, never this).
    func ed25519NamedToken() throws -> (token: String, jwks: JSONObject) {
        let key = Curve25519.Signing.PrivateKey()
        let header: JSONObject = ["typ": "secevent+jwt", "alg": "Ed25519", "kid": "fully-specified"]
        let claims: JSONObject = ["iss": "https://sts.example.test/realms/interop", "aud": "https://receiver.example.test/ssf",
                                  "iat": 1797033600, "jti": "ed25519-name",
                                  "events": [CAEP.sessionRevoked: ["event_timestamp": 1797033600]]]
        let input = Base64URL.encode(try JSONValue.object(header).jsonData()) + "." + Base64URL.encode(try JSONValue.object(claims).jsonData())
        let token = input + "." + Base64URL.encode(try key.signature(for: Data(input.utf8)))
        let jwk: JSONObject = ["kty": "OKP", "crv": "Ed25519", "kid": "fully-specified", "x": .string(Base64URL.encode(key.publicKey.rawRepresentation))]
        return (token, ["keys": [.object(jwk)]])
    }

    /// No algorithm on an allow-list without a vector that verifies through the library.
    func testEveryAllowListedAlgorithmHasAPassingVector() async throws {
        var passing = Set<String>()
        for v in try SignatureVector.all() where v.valid {
            if await receiverVerdict(v) == nil { passing.insert(v.alg) }
        }
        let named = try ed25519NamedToken()
        if await receiverVerdict(token: named.token, jwks: named.jwks, issuer: "https://sts.example.test/realms/interop",
                                 audience: "https://receiver.example.test/ssf", now: Date(timeIntervalSince1970: 1797033600)) == nil {
            passing.insert("Ed25519")
        }
        for alg in asymmetricJWSAlgorithms { XCTAssertTrue(passing.contains(alg), "asymmetricJWSAlgorithms lists \(alg) but nothing verifies with it") }
        for alg in supportedIDTokenAlgorithms { XCTAssertTrue(passing.contains(alg), "supportedIDTokenAlgorithms lists \(alg) but nothing verifies with it") }
        XCTAssertFalse(asymmetricJWSAlgorithms.contains { $0.hasPrefix("HS") })
    }

    /// EdDSA covers both curves, chosen by the key, and both curves' vectors are present.
    func testEdDSAVerifiesBothCurvesAndTheCurveMustMatch() async throws {
        let vectors = try SignatureVector.all()
        let variants = Set(vectors.filter { $0.alg == "EdDSA" && $0.valid }.compactMap { $0.body.string("variant") })
        XCTAssertEqual(variants, ["ed25519", "ed448"])

        // An Ed448 key relabelled Ed25519 is not a key; the Ed448 signature does not verify under it.
        let ed448 = vectors.first { $0.file == "jws/EdDSA-ed448.json" }!
        var relabelledKey = ed448.jwks["keys"]!.arrayValue![0].objectValue!
        relabelledKey["crv"] = "Ed25519"
        let relabelled = await receiverVerdict(token: ed448.token, jwks: ["keys": [.object(relabelledKey)]], issuer: ed448.issuer, audience: ed448.audience, now: ed448.iat)
        XCTAssertEqual(relabelled?.code, "invalid_key")
        XCTAssertEqual(relabelled?.message, "signature verification failed")

        // The RFC 9864 name Ed25519 never selects an Ed448 key.
        var real = ed448.jwks["keys"]!.arrayValue![0].objectValue!
        XCTAssertTrue(OIDCCAEPClient.jwk(real, isUsableFor: "EdDSA"))
        XCTAssertFalse(OIDCCAEPClient.jwk(real, isUsableFor: "Ed25519"))
        real["alg"] = "EdDSA"
        XCTAssertTrue(OIDCCAEPClient.jwk(real, isUsableFor: "EdDSA"))
    }

    /// AKP keys are bound to the algorithm they name (RFC 9964 §3).
    func testAnAKPKeyIsUsableOnlyForItsOwnAlgorithm() throws {
        let v = try SignatureVector.all().first { $0.file == "jws/ML-DSA-65.json" }!
        var key = v.jwks["keys"]!.arrayValue![0].objectValue!
        XCTAssertTrue(jwk(key, isUsableFor: "ML-DSA-65"))
        XCTAssertFalse(jwk(key, isUsableFor: "ML-DSA-44"))
        XCTAssertFalse(jwk(key, isUsableFor: "ML-DSA-65-ES256"))
        key["alg"] = nil
        XCTAssertFalse(jwk(key, isUsableFor: "ML-DSA-65"))
        XCTAssertThrowsError(try VerificationKey(jwk: key))
    }

    /// The composite message representative M' matches what iya-sts signed.
    func testCompositeMessageRepresentative() throws {
        var checked = 0
        for v in try SignatureVector.all() where v.valid {
            guard let expected = v.body["composite"]?.objectValue?.string("message_representative_hex") else { continue }
            let input = Data(v.token.split(separator: ".").prefix(2).joined(separator: ".").utf8)
            let mPrime = CompositeAlgorithm.named(v.alg)!.messageRepresentative(input)
            XCTAssertEqual(mPrime.map { String(format: "%02x", $0) }.joined(), expected.lowercased(), v.file)
            checked += 1
        }
        XCTAssertEqual(checked, 11)
    }

    /// at_hash / c_hash / s_hash: every row of the per-algorithm table (SPEC.md addendum), for a known
    /// access token. The expected hash is written out here, not read from the library's table.
    func testTokenHashForEveryAlgorithm() {
        let at = "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y"
        let value = Data(at.utf8)
        func half(_ d: Data) -> String { Base64URL.encode(d.prefix(d.count / 2)) }
        let sha256 = half(Data(SHA256.hash(data: value)))
        let sha384 = half(Data(SHA384.hash(data: value)))
        let sha512 = half(Data(SHA512.hash(data: value)))
        let shake = half(shake256(value, length: 114))
        let expected: [(String, String)] = [
            ("RS256", sha256), ("PS256", sha256), ("ES256", sha256), ("HS256", sha256), ("ES256K", sha256),
            ("RS384", sha384), ("PS384", sha384), ("ES384", sha384), ("HS384", sha384),
            ("RS512", sha512), ("PS512", sha512), ("ES512", sha512), ("HS512", sha512),
            ("EdDSA", sha512), ("Ed25519", sha512),
            ("ML-DSA-44", sha256), ("ML-DSA-65", sha384), ("ML-DSA-87", sha512),
            ("SLH-DSA-SHA2-128s", sha256), ("SLH-DSA-SHAKE-128s", sha256),
            ("ML-DSA-44-ES256", sha256), ("ML-DSA-65-ES256", sha256),
            ("ML-DSA-65-ES384", sha384), ("ML-DSA-87-ES384", sha384),
            ("ML-DSA-44-Ed25519", sha512), ("ML-DSA-65-Ed25519", sha512),
            ("ML-DSA-87-Ed448", shake),
            ("some-future-alg", sha256),
        ]
        for (alg, hash) in expected { XCTAssertEqual(tokenHash(at, alg: alg), hash, alg) }
        // The SHAKE256 row keeps 57 of 114 octets; the SHA-512 rows 32 of 64.
        XCTAssertEqual(Base64URL.decode(tokenHash(at, alg: "ML-DSA-87-Ed448"))?.count, 57)
        XCTAssertEqual(Base64URL.decode(tokenHash(at, alg: "EdDSA"))?.count, 32)
        // Every algorithm an ID token may use has an explicit row.
        for alg in supportedIDTokenAlgorithms { XCTAssertNotNil(tokenHashFunctions[alg], alg) }
    }

    /// SHAKE256 against the FIPS 202 empty-message value.
    func testShake256() {
        XCTAssertEqual(shake256(Data(), length: 32).map { String(format: "%02x", $0) }.joined(),
                       "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f")
    }
}

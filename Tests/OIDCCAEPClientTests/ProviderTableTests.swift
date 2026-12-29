// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The JOSE provider table (Sources/OIDCCAEPClient/JOSE/Providers.swift): it covers every algorithm this
// library offers, the `standard` rows really are verified by jwt-kit (each iya-sts vector through that
// provider alone, and refused by today's code, which no longer has them), every `iya` row names what has to
// be released before it can move, and the two providers run side by side under concurrent load.

import Foundation
import XCTest
@testable import OIDCCAEPClient

private let jweDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    .appendingPathComponent("Fixtures/outbound-vectors/jwe")

/// Releases every waiter at once, when the last of `count` has arrived.
private actor Barrier {
    private var remaining: Int
    private var waiters: [CheckedContinuation<Void, Never>] = []

    init(_ count: Int) { remaining = count }

    func arrive() async {
        remaining -= 1
        if remaining == 0 {
            waiters.forEach { $0.resume() }
            waiters = []
            return
        }
        await withCheckedContinuation { waiters.append($0) }
    }
}

final class ProviderTableTests: XCTestCase {
    private func rows(_ use: JOSEAlgorithmRow.Use) -> [JOSEAlgorithmRow] { joseAlgorithmTable.filter { $0.use == use } }

    /// One row per algorithm offered, and no row for anything not offered.
    func testTheTableCoversExactlyWhatIsOffered() {
        XCTAssertEqual(Set(rows(.verify).map(\.name)), Set(asymmetricJWSAlgorithms))
        XCTAssertEqual(Set(rows(.verify).filter { $0.name == "EdDSA" }.compactMap(\.curve)), ["Ed25519", "Ed448"])
        XCTAssertEqual(Set(rows(.sign).map(\.name)), Set(signingAlgorithms))
        XCTAssertEqual(Set(rows(.jweAlg).map(\.name)), Set(jweKeyManagementAlgorithms))
        XCTAssertEqual(Set(rows(.jweEnc).map(\.name)), Set(jweContentEncryptionAlgorithms))
        let keys = joseAlgorithmTable.map { "\($0.use.rawValue) \($0.name) \($0.curve ?? "")" }
        XCTAssertEqual(keys.count, Set(keys).count, "a duplicated row")
        XCTAssertNil(jwsVerificationProvider(alg: "none", jwk: [:]))
        XCTAssertNil(jwsVerificationProvider(alg: "HS256", jwk: ["kty": "oct"]))
    }

    /// The migration checklist: every `iya` row says what release it waits for; a `standard` row waits for nothing.
    func testEveryIyaRowNamesTheReleaseItWaitsFor() {
        for row in joseAlgorithmTable {
            switch row.provider {
            case .iya: XCTAssertFalse(row.pendingOn?.isEmpty ?? true, "\(row.use.rawValue) \(row.name) is iya without a reason")
            case .standard: XCTAssertNil(row.pendingOn, "\(row.name) is standard but still waits for something")
            }
        }
        XCTAssertEqual(Set(rows(.verify).filter { $0.provider == .standard }.map { $0.name + ($0.curve.map { "/" + $0 } ?? "") }),
                       ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA/Ed25519"])
        let checklist = joseAlgorithmTable.filter { $0.provider == .iya }
            .map { "\($0.use.rawValue) \($0.name)\($0.curve.map { " (\($0))" } ?? ""): \($0.pendingOn ?? "")" }
        print("iya rows and what each waits for:\n  " + checklist.joined(separator: "\n  "))
    }

    /// Each vector of a `standard` row, through jwt-kit alone: valid ones verify, invalid ones do not, and
    /// today's own code (the `iya` provider) no longer verifies any of them.
    func testStandardRowsAreVerifiedByJwtKit() async throws {
        var proven = Set<String>()
        for v in try SignatureVector.all() where !v.isHMAC {
            let jws = try CompactJWS(v.token)
            let kid = jws.header.string("kid")
            let keys = v.jwks["keys"]!.arrayValue!.compactMap(\.objectValue).filter { kid == nil || $0.string("kid") == kid }
            for key in keys where jwsVerificationProvider(alg: v.alg, jwk: key) == .standard {
                let ok = await StandardJWS.verify(token: v.token, jwk: key, alg: v.alg, signingInput: jws.signingInput,
                                                  signature: jws.signature, payload: jws.payload)
                XCTAssertEqual(ok, v.valid, v.file)
                let viaRouter = await verifyJWSSignature(jwk: key, alg: v.alg, signature: jws.signature, input: jws.signingInput)
                XCTAssertEqual(viaRouter, v.valid, v.file)
                XCTAssertFalse(try VerificationKey(jwk: key).verify(alg: v.alg, signature: jws.signature, input: jws.signingInput),
                               "\(v.file): a standard row still verifies through today's code")
                if v.valid && ok { proven.insert(v.alg + (v.alg == "EdDSA" ? "/" + (key.string("crv") ?? "") : "")) }
            }
        }
        XCTAssertEqual(proven, ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA/Ed25519"])
    }

    /// The wrapper's key checks hold in front of jwt-kit: an RSA key under 2048 bits is refused before
    /// jwt-kit (whose Insecure.RSA would take it) sees it, and a key of the wrong curve is never handed over.
    func testTheWrapperChecksKeysBeforeJwtKit() async throws {
        let v = try SignatureVector.all().first { $0.file == "jws/ES256.json" }!
        let jws = try CompactJWS(v.token)
        var key = v.jwks["keys"]!.arrayValue![0].objectValue!
        let verified = await verifyJWSSignature(jwk: key, alg: "ES256", signature: jws.signature, input: jws.signingInput)
        XCTAssertTrue(verified)
        key["crv"] = "P-384"
        let relabelled = await verifyJWSSignature(jwk: key, alg: "ES256", signature: jws.signature, input: jws.signingInput)
        XCTAssertFalse(relabelled)
        // A 1024-bit modulus (any 128 octets): refused by the key check, whatever the signature.
        let small: JSONObject = ["kty": "RSA", "n": .string(Base64URL.encode(Data([0xC1] + Data(repeating: 0x55, count: 127)))), "e": "AQAB"]
        XCTAssertThrowsError(try VerificationKey(jwk: small))
        let smallVerified = await verifyJWSSignature(jwk: small, alg: "RS256", signature: Data(count: 128), input: Data("x".utf8))
        XCTAssertFalse(smallVerified)
    }

    /// `segment` with the last character's lowest bit flipped: the same bytes under a lenient decoder, but not
    /// the canonical encoding. Nil when the segment has no unused bits (its length is a multiple of 4).
    private func nonCanonical(_ segment: String) -> String? {
        guard segment.count % 4 != 0, let last = segment.last else { return nil }
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        guard let i = alphabet.firstIndex(of: last) else { return nil }
        return String(segment.dropLast()) + String(alphabet[i ^ 1])
    }

    /// Base64url segments are decoded strictly: a last character whose unused bits are not zero is refused,
    /// in the decoder itself, in each part of a JWS for a `standard` and an `iya` row, and in each part of a JWE.
    func testBase64urlSegmentsAreDecodedStrictly() async throws {
        XCTAssertEqual(Base64URL.decode("QQ"), Data([0x41]))
        XCTAssertNil(Base64URL.decode("QR"))
        XCTAssertEqual(Base64URL.decode("QUI"), Data([0x41, 0x42]))
        XCTAssertNil(Base64URL.decode("QUJ"))
        XCTAssertEqual(Base64URL.decode(""), Data())

        var mutated = 0
        let all = try SignatureVector.all()
        for file in ["jws/ES256.json", "jws/RS256.json", "jws/EdDSA-ed25519.json", "jws/ES256K.json", "jws/ML-DSA-65.json"] {
            let v = try XCTUnwrap(all.first { $0.file == file }, file)
            let unchanged = await receiverVerdict(v)
            XCTAssertNil(unchanged, "\(file): the unchanged vector must verify")
            let parts = v.token.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
            for i in 0..<3 {
                guard let changed = nonCanonical(parts[i]) else { continue }
                var p = parts
                p[i] = changed
                let error = await receiverVerdict(token: p.joined(separator: "."), jwks: v.jwks, issuer: v.issuer,
                                                  audience: v.audience, now: v.iat)
                XCTAssertNotNil(error, "\(file): part \(i) with a non-canonical last character was accepted")
                mutated += 1
            }
            // The key's members too.
            var key = v.jwks["keys"]!.arrayValue![0].objectValue!
            for member in ["x", "y", "n", "pub"] {
                guard let value = key.string(member), let changed = nonCanonical(value) else { continue }
                key[member] = .string(changed)
                XCTAssertThrowsError(try VerificationKey(jwk: key), "\(file): JWK member \(member)")
                key[member] = .string(value)
                mutated += 1
            }
        }
        XCTAssertGreaterThanOrEqual(mutated, 10)

        // Each part of a compact JWE.
        let v = try JSONValue.parseObject(Data(contentsOf: jweDir.appendingPathComponent("ECDH-ES+A128KW__A256GCM.json")))
        let key = try JWEDecryptionKey(jwk: v["recipient_private_jwk"]!.objectValue!)
        let policy = JWEPolicy(algs: Set(jweKeyManagementAlgorithms), encs: Set(jweContentEncryptionAlgorithms))
        XCTAssertNoThrow(try decryptJWE(v.string("jwe")!, keys: [key], policy: policy))
        let parts = v.string("jwe")!.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        var jweMutated = 0
        for i in 0..<5 {
            guard let changed = nonCanonical(parts[i]) else { continue }
            var p = parts
            p[i] = changed
            XCTAssertThrowsError(try decryptJWE(p.joined(separator: "."), keys: [key], policy: policy), "JWE part \(i)")
            jweMutated += 1
        }
        XCTAssertGreaterThanOrEqual(jweMutated, 2)
    }

    /// A `kid` that is present must be a string, on a `standard` row and an `iya` row alike; the same token
    /// with a string `kid` verifies.
    func testANonStringKidIsRefusedOnBothRoutes() async throws {
        let issuer = "https://sts.example.test/realms/interop", audience = "https://receiver.example.test/ssf"
        let claims: JSONObject = ["iss": .string(issuer), "aud": .string(audience), "iat": 1797033600, "jti": "kid-type",
                                  "events": [CAEP.sessionRevoked: ["event_timestamp": 1797033600]]]
        for alg in ["ES256", "ML-DSA-65"] {
            let signer = try SoftwareSigner.generate(alg: alg)
            var jwk = signer.publicJWK
            jwk["kid"] = "k1"
            XCTAssertEqual(jwsVerificationProvider(alg: alg, jwk: jwk), alg == "ES256" ? .standard : .iya)
            let jwks: JSONObject = ["keys": [.object(jwk)]]
            let good = try signJWS(header: ["typ": "secevent+jwt", "kid": "k1"], claims: claims, signer: signer)
            let accepted = await receiverVerdict(token: good, jwks: jwks, issuer: issuer, audience: audience,
                                                 now: Date(timeIntervalSince1970: 1797033600))
            XCTAssertNil(accepted, "\(alg): \(String(describing: accepted))")
            for kid: JSONValue in [5, true, ["k1"], ["kid": "k1"]] {
                let bad = try signJWS(header: ["typ": "secevent+jwt", "kid": kid], claims: claims, signer: signer)
                let refused = await receiverVerdict(token: bad, jwks: jwks, issuer: issuer, audience: audience,
                                                    now: Date(timeIntervalSince1970: 1797033600))
                XCTAssertEqual(refused?.message, "JWS header kid must be a string", "\(alg): kid \(kid)")
            }
        }
    }

    /// A claims set must be UTF-8 (RFC 7519 §7.2), on a `standard` row and an `iya` row alike: the same JSON
    /// in UTF-16 or UTF-32, signed by the right key, is refused before it is parsed, as is a byte order mark.
    func testAClaimsSetThatIsNotUTF8IsRefusedOnBothRoutes() async throws {
        let issuer = "https://sts.example.test/realms/interop", audience = "https://receiver.example.test/ssf"
        let json = "{\"iss\":\"\(issuer)\",\"aud\":\"\(audience)\",\"iat\":1797033600,\"jti\":\"encoding\","
            + "\"events\":{\"\(CAEP.sessionRevoked)\":{\"event_timestamp\":1797033600}}}"
        let encodings: [(String, Data)] = [
            ("UTF-16LE", json.data(using: .utf16LittleEndian)!),
            ("UTF-16BE", json.data(using: .utf16BigEndian)!),
            ("UTF-16 with BOM", json.data(using: .utf16)!),
            ("UTF-32LE", json.data(using: .utf32LittleEndian)!),
            ("UTF-8 with BOM", Data([0xEF, 0xBB, 0xBF]) + Data(json.utf8)),
        ]
        let now = Date(timeIntervalSince1970: 1797033600)
        for alg in ["ES256", "ML-DSA-65"] {
            let signer = try SoftwareSigner.generate(alg: alg)
            var jwk = signer.publicJWK
            jwk["kid"] = "k1"
            let jwks: JSONObject = ["keys": [.object(jwk)]]
            func token(_ payload: Data) throws -> String {
                let header: JSONObject = ["typ": "secevent+jwt", "alg": .string(alg), "kid": "k1"]
                let input = Base64URL.encode(try JSONValue.object(header).jsonData()) + "." + Base64URL.encode(payload)
                return input + "." + Base64URL.encode(try signer.sign(Data(input.utf8)))
            }
            let plain = await receiverVerdict(token: try token(Data(json.utf8)), jwks: jwks, issuer: issuer, audience: audience, now: now)
            XCTAssertNil(plain, "\(alg): the UTF-8 claims set must verify: \(String(describing: plain))")
            for (name, payload) in encodings {
                let refused = await receiverVerdict(token: try token(payload), jwks: jwks, issuer: issuer, audience: audience, now: now)
                XCTAssertEqual(refused?.message, "JWT Claims Set must be UTF-8", "\(alg), \(name)")
            }
        }
        XCTAssertFalse(isJOSEUTF8(json.data(using: .utf16LittleEndian)!))
        XCTAssertTrue(isJOSEUTF8(Data(json.utf8)))
    }

    /// The SET receiver's verdict, as in SignatureVectorTests.
    private func receiverVerdict(_ v: SignatureVector) async -> OIDCError? {
        await receiverVerdict(token: v.token, jwks: v.jwks, issuer: v.issuer, audience: v.audience, now: v.iat)
    }

    private func receiverVerdict(token: String, jwks: JSONObject, issuer: String, audience: String, now: Date) async -> OIDCError? {
        let receiver = SSFReceiver(SSFReceiverConfiguration(
            transmitterIssuer: issuer, audience: [audience],
            transport: VectorIssuer(issuer: issuer, jwks: jwks, userinfoJWT: token), now: { now }))
        do {
            _ = try await receiver.validateSet(token)
            return nil
        } catch let e as OIDCError {
            return e
        } catch {
            return OIDCError.set("\(error)")
        }
    }

    /// Both providers at once: every JWS vector through the SET receiver and a set of JWE vectors through
    /// decryptJWE, several times each, all started together by a barrier. Each answer is the one it gets alone.
    func testBothProvidersConcurrently() async throws {
        let sigs = try SignatureVector.all().filter { !$0.isHMAC }
        let jwes = try ["RSA-OAEP-256__A256GCM.json", "ECDH-ES__A256GCM.json", "ML-KEM-768__A256GCM.json",
                        "HPKE-10-KE__A256GCM.json", "ECDH-ES__A128CBC-HS256--wrong-key.json"]
            .filter { FileManager.default.fileExists(atPath: jweDir.appendingPathComponent($0).path) }
            .map { try JSONValue.parseObject(Data(contentsOf: jweDir.appendingPathComponent($0))) }
        XCTAssertEqual(jwes.count, 5)
        let rounds = 3
        let barrier = Barrier(rounds * (sigs.count + jwes.count))
        let failures = await withTaskGroup(of: String?.self) { group -> [String] in
            for _ in 0..<rounds {
                for v in sigs {
                    group.addTask {
                        await barrier.arrive()
                        let receiver = SSFReceiver(SSFReceiverConfiguration(
                            transmitterIssuer: v.issuer, audience: [v.audience],
                            transport: VectorIssuer(issuer: v.issuer, jwks: v.jwks, userinfoJWT: v.token), now: { v.iat }))
                        do {
                            _ = try await receiver.validateSet(v.token)
                            return v.valid ? nil : "\(v.file): accepted"
                        } catch let e as OIDCError {
                            return !v.valid && e.message == "signature verification failed" ? nil : "\(v.file): \(e.message)"
                        } catch {
                            return "\(v.file): \(error)"
                        }
                    }
                }
                for v in jwes {
                    group.addTask {
                        await barrier.arrive()
                        let valid = v.string("expect") == "decrypts" || v["expect_by_mode"] != nil
                        let policy = JWEPolicy(algs: Set(jweKeyManagementAlgorithms), encs: Set(jweContentEncryptionAlgorithms))
                        do {
                            let key = try JWEDecryptionKey(jwk: v["recipient_private_jwk"]!.objectValue!)
                            let out = try decryptJWE(v.string("jwe")!, keys: [key], policy: policy)
                            let same = String(data: out.plaintext, encoding: .utf8) == v.string("plaintext")
                            return valid && same ? nil : "\(v.string("alg") ?? "?"): wrong result"
                        } catch JOSEError.decryptionFailed {
                            return valid ? "\(v.string("alg") ?? "?"): refused" : nil
                        } catch {
                            return "\(v.string("alg") ?? "?"): \(error)"
                        }
                    }
                }
            }
            var out: [String] = []
            for await f in group { if let f { out.append(f) } }
            return out
        }
        XCTAssertEqual(failures, [])
    }
}

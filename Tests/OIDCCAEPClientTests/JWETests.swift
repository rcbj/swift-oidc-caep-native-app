// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// JWE decryption: every iya-sts outbound vector (Fixtures/outbound-vectors/jwe) through decryptJWE, keys this
// library generates round-tripped through the test encryptor, the guard over the accepted algs and encs, and
// encrypted ID tokens and UserInfo responses through sign-in against StubOP.

import Crypto
import _CryptoExtras
import Foundation
import XCTest
@testable import OIDCCAEPClient

private let vectorDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Fixtures/outbound-vectors/jwe")

private let allPolicy = JWEPolicy(algs: Set(jweKeyManagementAlgorithms), encs: Set(jweContentEncryptionAlgorithms))

final class JWETests: XCTestCase {
    private static let vectors: [(file: String, body: JSONObject)] = {
        let files = (try? FileManager.default.contentsOfDirectory(atPath: vectorDir.path)) ?? []
        return files.filter { $0.hasSuffix(".json") }.sorted().map { f in
            (f, try! JSONValue.parseObject(Data(contentsOf: vectorDir.appendingPathComponent(f))))
        }
    }()

    private func vector(_ name: String) -> JSONObject { Self.vectors.first { $0.file == name }!.body }

    private func open(_ v: JSONObject) throws -> (header: JSONObject, plaintext: Data) {
        let key = try JWEDecryptionKey(jwk: v["recipient_private_jwk"]!.objectValue!)
        return try decryptJWE(v.string("jwe")!, keys: [key], policy: allPolicy)
    }

    /// Runs every vector; returns the algs and encs that had a valid vector decrypt.
    private func runVectors() -> (algs: Set<String>, encs: Set<String>) {
        var algs = Set<String>(), encs = Set<String>(), failures: [String] = []
        for (file, v) in Self.vectors {
            let valid = v.string("expect") == "decrypts" || v["expect_by_mode"] != nil
            do {
                let out = try open(v)
                if !valid { failures.append("\(file): a wrong-key vector decrypted"); continue }
                if String(data: out.plaintext, encoding: .utf8) != v.string("plaintext") { failures.append("\(file): wrong plaintext"); continue }
                algs.insert(v.string("alg")!)
                if let enc = v.string("enc") { encs.insert(enc) }
            } catch JOSEError.decryptionFailed {
                if valid { failures.append("\(file): valid vector refused") }
                else if JOSEError.decryptionFailed.description != "decryption operation failed" { failures.append("\(file): not the uniform error") }
            } catch {
                failures.append("\(file): \(valid ? "valid vector refused" : "a wrong-key vector failed with a non-uniform error"): \(error)")
            }
        }
        XCTAssertEqual(failures, [])
        return (algs, encs)
    }

    func testEveryJWEVectorDecryptsAndEveryWrongKeyTwinFailsUniformly() {
        XCTAssertGreaterThanOrEqual(Self.vectors.count, 132)
        _ = runVectors()
    }

    /// The guard: every alg and enc this library accepts has a passing iya-sts vector.
    func testEveryAcceptedAlgAndEncHasAPassingVector() {
        let (algs, encs) = runVectors()
        XCTAssertEqual(jweKeyManagementAlgorithms.filter { !algs.contains($0) }, [])
        XCTAssertEqual(jweContentEncryptionAlgorithms.filter { !encs.contains($0) }, [])
    }

    /// Each key loaded from a vector's private JWK makes exactly the vector's public key (seed expansion, hybrids included).
    func testPrivateKeysMakeThePublishedPublicKeys() throws {
        for (file, v) in Self.vectors where !file.contains("--wrong-key") {
            let pub = v["recipient_public_jwk"]!.objectValue!
            let key = try JWEDecryptionKey(jwk: v["recipient_private_jwk"]!.objectValue!)
            for m in ["pub", "x", "y", "n", "e", "crv", "kty", "alg", "kid"] {
                XCTAssertEqual(pub.string(m), key.publicJWK.string(m), "\(file) \(m)")
            }
            XCTAssertEqual(key.publicJWK.string("use"), "enc", file)
            XCTAssertTrue(key.publicJWK["priv"] == nil && key.publicJWK["d"] == nil, file)
        }
    }

    /// The ML-KEM KDF byte for byte: the KMAC256 input and output the vectors record.
    func testMLKEMKDFMatchesTheVectorIntermediates() {
        var checked = 0
        for (file, v) in Self.vectors where !file.contains("--wrong-key") {
            guard let i = v["intermediate"]?.objectValue, let ssHex = i.string("kem_shared_secret_hex") else { continue }
            let ss = Data(stride(from: 0, to: ssHex.count, by: 2).map { UInt8(ssHex.dropFirst($0).prefix(2), radix: 16)! })
            let alg = v.string("alg")!
            let id = alg.contains("+") ? alg : v.string("enc")!
            let out = mlkemKDF(ss, algorithmID: id, length: i["kmac_output_octets"]!.intValue!)
            XCTAssertEqual(out.map { String(format: "%02x", $0) }.joined(), i.string("derived_key_hex"), file)
            checked += 1
        }
        XCTAssertEqual(checked, 24)
    }

    func testCBCNeedsTheOptIn() throws {
        let v = vector("ML-KEM-768__A128CBC-HS256.json")
        let key = try JWEDecryptionKey(jwk: v["recipient_private_jwk"]!.objectValue!)
        let policy = JWEDecryptionOptions(keys: []).policy(alg: v.string("alg")!, enc: nil)
        XCTAssertThrowsError(try decryptJWE(v.string("jwe")!, keys: [key], policy: policy)) { e in
            guard case JOSEError.algNotAllowed = e else { return XCTFail("\(e)") }
        }
        let allowed = JWEDecryptionOptions(keys: [], allowCbc: true).policy(alg: v.string("alg")!, enc: nil)
        XCTAssertNoThrow(try decryptJWE(v.string("jwe")!, keys: [key], policy: allowed))
    }

    func testTheNestedIDTokenVerifiesWithItsSigner() throws {
        let v = vector("HPKE-10-KE__A256GCM--nested-id-token.json")
        let inner = String(data: try open(v).plaintext, encoding: .utf8)!
        let jws = try CompactJWS(inner)
        XCTAssertEqual(jws.alg, "ML-DSA-65")
        XCTAssertTrue(try VerificationKey(jwk: v["as_signing_jwk"]!.objectValue!).verify(alg: "ML-DSA-65", signature: jws.signature, input: jws.signingInput))
    }

    func testHeaderPolicy() throws {
        let v = vector("ML-KEM-768__A256GCM.json")
        let key = try JWEDecryptionKey(jwk: v["recipient_private_jwk"]!.objectValue!)
        let jwe = v.string("jwe")!
        let policy = JWEPolicy(algs: ["ML-KEM-768"], encs: ["A256GCM"])
        func expect(_ token: String, _ p: JWEPolicy, _ keys: [JWEDecryptionKey], _ check: (JOSEError) -> Bool, _ what: String) {
            do { _ = try decryptJWE(token, keys: keys, policy: p); XCTFail("\(what): decrypted") } catch let e as JOSEError {
                XCTAssertTrue(check(e), "\(what): \(e)")
            } catch { XCTFail("\(what): \(error)") }
        }
        // Another registered alg, or another registered enc: refused before any key is used.
        expect(jwe, JWEPolicy(algs: ["ML-KEM-1024"], encs: ["A256GCM"]), [key], { if case .algNotAllowed = $0 { return true }; return false }, "alg")
        expect(jwe, JWEPolicy(algs: ["ML-KEM-768"], encs: ["A128GCM"]), [key], { if case .algNotAllowed = $0 { return true }; return false }, "enc")
        var parts = jwe.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        let header = try JSONValue.parseObject(Base64URL.decode(parts[0])!)
        for (name, value) in [("zip", JSONValue.string("DEF")), ("crit", ["x"])] {
            var h = header
            h[name] = value
            parts[0] = Base64URL.encode(try JSONValue.object(h).jsonData())
            expect(parts.joined(separator: "."), policy, [key], { if case .notSupported = $0 { return true }; return false }, name)
        }
        // A tampered header fails like a wrong key: the header is the AAD.
        var h = header
        h["typ"] = "JOSE"
        parts[0] = Base64URL.encode(try JSONValue.object(h).jsonData())
        expect(parts.joined(separator: "."), policy, [key], { if case .decryptionFailed = $0 { return true }; return false }, "tampered")
        expect(jwe, policy, [], { if case .noMatchingKey = $0 { return true }; return false }, "no key")
    }

    /// Keys this library generates, for every alg (and every enc on a direct and a key-wrapping alg), round-tripped.
    func testGeneratedKeysForEveryAlgDecrypt() throws {
        let plaintext = Data("header.payload.signature".utf8)
        for alg in jweKeyManagementAlgorithms {
            let integrated = HPKESuite.of(alg)?.keyEncryption == false
            let encs: [String?] = integrated ? [nil]
                : ["ML-KEM-768", "ECDH-ES", "ML-KEM-768+A192KW", "ECDH-ES+A256KW", "HPKE-10-KE", "RSA-OAEP-256"].contains(alg) ? jweContentEncryptionAlgorithms : ["A256GCM"]
            let curves = alg.hasPrefix("ECDH-ES") ? ["P-256", "P-384", "P-521"] : ["P-256"]
            for curve in curves {
                let key = try JWEDecryptionKey.generate(alg: alg, curve: curve)
                // The key survives its private JWK.
                let again = try JWEDecryptionKey(jwk: key.privateJWK)
                XCTAssertEqual(key.publicJWK, again.publicJWK, alg)
                let other = try JWEDecryptionKey.generate(alg: alg, kid: key.kid, curve: curve)
                for enc in encs {
                    let jwe = try testEncryptJWE(plaintext, to: key.publicJWK, alg: alg, enc: enc)
                    do {
                        XCTAssertEqual(try decryptJWE(jwe, keys: [again], policy: allPolicy).plaintext, plaintext, "\(alg) \(enc ?? "-")")
                    } catch { XCTFail("\(alg) \(enc ?? "-") \(curve): \(error)") }
                    // Another key of the same alg: the uniform failure.
                    XCTAssertThrowsError(try decryptJWE(jwe, keys: [other], policy: allPolicy), "\(alg) \(enc ?? "-")") { e in
                        guard case JOSEError.decryptionFailed = e else { return XCTFail("\(alg): \(e)") }
                    }
                }
            }
        }
    }

    func testKeysAreBoundToTheirAlgAndRefuseBadInput() async throws {
        let k = try JWEDecryptionKey.generate(alg: "ML-KEM-768")
        XCTAssertTrue(k.canDecrypt("ML-KEM-768"))
        XCTAssertFalse(k.canDecrypt("ML-KEM-768+A192KW") || k.canDecrypt("HPKE-15"))
        let ec = try JWEDecryptionKey.generate(alg: "ECDH-ES")
        XCTAssertTrue(ec.canDecrypt("ECDH-ES+A128KW") && !ec.canDecrypt("HPKE-0"))
        XCTAssertNil(ec.publicJWK.string("alg"))
        XCTAssertEqual(k.publicJWK.string("alg"), "ML-KEM-768")
        await XCTAssertThrowsCode("invalid_argument") { try JWEDecryptionKey.generate(alg: "RSA1_5") }
        var sig = k.privateJWK
        sig["use"] = "sig"
        await XCTAssertThrowsCode("invalid_argument") { try JWEDecryptionKey(jwk: sig) }
        var mismatched = k.privateJWK
        mismatched["pub"] = try JWEDecryptionKey.generate(alg: "ML-KEM-768").publicJWK["pub"]
        await XCTAssertThrowsCode("invalid_argument") { try JWEDecryptionKey(jwk: mismatched) }
        // A 1024-bit RSA key is refused.
        let small = try _RSA.Encryption.PrivateKey(unsafeKeySize: .init(bitCount: 1024))
        let m = DER.rsaPrivateKey(small.derRepresentation)!
        var rsa: JSONObject = ["kty": "RSA"]
        for (i, name) in ["n", "e", "d", "p", "q", "dp", "dq", "qi"].enumerated() { rsa[name] = .string(Base64URL.encode(m[i])) }
        await XCTAssertThrowsCode("invalid_argument") { try JWEDecryptionKey(jwk: rsa) }
        // loadOrCreate keeps the key.
        let store = MemoryTokenStore()
        let first = try await JWEDecryptionKey.loadOrCreate(store: store, alg: "HPKE-10")
        let second = try await JWEDecryptionKey.loadOrCreate(store: store, alg: "HPKE-10")
        XCTAssertEqual(first.publicJWK, second.publicJWK)
    }

    // MARK: - Through the client

    private func encryptedClient(_ op: StubOP, _ key: JWEDecryptionKey, _ alg: String, _ enc: String?, userinfo: Bool = false) async throws -> OIDCClient {
        try await makeClient(op) {
            $0.encryption = JWEDecryptionOptions(keys: [key], idTokenEncryptedResponseAlg: alg, idTokenEncryptedResponseEnc: enc,
                                                 userinfoEncryptedResponseAlg: userinfo ? alg : nil, userinfoEncryptedResponseEnc: userinfo ? enc : nil)
        }
    }

    func testSignInWithEncryptedIDTokensAndUserInfo() async throws {
        for (alg, enc) in [("ML-KEM-768", "A256GCM"), ("HPKE-10", nil), ("HPKE-10-KE", "A256GCM"), ("ECDH-ES+A256KW", "A128GCM"), ("RSA-OAEP-256", nil)] as [(String, String?)] {
            let op = StubOP()
            let key = try JWEDecryptionKey.generate(alg: alg)
            let wire = enc ?? (HPKESuite.of(alg)?.keyEncryption == false ? nil : "A256GCM")
            let pub = key.publicJWK
            await op.configure {
                $0.encryptIDToken = { try testEncryptJWE(Data($0.utf8), to: pub, alg: alg, enc: wire, cty: "JWT") }
                $0.userinfoJWT = { try testEncryptJWE(Data($0.utf8), to: pub, alg: alg, enc: wire, cty: "JWT") }
            }
            let client = try await encryptedClient(op, key, alg, enc, userinfo: true)
            let ts = try await client.authorize(using: StubBrowser(op: op)).tokenSet
            // The token set keeps the signed ID token.
            XCTAssertEqual(ts.idToken?.split(separator: ".").count, 3, alg)
            XCTAssertEqual(ts.claims?.string("sub"), "user-1")
            let info = try await client.userinfo(ts)
            XCTAssertEqual(info.string("name"), "Alice Example")
            // A refresh with an encrypted ID token works the same way.
            let refreshed = try await client.refresh(ts)
            XCTAssertEqual(refreshed.idToken?.split(separator: ".").count, 3)
            XCTAssertTrue(client.securityFeatures.idToken.contains("encrypted \(alg)"))
        }
    }

    func testEncryptionDowngradesAndUnsignedContentAreRefused() async throws {
        let key = try JWEDecryptionKey.generate(alg: "HPKE-15")
        let pub = key.publicJWK
        // Registered for encryption, a plain signed ID token arrives.
        var op = StubOP()
        var client = try await encryptedClient(op, key, "HPKE-15", nil)
        await XCTAssertThrowsCode("invalid_id_token") { try await client.authorize(using: StubBrowser(op: op)) }
        // An encrypted ID token for a client that registered none.
        op = StubOP()
        await op.configure { $0.encryptIDToken = { try testEncryptJWE(Data($0.utf8), to: pub, alg: "HPKE-15", enc: nil) } }
        client = try await makeClient(op)
        await XCTAssertThrowsCode("invalid_id_token") { try await client.authorize(using: StubBrowser(op: op)) }
        // Encrypted, but the signed JWT inside is UTF-16, not UTF-8.
        op = StubOP()
        await op.configure { $0.encryptIDToken = { try testEncryptJWE($0.data(using: .utf16LittleEndian)!, to: pub, alg: "HPKE-15", enc: nil) } }
        client = try await encryptedClient(op, key, "HPKE-15", nil)
        await XCTAssertThrowsCode("invalid_id_token") { try await client.authorize(using: StubBrowser(op: op)) }
        // Encrypted, but the content is the bare claims (not a signed JWT).
        op = StubOP()
        await op.configure { $0.encryptIDToken = { try testEncryptJWE(try CompactJWS($0).payload, to: pub, alg: "HPKE-15", enc: nil) } }
        client = try await encryptedClient(op, key, "HPKE-15", nil)
        await XCTAssertThrowsCode("invalid_id_token") { try await client.authorize(using: StubBrowser(op: op)) }
        // Encrypted to another key: the uniform failure, as invalid_id_token.
        op = StubOP()
        let otherPub = try JWEDecryptionKey.generate(alg: "HPKE-15").publicJWK
        await op.configure { $0.encryptIDToken = { try testEncryptJWE(Data($0.utf8), to: otherPub, alg: "HPKE-15", enc: nil) } }
        client = try await encryptedClient(op, key, "HPKE-15", nil)
        do {
            _ = try await client.authorize(using: StubBrowser(op: op))
            XCTFail("decrypted with another key")
        } catch let e as OIDCError {
            XCTAssertEqual(e.code, "invalid_id_token")
            XCTAssertTrue(e.message.contains("decryption operation failed"), e.message)
        }
        // UserInfo registered for encryption answered in plain JSON.
        op = StubOP()
        await op.configure { $0.encryptIDToken = { try testEncryptJWE(Data($0.utf8), to: pub, alg: "HPKE-15", enc: nil) } }
        client = try await encryptedClient(op, key, "HPKE-15", nil, userinfo: true)
        let ts = try await client.authorize(using: StubBrowser(op: op)).tokenSet
        await XCTAssertThrowsCode("invalid_userinfo") { try await client.userinfo(ts) }
    }

    func testEncryptionSettingsAreChecked() async throws {
        let op = StubOP()
        let key = try JWEDecryptionKey.generate(alg: "ML-KEM-512")
        // No key for the alg; an unknown alg; CBC without the opt-in; an enc on integrated HPKE.
        await XCTAssertThrowsCode("invalid_argument") { try await self.encryptedClient(op, key, "ML-KEM-768", nil) }
        await XCTAssertThrowsCode("invalid_argument") { try await self.encryptedClient(op, key, "RSA1_5", nil) }
        await XCTAssertThrowsCode("invalid_argument") { try await self.encryptedClient(op, key, "ML-KEM-512", "A128CBC-HS256") }
        let hpke = try JWEDecryptionKey.generate(alg: "HPKE-14")
        await XCTAssertThrowsCode("invalid_argument") { try await self.encryptedClient(op, hpke, "HPKE-14", "A256GCM") }
        // The provider's advertised list, when it has one, must name the alg.
        await op.configure { $0.metadataOverrides = ["id_token_encryption_alg_values_supported": ["RSA-OAEP-256"]] }
        await XCTAssertThrowsCode("encryption_not_supported") { try await self.encryptedClient(op, key, "ML-KEM-512", nil) }
        await op.configure { $0.metadataOverrides = ["id_token_encryption_alg_values_supported": ["ML-KEM-512"]] }
        _ = try await encryptedClient(op, key, "ML-KEM-512", nil)
        // CBC with the opt-in.
        _ = try await makeClient(op) {
            $0.encryption = JWEDecryptionOptions(keys: [key], idTokenEncryptedResponseAlg: "ML-KEM-512", idTokenEncryptedResponseEnc: "A128CBC-HS256", allowCbc: true)
        }
    }

    func testRegistrationMetadataNamesTheKeysAndAlgs() throws {
        let k1 = try JWEDecryptionKey.generate(alg: "HPKE-10")
        let k2 = try JWEDecryptionKey.generate(alg: "RSA-OAEP-256")
        let m = JWEDecryptionOptions(keys: [k1, k2], idTokenEncryptedResponseAlg: "HPKE-10", userinfoEncryptedResponseAlg: "RSA-OAEP-256",
                                     userinfoEncryptedResponseEnc: "A256GCM").registrationMetadata()
        XCTAssertEqual(m.string("id_token_encrypted_response_alg"), "HPKE-10")
        XCTAssertNil(m["id_token_encrypted_response_enc"])
        XCTAssertEqual(m.string("userinfo_encrypted_response_enc"), "A256GCM")
        let keys = m["jwks"]!["keys"]!.arrayValue!.compactMap(\.objectValue)
        XCTAssertEqual(keys.map { $0.string("kid") }, [k1.kid, k2.kid])
        XCTAssertTrue(keys.allSatisfy { $0.string("use") == "enc" && $0["d"] == nil && $0["priv"] == nil && $0["p"] == nil })
    }
}

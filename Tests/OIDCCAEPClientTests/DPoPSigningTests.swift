// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// What the library signs: DPoP proofs with every algorithm in dpopAlgorithms, verified with the library's own verifier
// and by StubOP through sign-in; key loading from JWKs and what it refuses; the DPoP alg checks; Ed448 signing against
// RFC 8032 section 7.4.
//
// With OUTBOUND_ARTIFACTS_DIR set, every proof made here is written there in the iya-sts harness input format
// (sig-interop-vectors OUTBOUND_SPEC.md section 11), for tools/sts-verify.mjs to run iya-sts's own DPoP verifier over.

import Crypto
import Foundation
import XCTest
@testable import OIDCCAEPClient

/// A key store that creates only the algorithms it is given.
private struct LimitedKeyStore: DPoPKeyStore {
    let inner = MemoryKeyStore()
    let supportedAlgorithms: [String]
    func load(alg: String) async throws -> (any JWSSigner)? { await inner.load(alg: alg) }
    func create(alg: String) async throws -> any JWSSigner { try await inner.create(alg: alg) }
    func delete() async throws { await inner.delete() }
    var isExtractable: Bool { true }
}

final class DPoPSigningTests: XCTestCase {
    private let tokenURL = URL(string: "https://as.example.test/oauth2/token")!
    private let now = Date(timeIntervalSince1970: 1_797_033_600)

    /// Writes a harness input file when OUTBOUND_ARTIFACTS_DIR is set.
    private func artifact(_ name: String, _ body: JSONObject) throws {
        guard let dir = ProcessInfo.processInfo.environment["OUTBOUND_ARTIFACTS_DIR"], !dir.isEmpty else { return }
        let d = URL(fileURLWithPath: dir).appendingPathComponent("dpop")
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        try JSONValue.object(body).jsonData().write(to: d.appendingPathComponent("\(name).json"))
    }

    @discardableResult
    private func verifyProof(_ proof: String, _ alg: String) async throws -> JSONObject {
        let jws = try CompactJWS(proof)
        XCTAssertEqual(jws.header.string("typ"), "dpop+jwt")
        XCTAssertEqual(jws.alg, alg)
        let jwk = jws.header["jwk"]!.objectValue!
        XCTAssertTrue(["d", "p", "q", "dp", "dq", "qi", "k", "priv"].allSatisfy { jwk[$0] == nil }, "\(alg): private members in the proof's jwk")
        let verified = await verifyJWSSignature(jwk: jwk, alg: alg, signature: jws.signature, input: jws.signingInput)
        XCTAssertTrue(verified, "\(alg): proof does not verify")
        if jwk.string("kty") == "AKP" { XCTAssertEqual(jwk.string("alg"), alg) }
        return try JSONValue.parseObject(jws.payload)
    }

    /// Every offered algorithm signs a proof the library's own verifier accepts; each is written for the iya-sts harness.
    func testEveryDPoPAlgorithmSignsAVerifiableProof() async throws {
        XCTAssertEqual(signingAlgorithms, dpopAlgorithms)
        for alg in dpopAlgorithms {
            let key = try await DPoPKey.loadOrCreate(store: MemoryKeyStore(), alg: alg)
            XCTAssertEqual(key.alg, alg)
            let proof = try key.proof(method: "POST", url: tokenURL, now: now)
            let claims = try await verifyProof(proof, alg)
            XCTAssertEqual(claims.string("htm"), "POST")
            XCTAssertEqual(claims.string("htu"), tokenURL.absoluteString)
            XCTAssertEqual(jwkThumbprint(try CompactJWS(proof).header["jwk"]!.objectValue!), key.thumbprint)
            var body: JSONObject = ["kind": "dpop", "alg": .string(alg), "description": .string("DPoP proof made by swift-oidc-caep-native-app, \(alg)"),
                                    "now": JSONValue(nowSeconds(now)), "htm": "POST", "htu": .string(tokenURL.absoluteString), "proof": .string(proof)]
            // iya-sts in product mode accepts ES256K only where the realm lists it.
            if alg == "ES256K" { body["expect_by_mode"] = ["development": "accepted", "product": "refused"] } else { body["expect"] = "accepted" }
            try artifact(alg, body)
            if alg == "ML-DSA-65" || alg == "ES256" {
                let rs = URL(string: "https://as.example.test/oauth2/userinfo")!
                let withAth = try key.proof(method: "GET", url: rs, accessToken: "outbound-access-token-1", now: now)
                let athClaims = try await verifyProof(withAth, alg)
                XCTAssertEqual(athClaims.string("ath"), Base64URL.encode(sha256("outbound-access-token-1")))
                try artifact("\(alg)--with-ath", ["kind": "dpop", "alg": .string(alg), "now": JSONValue(nowSeconds(now)), "htm": "GET",
                                                  "htu": .string(rs.absoluteString), "access_token": "outbound-access-token-1",
                                                  "proof": .string(withAth), "expect": "accepted"])
            }
        }
    }

    /// Every algorithm signs in through StubOP, which checks each proof and its key binding.
    func testSignInWithEveryDPoPAlgorithm() async throws {
        for alg in dpopAlgorithms {
            let op = StubOP()
            await op.configure { $0.metadataOverrides = ["dpop_signing_alg_values_supported": .array(dpopAlgorithms.map { .string($0) })] }
            let client = try await makeClient(op, dpop: false) { $0.dpop = DPoPOptions(alg: alg) }
            XCTAssertEqual(client.dpopKey?.alg, alg)
            do {
                let ts = try await client.authorize(using: StubBrowser(op: op)).tokenSet
                XCTAssertTrue(ts.isDPoPBound, alg)
                let info = try await client.userinfo(ts)
                XCTAssertEqual(info.string("sub"), "user-1")
            } catch { XCTFail("\(alg): \(error)") }
        }
    }

    /// iya-sts refuses an Ed448 DPoP key (rcbj/iya-sts#2708), so the library refuses to make that proof.
    func testEd448IsRefusedForDPoPNamingTheIssue() async throws {
        do {
            _ = try DPoPKey(signer: try SoftwareSigner.generate(alg: "EdDSA", curve: "Ed448"))
            XCTFail("an Ed448 DPoP key was accepted")
        } catch let e as OIDCError {
            XCTAssertEqual(e.code, "dpop_not_supported")
            XCTAssertTrue(e.message.contains("iya-sts#2708"), e.message)
        }
        // EdDSA from a store is Ed25519.
        let ed = try await DPoPKey.loadOrCreate(store: MemoryKeyStore(), alg: "EdDSA")
        XCTAssertEqual(ed.publicJWK.string("crv"), "Ed25519")
        XCTAssertFalse(dpopAlgorithms.contains("Ed25519"))
    }

    func testTheDPoPAlgorithmIsCheckedAgainstTheKeyAndTheProvider() async throws {
        let op = StubOP() // advertises ES256 only
        await XCTAssertThrowsCode("dpop_not_supported") { try await makeClient(op, dpop: false) { $0.dpop = DPoPOptions(alg: "ML-DSA-65") } }
        let key = try DPoPKey(signer: try SoftwareSigner.generate(alg: "ES384"))
        await XCTAssertThrowsCode("invalid_argument") { try await makeClient(op, dpop: false) { $0.dpop = DPoPOptions(alg: "ES256", key: key) } }
        await XCTAssertThrowsCode("dpop_not_supported") { try await makeClient(op, dpop: false) { $0.dpop = DPoPOptions(key: key) } }
        let es384Only = LimitedKeyStore(supportedAlgorithms: ["ES384"])
        await op.configure { $0.metadataOverrides = ["dpop_signing_alg_values_supported": ["ES256", "ES384"]] }
        await XCTAssertThrowsCode("dpop_not_supported") { try await makeClient(op, dpop: false) { $0.dpop = DPoPOptions(keyStore: es384Only, alg: "ES256") } }
        let es384 = try await makeClient(op, dpop: false) { $0.dpop = DPoPOptions(keyStore: es384Only) }
        XCTAssertEqual(es384.dpopKey?.alg, "ES384")
        // No advertised list: the explicit alg is used as is.
        await op.configure { $0.metadataRemovals = ["dpop_signing_alg_values_supported"] }
        let slh = try await makeClient(op, dpop: false) { $0.dpop = DPoPOptions(alg: "SLH-DSA-SHA2-128s") }
        XCTAssertEqual(slh.dpopKey?.alg, "SLH-DSA-SHA2-128s")
    }

    /// Every algorithm's key survives its private JWK: same public key, and its signatures verify.
    func testPrivateJWKRoundTripForEveryAlgorithm() async throws {
        let input = Data("header.payload".utf8)
        for alg in signingAlgorithms {
            let signer = try SoftwareSigner.generate(alg: alg)
            let again = try SoftwareSigner(jwk: signer.privateJWK, alg: alg.hasPrefix("RS") || alg.hasPrefix("PS") ? alg : nil)
            XCTAssertEqual(signer.publicJWK, again.publicJWK, alg)
            XCTAssertEqual(again.alg, alg)
            let verified = await verifyJWSSignature(jwk: signer.publicJWK, alg: alg, signature: try again.sign(input), input: input)
            XCTAssertTrue(verified, alg)
        }
        // An Ed448 key signs EdDSA (outside DPoP).
        let ed448 = try SoftwareSigner.generate(alg: "EdDSA", curve: "Ed448")
        let ed448Verified = await verifyJWSSignature(jwk: ed448.publicJWK, alg: "EdDSA", signature: try ed448.sign(input), input: input)
        XCTAssertTrue(ed448Verified)
    }

    /// The ECDSA composites sign the -07 encoding (0x04 || x || y in pub, DER ECDSA half), and their -03 private key loads.
    func testCompositeKeysSignTheDraft07Encoding() throws {
        let input = Data("header.payload".utf8)
        for alg in ["ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384"] {
            let s = try SoftwareSigner.generate(alg: alg)
            let c = CompositeAlgorithm.named(alg)!
            let f = c.traditional == .p256 ? 32 : 48
            let pub = Base64URL.decode(s.publicJWK.string("pub")!)!
            let mlPub = mldsaPublicKeySize(c.mldsa)
            XCTAssertEqual(pub.count - mlPub, 2 * f + 1, alg)
            XCTAssertEqual(pub[pub.startIndex + mlPub], 0x04, alg)
            let sig = try s.sign(input)
            XCTAssertEqual(sig[sig.startIndex + mldsaSignatureSize(c.mldsa)], 0x30, "\(alg): the ECDSA half is not DER")
            // The -03 form: the ML-DSA seed and the bare scalar.
            let priv = Base64URL.decode(s.privateJWK.string("priv")!)!
            let d = DER.ecPrivateScalar(Data(priv.dropFirst(32)))!
            let from03 = try SoftwareSigner(jwk: ["kty": "AKP", "alg": .string(alg), "priv": .string(Base64URL.encode(priv.prefix(32) + DER.fixed(d, f)))])
            XCTAssertEqual(from03.publicJWK, s.publicJWK, alg)
        }
    }

    func testUnusableKeysAndMismatchedAlgsAreRefused() async throws {
        for crv in ["X25519", "X448"] {
            let jwk: JSONObject = ["kty": "OKP", "crv": .string(crv), "d": .string(Base64URL.encode(Data(repeating: 1, count: crv == "X448" ? 56 : 32)))]
            await XCTAssertThrowsCode("invalid_key") { try SoftwareSigner(jwk: jwk) }
        }
        let ec = try SoftwareSigner.generate(alg: "ES256")
        await XCTAssertThrowsCode("invalid_key") { try SoftwareSigner(jwk: ec.privateJWK, alg: "ES384") }
        await XCTAssertThrowsCode("invalid_key") { try SoftwareSigner(jwk: ec.privateJWK, alg: "PS256") }
        // A brainpool key is refused: the curve decides, never the size.
        var bp = ec.privateJWK
        bp["crv"] = "brainpoolP256r1"
        await XCTAssertThrowsCode("invalid_key") { try SoftwareSigner(jwk: bp) }
        let ml = try SoftwareSigner.generate(alg: "ML-DSA-44")
        var noAlg = ml.privateJWK
        noAlg["alg"] = nil
        await XCTAssertThrowsCode("invalid_key") { try SoftwareSigner(jwk: noAlg) }
        var otherPub = ml.privateJWK
        otherPub["pub"] = try SoftwareSigner.generate(alg: "ML-DSA-44").publicJWK["pub"]
        await XCTAssertThrowsCode("invalid_key") { try SoftwareSigner(jwk: otherPub) }
        await XCTAssertThrowsCode("invalid_key") { try SoftwareSigner(jwk: ml.privateJWK, alg: "ML-DSA-65") }
        await XCTAssertThrowsCode("invalid_argument") { try SoftwareSigner.generate(alg: "HS256") }
        // RSA keys made here are 3072 bits.
        let rsa = try SoftwareSigner.generate(alg: "PS256")
        XCTAssertEqual(Base64URL.decode(rsa.publicJWK.string("n")!)!.count, 384)
    }

    func testSoftwareKeyStoreKeepsTheKeyAcrossInstances() async throws {
        let tokens = MemoryTokenStore()
        let first = try await DPoPKey.loadOrCreate(store: SoftwareKeyStore(store: tokens), alg: "ML-DSA-65")
        let second = try await DPoPKey.loadOrCreate(store: SoftwareKeyStore(store: tokens), alg: "ML-DSA-65")
        XCTAssertEqual(first.thumbprint, second.thumbprint)
        // Asked for another algorithm, the store makes a new key in its place.
        let other = try await DPoPKey.loadOrCreate(store: SoftwareKeyStore(store: tokens), alg: "ES256")
        XCTAssertNotEqual(first.thumbprint, other.thumbprint)
        let gone = try await SoftwareKeyStore(store: tokens).load(alg: "ML-DSA-65")
        XCTAssertNil(gone)
        try await SoftwareKeyStore(store: tokens).delete()
        let deleted = try await SoftwareKeyStore(store: tokens).load(alg: "ES256")
        XCTAssertNil(deleted)
        XCTAssertTrue(SoftwareKeyStore(store: tokens).isExtractable)
        XCTAssertEqual(SoftwareKeyStore(store: tokens).supportedAlgorithms, dpopAlgorithms)
    }

    /// RFC 8032 section 7.4 "-----TEST 1" and "-----TEST 2" (blank and one-octet messages): the signer makes the RFC's
    /// public key and its exact (deterministic) signature.
    func testEd448SigningMatchesRFC8032() throws {
        func hex(_ s: String) -> Data {
            let h = s.filter(\.isHexDigit)
            return Data(stride(from: 0, to: h.count, by: 2).map { UInt8(h.dropFirst($0).prefix(2), radix: 16)! })
        }
        let secrets = [
            "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
            "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e",
        ]
        for (i, secret) in secrets.enumerated() {
            let v = rfc8032Ed448Vectors[i]
            XCTAssertEqual(ed448PublicKey(hex(secret)), hex(v.publicKey), v.name)
            XCTAssertEqual(try ed448Sign(privateKey: hex(secret), message: hex(v.message)), hex(v.signature), v.name)
        }
    }

    /// The guard: every algorithm offered for signing has a passing sign+verify test (the tests above iterate this list).
    func testEveryOfferedSigningAlgorithmIsVerifiable() async throws {
        let input = Data("guard".utf8)
        var failures: [String] = []
        for alg in signingAlgorithms {
            let s = try SoftwareSigner.generate(alg: alg)
            let ok = await verifyJWSSignature(jwk: s.publicJWK, alg: alg, signature: try s.sign(input), input: input)
            if !(asymmetricJWSAlgorithms.contains(alg) && ok) { failures.append(alg) }
        }
        XCTAssertEqual(failures, [], "offered for signing without a passing sign+verify")
    }
}

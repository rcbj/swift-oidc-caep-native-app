// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// A JWE encryptor for the tests only (the library decrypts and never encrypts): it encrypts to the public JWK of a key
// the library generated, so that every alg and enc can be round-tripped through keys this library makes, on top of the
// iya-sts vectors that cover keys iya-sts made. Written from the public RFCs and drafts.

import Crypto
import _CryptoExtras
import Foundation
@testable import OIDCCAEPClient

private func b(_ jwk: JSONObject, _ name: String) -> Data { Base64URL.decode(jwk.string(name)!)! }
private let cekSizes = ["A128GCM": 16, "A192GCM": 24, "A256GCM": 32, "A128CBC-HS256": 32, "A192CBC-HS384": 48, "A256CBC-HS512": 64]

private func bytes(_ s: SharedSecret) -> Data { s.withUnsafeBytes { Data($0) } }

/// Content encryption: (iv, ciphertext, tag).
private func encryptContent(_ enc: String, cek: Data, plaintext: Data, aad: Data) throws -> (Data, Data, Data) {
    if enc.hasSuffix("GCM") {
        let box = try AES.GCM.seal(plaintext, using: SymmetricKey(data: cek), authenticating: aad)
        return (Data(box.nonce), box.ciphertext, box.tag)
    }
    let half = cek.count / 2
    let iv = secureRandom(16)
    let ct = try AES._CBC.encrypt(plaintext, using: SymmetricKey(data: cek.suffix(half)), iv: try AES._CBC.IV(ivBytes: iv))
    let al = u32(0) + u32(aad.count * 8)
    let input = aad + iv + ct + al
    let key = SymmetricKey(data: cek.prefix(half))
    let mac: Data
    switch half {
    case 24: mac = Data(HMAC<SHA384>.authenticationCode(for: input, using: key))
    case 32: mac = Data(HMAC<SHA512>.authenticationCode(for: input, using: key))
    default: mac = Data(HMAC<SHA256>.authenticationCode(for: input, using: key))
    }
    return (iv, ct, Data(mac.prefix(half)))
}

/// An ephemeral ECDH on `crv` with the recipient point: (ephemeral public point, shared x).
private func ecdh(_ crv: String, _ point: Data) throws -> (Data, Data) {
    let eph = try ECDHKey.generate(crv: crv)
    return (eph.publicPoint, eph.agree(point: point)!)
}

/// Encap for the HPKE KEMs: (shared secret, enc).
private func encap(_ kem: HPKEKem, _ recipient: JSONObject) throws -> (Data, Data) {
    switch kem {
    case .p256, .p384, .p521:
        let crv = kem == .p256 ? "P-256" : kem == .p384 ? "P-384" : "P-521"
        let pkR = Data([4]) + b(recipient, "x") + b(recipient, "y")
        let (enc, dh) = try ecdh(crv, pkR)
        return (dhkemSharedSecret(kem, dh: dh, kemContext: enc + pkR), enc)
    case .x25519:
        let pkR = b(recipient, "x")
        let eph = Curve25519.KeyAgreement.PrivateKey()
        let dh = bytes(try eph.sharedSecretFromKeyAgreement(with: try Curve25519.KeyAgreement.PublicKey(rawRepresentation: pkR)))
        let enc = eph.publicKey.rawRepresentation
        return (dhkemSharedSecret(kem, dh: dh, kemContext: enc + pkR), enc)
    case .x448:
        let pkR = b(recipient, "x")
        let eph = secureRandom(56)
        let enc = x448PublicKey(eph)
        return (dhkemSharedSecret(kem, dh: x448(privateKey: eph, peer: pkR)!, kemContext: enc + pkR), enc)
    case .mlkem512, .mlkem768, .mlkem1024:
        let (ct, ss) = kem.mlkem!.encapsulate(publicKey: b(recipient, "pub"))!
        return (ss, ct)
    case .xwing:
        let pub = b(recipient, "pub")
        let (ctM, ssM) = MLKEM.mlkem768.encapsulate(publicKey: Data(pub.prefix(1184)))!
        let pkX = Data(pub.suffix(32))
        let eph = Curve25519.KeyAgreement.PrivateKey()
        let ctX = eph.publicKey.rawRepresentation
        let ssX = bytes(try eph.sharedSecretFromKeyAgreement(with: try Curve25519.KeyAgreement.PublicKey(rawRepresentation: pkX)))
        return (sha3_256(ssM + ssX + ctX + pkX + HybridKEM.xwingLabel), ctM + ctX)
    case .mlkem768P256, .mlkem1024P384:
        let set = HybridKEM.mlkem(kem)
        let pub = b(recipient, "pub")
        let (ctM, ssM) = set.encapsulate(publicKey: Data(pub.prefix(set.publicKeySize)))!
        let pkT = Data(pub.dropFirst(set.publicKeySize))
        let (ctT, ssT) = try ecdh(kem == .mlkem1024P384 ? "P-384" : "P-256", pkT)
        return (sha3_256(ssM + ssT + ctT + pkT + HybridKEM.label(kem)), ctM + ctT)
    }
}

/// HPKE base-mode single-shot Seal: (enc, ciphertext || tag).
private func hpkeSeal(_ alg: String, _ recipient: JSONObject, info: Data, aad: Data, pt: Data) throws -> (Data, Data) {
    let suite = HPKESuite.of(alg)!.suite
    let (ss, enc) = try encap(suite.kem, recipient)
    let (key, nonce) = hpkeKeySchedule(suite, sharedSecret: ss, info: info)
    if suite.aead == 3 {
        let box = try ChaChaPoly.seal(pt, using: SymmetricKey(data: key), nonce: try ChaChaPoly.Nonce(data: nonce), authenticating: aad)
        return (enc, box.ciphertext + box.tag)
    }
    let box = try AES.GCM.seal(pt, using: SymmetricKey(data: key), nonce: try AES.GCM.Nonce(data: nonce), authenticating: aad)
    return (enc, box.ciphertext + box.tag)
}

private func aesWrap(_ kek: Data, _ key: Data) throws -> Data { try AES.KeyWrap.wrap(SymmetricKey(data: key), using: SymmetricKey(data: kek)) }

/// Encrypts `plaintext` to `recipient` (a public JWK) as a compact JWE with `alg` and `enc` (nil for integrated HPKE).
func testEncryptJWE(_ plaintext: Data, to recipient: JSONObject, alg: String, enc: String?, cty: String? = nil) throws -> String {
    var header: JSONObject = ["alg": .string(alg), "typ": "JWT"]
    if let enc { header["enc"] = .string(enc) }
    if let kid = recipient.string("kid") { header["kid"] = .string(kid) }
    if let cty { header["cty"] = .string(cty) }
    func finish(_ h: JSONObject, _ encryptedKey: Data, _ cek: Data) throws -> String {
        let p = Base64URL.encode(try JSONValue.object(h).jsonData())
        let (iv, ct, tag) = try encryptContent(enc!, cek: cek, plaintext: plaintext, aad: Data(p.utf8))
        return [p, Base64URL.encode(encryptedKey), Base64URL.encode(iv), Base64URL.encode(ct), Base64URL.encode(tag)].joined(separator: ".")
    }
    if alg == "RSA-OAEP-256" {
        let pub = try _RSA.Encryption.PublicKey(n: b(recipient, "n"), e: b(recipient, "e"))
        let cek = secureRandom(cekSizes[enc!]!)
        return try finish(header, try pub.encrypt(cek, padding: .PKCS1_OAEP_SHA256), cek)
    }
    if alg.hasPrefix("ECDH-ES") {
        let crv = recipient.string("crv")!
        let (epk, z) = try ecdh(crv, Data([4]) + b(recipient, "x") + b(recipient, "y"))
        let size = (epk.count - 1) / 2
        header["epk"] = ["kty": "EC", "crv": .string(crv), "x": .string(Base64URL.encode(epk.dropFirst().prefix(size))), "y": .string(Base64URL.encode(epk.suffix(size)))]
        let kw = ["ECDH-ES+A128KW": 16, "ECDH-ES+A192KW": 24, "ECDH-ES+A256KW": 32][alg]
        guard let kw else { return try finish(header, Data(), concatKDF(z, keyLength: cekSizes[enc!]!, algorithmID: enc!, apu: Data(), apv: Data())) }
        let cek = secureRandom(cekSizes[enc!]!)
        return try finish(header, try aesWrap(concatKDF(z, keyLength: kw, algorithmID: alg, apu: Data(), apv: Data()), cek), cek)
    }
    if alg.hasPrefix("ML-KEM") {
        let set: MLKEM = alg.hasPrefix("ML-KEM-512") ? .mlkem512 : alg.hasPrefix("ML-KEM-768") ? .mlkem768 : .mlkem1024
        let (ct, ss) = set.encapsulate(publicKey: b(recipient, "pub"))!
        header["ek"] = .string(Base64URL.encode(ct))
        guard alg.contains("+") else { return try finish(header, Data(), mlkemKDF(ss, algorithmID: enc!, length: cekSizes[enc!]!)) }
        let kek = mlkemKDF(ss, algorithmID: alg, length: set == .mlkem512 ? 16 : set == .mlkem768 ? 24 : 32)
        let cek = secureRandom(cekSizes[enc!]!)
        return try finish(header, try aesWrap(kek, cek), cek)
    }
    if alg.hasSuffix("-KE") {
        let cek = secureRandom(cekSizes[enc!]!)
        let (encapsulated, sealed) = try hpkeSeal(alg, recipient, info: hpkeRecipientInfo(enc!), aad: Data(), pt: cek)
        header["ek"] = .string(Base64URL.encode(encapsulated))
        return try finish(header, sealed, cek)
    }
    let p = Base64URL.encode(try JSONValue.object(header).jsonData())
    let (encapsulated, ct) = try hpkeSeal(alg, recipient, info: Data(), aad: Data(p.utf8), pt: plaintext)
    return [p, Base64URL.encode(encapsulated), "", Base64URL.encode(ct), ""].joined(separator: ".")
}

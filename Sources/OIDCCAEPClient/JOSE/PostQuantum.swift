// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// JWS verification for the algorithms CryptoKit / swift-crypto do not offer on macOS 13 and Linux:
// ML-DSA (FIPS 204, RFC 9964), SLH-DSA (FIPS 205), the composite ML-DSA algorithms of
// draft-ietf-jose-pq-composite-sigs (-07, and the two -03 kept), Ed448 (RFC 8032, RFC 8037) and ES256K
// (RFC 8812). The primitives are the vendored C libraries of the COIDCCAEPCrypto target; the JOSE
// encodings (key and signature layouts, the composite message representative) are here.

import COIDCCAEPCrypto
import Crypto
import Foundation

/// The AKP (RFC 9964) algorithms: pure ML-DSA, SLH-DSA and composite ML-DSA.
let akpAlgorithms: Set<String> = [
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
    "ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
    "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448",
]

extension Data {
    /// The bytes as a C pointer and length (the pointer may be nil when empty).
    fileprivate func withBytes<R>(_ body: (UnsafePointer<UInt8>?, Int) -> R) -> R {
        withUnsafeBytes { body($0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
    }
}

/// ML-DSA public key and signature sizes (FIPS 204 table 2).
private func mldsaSizes(_ level: Int32) -> (pub: Int, sig: Int) {
    switch level {
    case 44: return (1312, 2420)
    case 65: return (1952, 3309)
    default: return (2592, 4627)
    }
}

/// Pure ML-DSA.Verify with context `ctx`.
func mldsaVerify(level: Int32, publicKey: Data, message: Data, signature: Data, context: Data = Data()) -> Bool {
    publicKey.withBytes { pk, pkLen in
        message.withBytes { m, mLen in
            signature.withBytes { s, sLen in
                context.withBytes { c, cLen in
                    oidccaep_mldsa_verify(level, pk, pkLen, m, mLen, s, sLen, c, cLen) == 1
                }
            }
        }
    }
}

/// Pure SLH-DSA-SHA2-128s / SLH-DSA-SHAKE-128s verification, empty context.
func slhdsa128sVerify(shake: Bool, publicKey: Data, message: Data, signature: Data) -> Bool {
    publicKey.withBytes { pk, pkLen in
        message.withBytes { m, mLen in
            signature.withBytes { s, sLen in
                oidccaep_slhdsa_128s_verify(shake ? 1 : 0, pk, pkLen, m, mLen, s, sLen, nil, 0) == 1
            }
        }
    }
}

/// PureEdDSA on Ed448, empty context (57-octet key, 114-octet signature).
func ed448Verify(publicKey: Data, message: Data, signature: Data) -> Bool {
    publicKey.withBytes { pk, pkLen in
        message.withBytes { m, mLen in
            signature.withBytes { s, sLen in oidccaep_ed448_verify(pk, pkLen, m, mLen, s, sLen) == 1 }
        }
    }
}

/// ES256K: ECDSA on secp256k1 with SHA-256; `publicKey` is x || y, `signature` r || s.
func es256kVerify(publicKey: Data, message: Data, signature: Data) -> Bool {
    let digest = Data(SHA256.hash(data: message))
    return publicKey.withBytes { pk, pkLen in
        digest.withBytes { d, _ in
            signature.withBytes { s, sLen in
                guard let d else { return false }
                return oidccaep_secp256k1_verify(pk, pkLen, d, s, sLen) == 1
            }
        }
    }
}

/// SHAKE256 with `length` octets of output.
func shake256(_ data: Data, length: Int) -> Data {
    var out = Data(count: length)
    out.withUnsafeMutableBytes { o in
        data.withBytes { m, mLen in oidccaep_shake256(o.bindMemory(to: UInt8.self).baseAddress, length, m, mLen) }
    }
    return out
}

// MARK: - Composite ML-DSA

/// One composite algorithm of draft-ietf-jose-pq-composite-sigs.
struct CompositeAlgorithm {
    enum Traditional { case p256, p384, ed25519, ed448 }
    let mldsa: Int32
    let traditional: Traditional
    let label: String
    let prehash: (Data) -> Data

    static func named(_ alg: String) -> CompositeAlgorithm? {
        let sha256: (Data) -> Data = { Data(SHA256.hash(data: $0)) }
        let sha512: (Data) -> Data = { Data(SHA512.hash(data: $0)) }
        switch alg {
        case "ML-DSA-44-ES256": return .init(mldsa: 44, traditional: .p256, label: "COMPSIG-MLDSA44-ECDSA-P256-SHA256", prehash: sha256)
        case "ML-DSA-65-ES256": return .init(mldsa: 65, traditional: .p256, label: "COMPSIG-MLDSA65-ECDSA-P256-SHA512", prehash: sha512)
        case "ML-DSA-65-ES384": return .init(mldsa: 65, traditional: .p384, label: "COMPSIG-MLDSA65-ECDSA-P384-SHA512", prehash: sha512)
        case "ML-DSA-87-ES384": return .init(mldsa: 87, traditional: .p384, label: "COMPSIG-MLDSA87-ECDSA-P384-SHA512", prehash: sha512)
        case "ML-DSA-44-Ed25519": return .init(mldsa: 44, traditional: .ed25519, label: "COMPSIG-MLDSA44-Ed25519-SHA512", prehash: sha512)
        case "ML-DSA-65-Ed25519": return .init(mldsa: 65, traditional: .ed25519, label: "COMPSIG-MLDSA65-Ed25519-SHA512", prehash: sha512)
        case "ML-DSA-87-Ed448": return .init(mldsa: 87, traditional: .ed448, label: "COMPSIG-MLDSA87-Ed448-SHAKE256", prehash: { shake256($0, length: 64) })
        default: return nil
        }
    }

    /// The ECDSA field size in octets, or nil for EdDSA.
    private var field: Int? {
        switch traditional {
        case .p256: return 32
        case .p384: return 48
        case .ed25519, .ed448: return nil
        }
    }

    /// Whether `length` is a valid traditional public key length: either form for ECDSA
    /// (-03 `x || y`, -07 `0x04 || x || y`), the RFC 8032 length for EdDSA.
    func isTraditionalKeyLength(_ length: Int) -> Bool {
        switch traditional {
        case .p256, .p384: return length == 2 * field! || length == 2 * field! + 1
        case .ed25519: return length == 32
        case .ed448: return length == 57
        }
    }

    /// Whether a JWK `pub` of `length` octets can be a key of this algorithm.
    func isPublicKeyLength(_ length: Int) -> Bool {
        let ml = mldsaSizes(mldsa).pub
        return length > ml && isTraditionalKeyLength(length - ml)
    }

    /// M' = Prefix || Label || len(ctx) = 0x00 || PH(M).
    func messageRepresentative(_ message: Data) -> Data {
        var m = Data("CompositeAlgorithmSignatures2025".utf8)
        m.append(Data(label.utf8))
        m.append(0)
        m.append(prehash(message))
        return m
    }

    /// Both halves must verify: the ML-DSA half over M' with the Label as its context, the traditional
    /// half over M'.
    func verify(publicKey: Data, message: Data, signature: Data) -> Bool {
        let sizes = mldsaSizes(mldsa)
        guard isPublicKeyLength(publicKey.count), signature.count > sizes.sig else { return false }
        let tradKey = Data(publicKey.dropFirst(sizes.pub)), tradSig = Data(signature.dropFirst(sizes.sig))
        switch traditional {
        case .p256, .p384: guard (8...(2 * field! + 8)).contains(tradSig.count) else { return false }
        case .ed25519: guard tradSig.count == 64 else { return false }
        case .ed448: guard tradSig.count == 114 else { return false }
        }
        let mPrime = messageRepresentative(message)
        guard mldsaVerify(level: mldsa, publicKey: Data(publicKey.prefix(sizes.pub)), message: mPrime,
                          signature: Data(signature.prefix(sizes.sig)), context: Data(label.utf8)) else { return false }
        return verifyTraditional(key: tradKey, signature: tradSig, message: mPrime)
    }

    private func verifyTraditional(key: Data, signature: Data, message: Data) -> Bool {
        switch traditional {
        case .p256:
            guard let k = try? (key.count == 65 ? P256.Signing.PublicKey(x963Representation: key) : P256.Signing.PublicKey(rawRepresentation: key)) else { return false }
            // A DER Ecdsa-Sig-Value (-07) first, then, for exactly 2 * field octets, r || s (-03).
            if let sig = try? P256.Signing.ECDSASignature(derRepresentation: signature), k.isValidSignature(sig, for: message) { return true }
            guard signature.count == 64, let raw = try? P256.Signing.ECDSASignature(rawRepresentation: signature) else { return false }
            return k.isValidSignature(raw, for: message)
        case .p384:
            guard let k = try? (key.count == 97 ? P384.Signing.PublicKey(x963Representation: key) : P384.Signing.PublicKey(rawRepresentation: key)) else { return false }
            if let sig = try? P384.Signing.ECDSASignature(derRepresentation: signature), k.isValidSignature(sig, for: message) { return true }
            guard signature.count == 96, let raw = try? P384.Signing.ECDSASignature(rawRepresentation: signature) else { return false }
            return k.isValidSignature(raw, for: message)
        case .ed25519:
            guard let k = try? Curve25519.Signing.PublicKey(rawRepresentation: key) else { return false }
            return k.isValidSignature(signature, for: message)
        case .ed448:
            return ed448Verify(publicKey: key, message: message, signature: signature)
        }
    }
}

/// Whether an AKP public key's length fits `alg` (RFC 9964 keys are bound to one algorithm).
func isAKPPublicKeyLength(_ length: Int, for alg: String) -> Bool {
    switch alg {
    case "ML-DSA-44": return length == 1312
    case "ML-DSA-65": return length == 1952
    case "ML-DSA-87": return length == 2592
    case "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s": return length == 32
    default: return CompositeAlgorithm.named(alg)?.isPublicKeyLength(length) ?? false
    }
}

/// Verifies an AKP-key JWS signature: pure ML-DSA and SLH-DSA with an empty context, or a composite.
func verifyAKP(alg: String, publicKey: Data, message: Data, signature: Data) -> Bool {
    switch alg {
    case "ML-DSA-44": return mldsaVerify(level: 44, publicKey: publicKey, message: message, signature: signature)
    case "ML-DSA-65": return mldsaVerify(level: 65, publicKey: publicKey, message: message, signature: signature)
    case "ML-DSA-87": return mldsaVerify(level: 87, publicKey: publicKey, message: message, signature: signature)
    case "SLH-DSA-SHA2-128s": return slhdsa128sVerify(shake: false, publicKey: publicKey, message: message, signature: signature)
    case "SLH-DSA-SHAKE-128s": return slhdsa128sVerify(shake: true, publicKey: publicKey, message: message, signature: signature)
    default: return CompositeAlgorithm.named(alg)?.verify(publicKey: publicKey, message: message, signature: signature) ?? false
    }
}

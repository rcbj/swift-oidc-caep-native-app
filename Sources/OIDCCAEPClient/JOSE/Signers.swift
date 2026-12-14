// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import Crypto
import _CryptoExtras
import Foundation

/// Every JWS algorithm this library can sign with (the DPoP proofs it makes), in preference order: every asymmetric
/// algorithm iya-sts accepts for a DPoP proof. `EdDSA` signs with Ed25519; an Ed448 key is refused for DPoP (see
/// ``DPoPKey``). The composites are signed in the -07 encoding (`0x04 || x || y`, DER ECDSA half) for the five -07
/// names; ML-DSA-65-Ed25519 and ML-DSA-87-Ed448 are -03 names.
public let signingAlgorithms: [String] = [
    "ES256", "ES384", "ES512", "EdDSA", "PS256", "PS384", "PS512", "RS256", "RS384", "RS512", "ES256K",
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
    "ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384", "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448",
]

private let rsaAlgorithms: Set<String> = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"]

private func unusable(_ message: String) -> OIDCError { OIDCError(kind: .general, message, code: "invalid_key") }

private func mldsaLevel(_ alg: String) -> Int32? {
    switch alg {
    case "ML-DSA-44": return 44
    case "ML-DSA-65": return 65
    case "ML-DSA-87": return 87
    default: return nil
    }
}

/// A signing key held in software, for every algorithm in ``signingAlgorithms``: RSA (2048 bits or more; 3072 when
/// generated), ECDSA on P-256/384/521 (CryptoKit) and secp256k1, EdDSA on Ed25519 (CryptoKit) and Ed448, ML-DSA,
/// SLH-DSA and the composite ML-DSA algorithms (the vendored C target).
///
/// The JWS algorithm comes from the key: the curve for EC and OKP keys, the `alg` of an AKP key. Only an RSA key
/// leaves a choice (RS256/384/512, PS256/384/512), made with the `alg` argument (default RS256). An `alg` that does not
/// fit the key is refused, and so is a key that cannot sign (X25519, X448, an RSA key under 2048 bits, another curve).
///
/// ``privateJWK`` is the key as a private JWK, for a store that keeps it (``SoftwareKeyStore``, ``KeychainKeyStore``).
/// Treat it as a secret.
public struct SoftwareSigner: JWSSigner {
    enum Key: @unchecked Sendable {
        case rsa(_RSA.Signing.PrivateKey)
        case p256(P256.Signing.PrivateKey), p384(P384.Signing.PrivateKey), p521(P521.Signing.PrivateKey)
        case secp256k1(Data)
        case ed25519(Curve25519.Signing.PrivateKey)
        case ed448(Data)
        case mldsa(level: Int32, seed: Data)
        case slhdsa(shake: Bool, privateKey: Data)
        indirect case composite(CompositeAlgorithm, seed: Data, traditional: Key)
    }

    let key: Key
    public let alg: String
    public let publicJWK: JSONObject
    /// The private key as a JWK (RFC 7517; RFC 9964's AKP `priv` for ML-DSA, SLH-DSA and the composites).
    public let privateJWK: JSONObject

    private init(alg: String, key: Key, publicJWK: JSONObject, privateMembers: JSONObject) {
        self.alg = alg
        self.key = key
        self.publicJWK = publicJWK
        self.privateJWK = publicJWK.merging(privateMembers) { _, new in new }
    }

    /// A new key for `alg` (any of ``signingAlgorithms``). RSA keys are 3072 bits; `EdDSA` makes an Ed25519 key, or an
    /// Ed448 key when `curve` is `Ed448`.
    public static func generate(alg: String, curve: String? = nil) throws -> SoftwareSigner {
        guard signingAlgorithms.contains(alg) else {
            throw OIDCError.usage("Unsupported signing algorithm \(alg) (supported: \(signingAlgorithms.joined(separator: ", ")))")
        }
        if rsaAlgorithms.contains(alg) { return try rsa(try _RSA.Signing.PrivateKey(keySize: .bits3072), alg: alg) }
        switch alg {
        case "ES256": return ec(.p256(P256.Signing.PrivateKey()))
        case "ES384": return ec(.p384(P384.Signing.PrivateKey()))
        case "ES512": return ec(.p521(P521.Signing.PrivateKey()))
        case "ES256K":
            while true {
                let d = secureRandom(32)
                if secp256k1PublicKey(d) != nil { return try fromKey(.secp256k1(d)) }
            }
        case "EdDSA":
            return try fromKey(curve == "Ed448" ? .ed448(secureRandom(57)) : .ed25519(Curve25519.Signing.PrivateKey()))
        case "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s":
            let shake = alg == "SLH-DSA-SHAKE-128s"
            guard let pair = slhdsa128sKeyPair(shake: shake, seed: secureRandom(48)) else { throw unusable("SLH-DSA key generation failed") }
            return try fromKey(.slhdsa(shake: shake, privateKey: pair.privateKey))
        default:
            if let level = mldsaLevel(alg) { return try fromKey(.mldsa(level: level, seed: secureRandom(32))) }
            let c = CompositeAlgorithm.named(alg)!
            let trad: Key
            switch c.traditional {
            case .p256: trad = .p256(P256.Signing.PrivateKey())
            case .p384: trad = .p384(P384.Signing.PrivateKey())
            case .ed25519: trad = .ed25519(Curve25519.Signing.PrivateKey())
            case .ed448: trad = .ed448(secureRandom(57))
            }
            return try fromKey(.composite(c, seed: secureRandom(32), traditional: trad), alg: alg)
        }
    }

    /// A key from a private JWK: RSA (`d` and the CRT members), EC (`d`; P-256/384/521, secp256k1), OKP Ed25519/Ed448
    /// (`d`), or AKP (`priv`: the 32-octet ML-DSA seed; SLH-DSA's 64-octet private key; for a composite the ML-DSA seed
    /// followed by the traditional private key, an RFC 5915 `ECPrivateKey` or the -03 bare scalar for ECDSA, the
    /// RFC 8032 key for EdDSA). `alg` must fit the key; for RSA it chooses the algorithm (default RS256).
    public init(jwk: JSONObject, alg: String? = nil) throws {
        func bytes(_ name: String) throws -> Data {
            guard let s = jwk.string(name), let d = Base64URL.decode(s), !d.isEmpty else { throw unusable("The private JWK has no valid \"\(name)\"") }
            return d
        }
        let chosen = alg ?? jwk.string("alg")
        let signer: SoftwareSigner
        switch jwk.string("kty") {
        case "RSA":
            let members = try ["n", "e", "d", "p", "q", "dp", "dq", "qi"].map(bytes)
            let key: _RSA.Signing.PrivateKey
            do { key = try _RSA.Signing.PrivateKey(derRepresentation: DER.rsaPrivateKey(members: members)) } catch {
                throw unusable("Unusable RSA key (RSA keys must be at least 2048 bits)")
            }
            signer = try SoftwareSigner.rsa(key, alg: chosen ?? "RS256")
        case "EC":
            let d = try bytes("d")
            do {
                switch jwk.string("crv") {
                case "P-256": signer = SoftwareSigner.ec(.p256(try P256.Signing.PrivateKey(rawRepresentation: DER.fixed(d, 32))))
                case "P-384": signer = SoftwareSigner.ec(.p384(try P384.Signing.PrivateKey(rawRepresentation: DER.fixed(d, 48))))
                case "P-521": signer = SoftwareSigner.ec(.p521(try P521.Signing.PrivateKey(rawRepresentation: DER.fixed(d, 66))))
                case "secp256k1":
                    guard d.count <= 32, secp256k1PublicKey(DER.fixed(d, 32)) != nil else { throw unusable("Invalid secp256k1 private key") }
                    signer = try SoftwareSigner.fromKey(.secp256k1(DER.fixed(d, 32)))
                default: throw unusable("EC curve \(jwk.string("crv") ?? "(none)") cannot sign (P-256, P-384, P-521 and secp256k1 can)")
                }
            } catch let e as OIDCError { throw e } catch { throw unusable("Invalid EC private key") }
        case "OKP":
            switch jwk.string("crv") {
            case "Ed25519":
                guard let k = try? Curve25519.Signing.PrivateKey(rawRepresentation: try bytes("d")) else { throw unusable("Invalid Ed25519 private key") }
                signer = try SoftwareSigner.fromKey(.ed25519(k))
            case "Ed448":
                let d = try bytes("d")
                guard d.count == 57 else { throw unusable("Invalid Ed448 private key") }
                signer = try SoftwareSigner.fromKey(.ed448(d))
            case "X25519", "X448": throw unusable("A \(jwk.string("crv")!) key is a key-agreement key: it cannot sign")
            default: throw unusable("OKP curve \(jwk.string("crv") ?? "(none)") cannot sign")
            }
        case "AKP":
            guard let akp = jwk.string("alg") else { throw unusable("An AKP key must name its algorithm (alg, RFC 9964)") }
            let priv = try bytes("priv")
            if let level = mldsaLevel(akp) {
                guard priv.count == 32 else { throw unusable("An ML-DSA private key is its 32-octet seed (RFC 9964)") }
                signer = try SoftwareSigner.fromKey(.mldsa(level: level, seed: priv))
            } else if akp == "SLH-DSA-SHA2-128s" || akp == "SLH-DSA-SHAKE-128s" {
                guard priv.count == 64 else { throw unusable("Invalid \(akp) private key") }
                signer = try SoftwareSigner.fromKey(.slhdsa(shake: akp == "SLH-DSA-SHAKE-128s", privateKey: priv))
            } else if let c = CompositeAlgorithm.named(akp) {
                guard priv.count > 32 else { throw unusable("Invalid \(akp) private key") }
                let tradPriv = Data(priv.dropFirst(32))
                let trad: Key
                switch c.traditional {
                case .p256, .p384:
                    let f = c.traditional == .p256 ? 32 : 48
                    // -07: an RFC 5915 ECPrivateKey; -03: the bare scalar.
                    guard let d = tradPriv.count == f ? tradPriv : DER.ecPrivateScalar(tradPriv), d.count <= f else { throw unusable("Invalid \(akp) ECDSA private key") }
                    do {
                        trad = c.traditional == .p256 ? .p256(try P256.Signing.PrivateKey(rawRepresentation: DER.fixed(d, 32)))
                            : .p384(try P384.Signing.PrivateKey(rawRepresentation: DER.fixed(d, 48)))
                    } catch { throw unusable("Invalid \(akp) ECDSA private key") }
                case .ed25519:
                    guard let k = try? Curve25519.Signing.PrivateKey(rawRepresentation: tradPriv) else { throw unusable("Invalid \(akp) Ed25519 private key") }
                    trad = .ed25519(k)
                case .ed448:
                    guard tradPriv.count == 57 else { throw unusable("Invalid \(akp) Ed448 private key") }
                    trad = .ed448(tradPriv)
                }
                signer = try SoftwareSigner.fromKey(.composite(c, seed: Data(priv.prefix(32)), traditional: trad), alg: akp)
            } else {
                throw unusable("AKP algorithm \(akp) cannot sign")
            }
            if let pub = jwk.string("pub"), pub != signer.publicJWK.string("pub") { throw unusable("The AKP key's pub does not match its priv") }
        default:
            throw unusable("Unsupported key type \(jwk.string("kty") ?? "(none)")")
        }
        if let chosen, chosen != signer.alg { throw unusable("The key signs \(signer.alg), not \(chosen)") }
        self = signer
    }

    // MARK: Construction

    private static func rsa(_ key: _RSA.Signing.PrivateKey, alg: String) throws -> SoftwareSigner {
        guard rsaAlgorithms.contains(alg) else { throw unusable("An RSA key signs RS256/384/512 or PS256/384/512, not \(alg)") }
        guard key.keySizeInBits >= 2048, let m = DER.rsaPrivateKey(key.derRepresentation) else { throw unusable("RSA keys must be at least 2048 bits") }
        let names = ["n", "e", "d", "p", "q", "dp", "dq", "qi"]
        let pub: JSONObject = ["kty": "RSA", "n": .string(Base64URL.encode(m[0])), "e": .string(Base64URL.encode(m[1]))]
        var priv: JSONObject = [:]
        for (i, name) in names.enumerated() where i >= 2 { priv[name] = .string(Base64URL.encode(m[i])) }
        return SoftwareSigner(alg: alg, key: .rsa(key), publicJWK: pub, privateMembers: priv)
    }

    private static func ec(_ key: Key) -> SoftwareSigner {
        let (alg, crv, pubRaw, d): (String, String, Data, Data)
        switch key {
        case .p256(let k): (alg, crv, pubRaw, d) = ("ES256", "P-256", k.publicKey.rawRepresentation, k.rawRepresentation)
        case .p384(let k): (alg, crv, pubRaw, d) = ("ES384", "P-384", k.publicKey.rawRepresentation, k.rawRepresentation)
        case .p521(let k): (alg, crv, pubRaw, d) = ("ES512", "P-521", k.publicKey.rawRepresentation, k.rawRepresentation)
        default: fatalError("not an EC key")
        }
        let half = pubRaw.count / 2
        let pub: JSONObject = ["kty": "EC", "crv": .string(crv), "x": .string(Base64URL.encode(pubRaw.prefix(half))), "y": .string(Base64URL.encode(pubRaw.suffix(half)))]
        return SoftwareSigner(alg: alg, key: key, publicJWK: pub, privateMembers: ["d": .string(Base64URL.encode(d))])
    }

    private static func fromKey(_ key: Key, alg compositeAlg: String? = nil) throws -> SoftwareSigner {
        switch key {
        case .p256, .p384, .p521:
            return ec(key)
        case .rsa:
            throw unusable("Unreachable")
        case .secp256k1(let d):
            guard let raw = secp256k1PublicKey(d) else { throw unusable("Invalid secp256k1 private key") }
            let pub: JSONObject = ["kty": "EC", "crv": "secp256k1", "x": .string(Base64URL.encode(raw.prefix(32))), "y": .string(Base64URL.encode(raw.suffix(32)))]
            return SoftwareSigner(alg: "ES256K", key: key, publicJWK: pub, privateMembers: ["d": .string(Base64URL.encode(d))])
        case .ed25519(let k):
            let pub: JSONObject = ["kty": "OKP", "crv": "Ed25519", "x": .string(Base64URL.encode(k.publicKey.rawRepresentation))]
            return SoftwareSigner(alg: "EdDSA", key: key, publicJWK: pub, privateMembers: ["d": .string(Base64URL.encode(k.rawRepresentation))])
        case .ed448(let d):
            guard let x = ed448PublicKey(d) else { throw unusable("Invalid Ed448 private key") }
            let pub: JSONObject = ["kty": "OKP", "crv": "Ed448", "x": .string(Base64URL.encode(x))]
            return SoftwareSigner(alg: "EdDSA", key: key, publicJWK: pub, privateMembers: ["d": .string(Base64URL.encode(d))])
        case .mldsa(let level, let seed):
            guard let pk = mldsaPublicKey(level: level, seed: seed) else { throw unusable("An ML-DSA private key is its 32-octet seed (RFC 9964)") }
            let alg = "ML-DSA-\(level)"
            return SoftwareSigner(alg: alg, key: key, publicJWK: ["kty": "AKP", "alg": .string(alg), "pub": .string(Base64URL.encode(pk))],
                                  privateMembers: ["priv": .string(Base64URL.encode(seed))])
        case .slhdsa(let shake, let sk):
            // FIPS 205: SK = SK.seed || SK.prf || PK.seed || PK.root, PK = PK.seed || PK.root.
            let alg = shake ? "SLH-DSA-SHAKE-128s" : "SLH-DSA-SHA2-128s"
            return SoftwareSigner(alg: alg, key: key, publicJWK: ["kty": "AKP", "alg": .string(alg), "pub": .string(Base64URL.encode(sk.suffix(32)))],
                                  privateMembers: ["priv": .string(Base64URL.encode(sk))])
        case .composite(let c, let seed, let trad):
            guard let mlPub = mldsaPublicKey(level: c.mldsa, seed: seed) else { throw unusable("Invalid composite ML-DSA seed") }
            let tradPub: Data, tradPriv: Data
            switch trad {
            case .p256(let k): (tradPub, tradPriv) = (k.publicKey.x963Representation, DER.ecPrivateKey(k.rawRepresentation, curveOID: DER.secp256r1OID))
            case .p384(let k): (tradPub, tradPriv) = (k.publicKey.x963Representation, DER.ecPrivateKey(k.rawRepresentation, curveOID: DER.secp384r1OID))
            case .ed25519(let k): (tradPub, tradPriv) = (k.publicKey.rawRepresentation, k.rawRepresentation)
            case .ed448(let d):
                guard let x = ed448PublicKey(d) else { throw unusable("Invalid Ed448 private key") }
                (tradPub, tradPriv) = (x, d)
            default: throw unusable("Invalid composite key")
            }
            let alg = compositeAlg!
            return SoftwareSigner(alg: alg, key: key, publicJWK: ["kty": "AKP", "alg": .string(alg), "pub": .string(Base64URL.encode(mlPub + tradPub))],
                                  privateMembers: ["priv": .string(Base64URL.encode(seed + tradPriv))])
        }
    }

    // MARK: Signing

    public func sign(_ data: Data) throws -> Data {
        switch key {
        case .rsa(let k):
            let padding: _RSA.Signing.Padding = alg.hasPrefix("PS") ? .PSS : .insecurePKCS1v1_5
            switch alg.suffix(3) {
            case "384": return try k.signature(for: SHA384.hash(data: data), padding: padding).rawRepresentation
            case "512": return try k.signature(for: SHA512.hash(data: data), padding: padding).rawRepresentation
            default: return try k.signature(for: SHA256.hash(data: data), padding: padding).rawRepresentation
            }
        case .composite(let c, let seed, let trad):
            let m = c.messageRepresentative(data)
            let mlSig = try mldsaSign(level: c.mldsa, seed: seed, message: m, context: Data(c.label.utf8))
            let tradSig: Data
            switch trad {
            case .p256(let k): tradSig = try k.signature(for: SHA256.hash(data: m)).derRepresentation
            case .p384(let k): tradSig = try k.signature(for: SHA384.hash(data: m)).derRepresentation
            default: tradSig = try SoftwareSigner.signRaw(trad, m)
            }
            return mlSig + tradSig
        default:
            return try SoftwareSigner.signRaw(key, data)
        }
    }

    private static func signRaw(_ key: Key, _ data: Data) throws -> Data {
        switch key {
        case .p256(let k): return try k.signature(for: SHA256.hash(data: data)).rawRepresentation
        case .p384(let k): return try k.signature(for: SHA384.hash(data: data)).rawRepresentation
        case .p521(let k): return try k.signature(for: SHA512.hash(data: data)).rawRepresentation
        case .secp256k1(let d): return try es256kSign(privateKey: d, message: data)
        case .ed25519(let k): return try k.signature(for: data)
        case .ed448(let d): return try ed448Sign(privateKey: d, message: data)
        case .mldsa(let level, let seed): return try mldsaSign(level: level, seed: seed, message: data)
        case .slhdsa(let shake, let sk): return try slhdsa128sSign(shake: shake, privateKey: sk, message: data)
        case .rsa, .composite: throw unusable("Unreachable")
        }
    }
}

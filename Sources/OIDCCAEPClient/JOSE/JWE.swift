// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// JWE decryption (RFC 7516) of what iya-sts encrypts to a client: ID Tokens and UserInfo responses (OpenID Connect
// Core section 10.2). RFC 7518 for RSA-OAEP-256 and ECDH-ES; draft-ietf-jose-pqc-kem-05 as iya-sts reads it for ML-KEM
// (KMAC256 KDF, `ek` header, 64-octet d || z seed); draft-ietf-jose-hpke-encrypt-22 for HPKE, with RFC 9180 for the
// classical suites and the one-stage SHAKE256 key schedule of draft-ietf-hpke-hpke / draft-ietf-hpke-pq for the
// post-quantum ones, X-Wing and the ML-KEM/ECDH hybrids of draft-irtf-cfrg-concrete-hybrid-kems included.
//
// CryptoKit / swift-crypto: RSA-OAEP, ECDH on P-256/384/521, X25519, HMAC, AES-GCM, AES-CBC, AES Key Wrap,
// ChaCha20-Poly1305. The vendored C target: ML-KEM, X448, SHAKE256, SHA3-256, KMAC256. RFC 9180's base mode is
// implemented here over those (CryptoKit's own HPKE needs macOS 14 and has no X448).

import Crypto
import _CryptoExtras
import Foundation

/// Every JWE `alg` this library can decrypt. RSA1_5 and RSA-OAEP (SHA-1) are refused.
public let jweKeyManagementAlgorithms: [String] = [
    "RSA-OAEP-256", "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW",
    "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-KEM-512+A128KW", "ML-KEM-768+A192KW", "ML-KEM-1024+A256KW",
] + (0...16).map { "HPKE-\($0)" } + (0...16).filter { $0 != 4 && $0 != 6 }.map { "HPKE-\($0)-KE" }

/// Every JWE `enc` this library can decrypt. The three AES-CBC-HMAC ones only with
/// ``JWEDecryptionOptions/allowCbc`` (the counterpart of iya-sts's `crypto.allowCbcJwe`).
public let jweContentEncryptionAlgorithms: [String] = ["A128GCM", "A192GCM", "A256GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512"]

private let gcmEncs: [String: Int] = ["A128GCM": 16, "A192GCM": 24, "A256GCM": 32]
private let cbcEncs: [String: Int] = ["A128CBC-HS256": 32, "A192CBC-HS384": 48, "A256CBC-HS512": 64]

/// The CEK length of an `enc`, in octets.
private func cekLength(_ enc: String) -> Int? { gcmEncs[enc] ?? cbcEncs[enc] }

/// The direct ML-KEM JWE algs and their KEM; the +AxxxKW ones with their KEK length.
private let mlkemAlgs: [String: (MLKEM, Int)] = [
    "ML-KEM-512": (.mlkem512, 0), "ML-KEM-768": (.mlkem768, 0), "ML-KEM-1024": (.mlkem1024, 0),
    "ML-KEM-512+A128KW": (.mlkem512, 16), "ML-KEM-768+A192KW": (.mlkem768, 24), "ML-KEM-1024+A256KW": (.mlkem1024, 32),
]

private let ecdhAlgs: [String: Int] = ["ECDH-ES": 0, "ECDH-ES+A128KW": 16, "ECDH-ES+A192KW": 24, "ECDH-ES+A256KW": 32]

/// The one error every cryptographic failure of a decryption becomes, so that no failure is told from another.
private let decryptionFailed = JOSEError.decryptionFailed

// MARK: - Suites

/// The KEMs of the HPKE suites.
enum HPKEKem: Int, Sendable {
    case p256 = 0x0010, p384 = 0x0011, p521 = 0x0012, x25519 = 0x0020, x448 = 0x0021
    case mlkem768P256 = 0x0050, xwing = 0x647a, mlkem1024P384 = 0x0051
    case mlkem512 = 0x0040, mlkem768 = 0x0041, mlkem1024 = 0x0042

    var encSize: Int {
        switch self {
        case .p256: return 65
        case .p384: return 97
        case .p521: return 133
        case .x25519: return 32
        case .x448: return 56
        case .mlkem768P256: return 1153
        case .xwing: return 1120
        case .mlkem1024P384: return 1665
        case .mlkem512: return 768
        case .mlkem768: return 1088
        case .mlkem1024: return 1568
        }
    }

    var isPostQuantum: Bool { rawValue >= 0x0040 }

    /// The pure ML-KEM parameter set of HPKE-14/15/16.
    var mlkem: MLKEM? {
        switch self {
        case .mlkem512: return .mlkem512
        case .mlkem768: return .mlkem768
        case .mlkem1024: return .mlkem1024
        default: return nil
        }
    }

    /// DHKEM (RFC 9180 section 4.1): its KDF (1 SHA-256, 2 SHA-384, 3 SHA-512).
    var dhkemKDF: Int {
        switch self {
        case .p384: return 2
        case .p521, .x448: return 3
        default: return 1
        }
    }
}

/// An HPKE suite of draft-ietf-jose-hpke-encrypt-22 (and the hybrids of draft-reddy-cose-jose-pqc-hybrid-hpke).
struct HPKESuite: Sendable {
    let number: Int
    let kem: HPKEKem
    let kdf: Int
    let aead: Int

    /// The AEAD key length Nk.
    var nk: Int { aead == 1 ? 16 : 32 }

    private static let shake256 = 0x0011
    private static let table: [HPKESuite] = [
        .init(number: 0, kem: .p256, kdf: 1, aead: 1), .init(number: 1, kem: .p384, kdf: 2, aead: 2), .init(number: 2, kem: .p521, kdf: 3, aead: 2),
        .init(number: 3, kem: .x25519, kdf: 1, aead: 1), .init(number: 4, kem: .x25519, kdf: 1, aead: 3), .init(number: 5, kem: .x448, kdf: 3, aead: 2),
        .init(number: 6, kem: .x448, kdf: 3, aead: 3), .init(number: 7, kem: .p256, kdf: 1, aead: 2),
        .init(number: 8, kem: .mlkem768P256, kdf: shake256, aead: 2), .init(number: 9, kem: .mlkem768P256, kdf: shake256, aead: 3),
        .init(number: 10, kem: .xwing, kdf: shake256, aead: 2), .init(number: 11, kem: .xwing, kdf: shake256, aead: 3),
        .init(number: 12, kem: .mlkem1024P384, kdf: shake256, aead: 2), .init(number: 13, kem: .mlkem1024P384, kdf: shake256, aead: 3),
        .init(number: 14, kem: .mlkem512, kdf: shake256, aead: 1), .init(number: 15, kem: .mlkem768, kdf: shake256, aead: 2),
        .init(number: 16, kem: .mlkem1024, kdf: shake256, aead: 2),
    ]

    /// The suite of an `HPKE-n` or `HPKE-n-KE` alg, and whether it is the key-encryption form.
    static func of(_ alg: String) -> (suite: HPKESuite, keyEncryption: Bool)? {
        guard alg.hasPrefix("HPKE-") else { return nil }
        var rest = alg.dropFirst(5)
        let ke = rest.hasSuffix("-KE")
        if ke { rest = rest.dropLast(3) }
        guard !rest.isEmpty, rest.allSatisfy(\.isASCII), rest.allSatisfy(\.isNumber), let n = Int(rest), String(n) == rest else { return nil }
        if ke, n == 4 || n == 6 { return nil }
        return table.first { $0.number == n }.map { ($0, ke) }
    }
}

// MARK: - EC helpers

/// An ECDH private key on P-256, P-384 or P-521.
enum ECDHKey: @unchecked Sendable {
    case p256(P256.KeyAgreement.PrivateKey), p384(P384.KeyAgreement.PrivateKey), p521(P521.KeyAgreement.PrivateKey)

    static func make(crv: String, d: Data) throws -> ECDHKey {
        switch crv {
        case "P-256": return .p256(try P256.KeyAgreement.PrivateKey(rawRepresentation: DER.fixed(d, 32)))
        case "P-384": return .p384(try P384.KeyAgreement.PrivateKey(rawRepresentation: DER.fixed(d, 48)))
        case "P-521": return .p521(try P521.KeyAgreement.PrivateKey(rawRepresentation: DER.fixed(d, 66)))
        default: throw OIDCError.usage("Unsupported EC curve \(crv) for decryption (P-256, P-384, P-521)")
        }
    }

    static func generate(crv: String) throws -> ECDHKey {
        switch crv {
        case "P-256": return .p256(P256.KeyAgreement.PrivateKey())
        case "P-384": return .p384(P384.KeyAgreement.PrivateKey())
        case "P-521": return .p521(P521.KeyAgreement.PrivateKey())
        default: throw OIDCError.usage("Unsupported EC curve \(crv) (P-256, P-384, P-521)")
        }
    }

    var crv: String {
        switch self {
        case .p256: return "P-256"
        case .p384: return "P-384"
        case .p521: return "P-521"
        }
    }

    var size: Int {
        switch self {
        case .p256: return 32
        case .p384: return 48
        case .p521: return 66
        }
    }

    var d: Data {
        switch self {
        case .p256(let k): return k.rawRepresentation
        case .p384(let k): return k.rawRepresentation
        case .p521(let k): return k.rawRepresentation
        }
    }

    /// The public key as 0x04 || x || y.
    var publicPoint: Data {
        switch self {
        case .p256(let k): return k.publicKey.x963Representation
        case .p384(let k): return k.publicKey.x963Representation
        case .p521(let k): return k.publicKey.x963Representation
        }
    }

    /// The ECDH x coordinate with the uncompressed point `point`; nil when the point is not on the curve.
    func agree(point: Data) -> Data? {
        func bytes(_ s: SharedSecret) -> Data { s.withUnsafeBytes { Data($0) } }
        switch self {
        case .p256(let k):
            guard let p = try? P256.KeyAgreement.PublicKey(x963Representation: point), let s = try? k.sharedSecretFromKeyAgreement(with: p) else { return nil }
            return bytes(s)
        case .p384(let k):
            guard let p = try? P384.KeyAgreement.PublicKey(x963Representation: point), let s = try? k.sharedSecretFromKeyAgreement(with: p) else { return nil }
            return bytes(s)
        case .p521(let k):
            guard let p = try? P521.KeyAgreement.PublicKey(x963Representation: point), let s = try? k.sharedSecretFromKeyAgreement(with: p) else { return nil }
            return bytes(s)
        }
    }
}

// MARK: - Keys

/// A key this client decrypts JWEs with: the private key stays here, its public half (``publicJWK``, `use: enc`, with
/// a `kid`) is registered with the provider (`jwks` in the client's registration, or a `jwks_uri`).
///
/// One key per algorithm family, as iya-sts encrypts to the first registered key that fits (the `kid` does not
/// choose it):
/// - `RSA-OAEP-256`: an RSA key (3072 bits when generated; at least 2048).
/// - `ECDH-ES` and its three `+AxxxKW` forms: one EC key (P-256 by default; P-384 or P-521), no `alg`.
/// - an ML-KEM alg, or an `HPKE-n`/`HPKE-n-KE` alg: a key bound to exactly that alg (`alg` in the JWK). An AKP key
///   for ML-KEM and HPKE-8 to HPKE-16; an EC or OKP key on the suite's curve for HPKE-0 to HPKE-7.
///
/// ``privateJWK`` holds the private key (treat it as a secret); ``loadOrCreate(store:alg:name:)`` keeps it in a
/// ``TokenStore`` (the Keychain with ``KeychainTokenStore``).
public struct JWEDecryptionKey: Sendable {
    enum Material: @unchecked Sendable {
        case rsa(_RSA.Encryption.PrivateKey)
        case ec(ECDHKey)
        case x25519(Curve25519.KeyAgreement.PrivateKey)
        case x448(Data)
        case kem(MLKEM, privateKey: Data)
        case hybrid(HPKEKem, seed: Data, publicKey: Data)
    }

    /// The alg the key is bound to, or nil for an RSA key (RSA-OAEP-256) and an ECDH-ES key (all four ECDH-ES algs).
    public let alg: String?
    public let kid: String
    /// The public JWK to register: `use: "enc"`, the `kid`, and the `alg` for a key bound to one.
    public let publicJWK: JSONObject
    /// The private JWK. A secret: store it only encrypted.
    public let privateJWK: JSONObject
    let material: Material

    /// Whether this key decrypts a JWE with `jweAlg`.
    public func canDecrypt(_ jweAlg: String) -> Bool {
        if let alg { return alg == jweAlg }
        switch material {
        case .rsa: return jweAlg == "RSA-OAEP-256"
        case .ec: return ecdhAlgs[jweAlg] != nil
        default: return false
        }
    }

    /// A new key for `alg` (any of ``jweKeyManagementAlgorithms``). An ECDH-ES key is on `curve` (P-256 by default)
    /// and serves all four ECDH-ES algs. `kid` defaults to the key's RFC 7638 thumbprint.
    public static func generate(alg: String, kid: String? = nil, curve: String = "P-256") throws -> JWEDecryptionKey {
        guard jweKeyManagementAlgorithms.contains(alg) else {
            throw OIDCError.usage("Unsupported JWE alg \(alg) (supported: \(jweKeyManagementAlgorithms.joined(separator: ", ")))")
        }
        func b(_ d: Data) -> JSONValue { .string(Base64URL.encode(d)) }
        var jwk: JSONObject
        if alg == "RSA-OAEP-256" {
            let key = try _RSA.Encryption.PrivateKey(keySize: .bits3072)
            guard let m = DER.rsaPrivateKey(key.derRepresentation) else { throw OIDCError.usage("RSA key generation failed") }
            jwk = ["kty": "RSA"]
            for (i, name) in ["n", "e", "d", "p", "q", "dp", "dq", "qi"].enumerated() { jwk[name] = b(m[i]) }
        } else if ecdhAlgs[alg] != nil {
            let k = try ECDHKey.generate(crv: curve)
            jwk = ["kty": "EC", "crv": .string(curve), "d": b(k.d)]
        } else if mlkemAlgs[alg] != nil {
            jwk = ["kty": "AKP", "alg": .string(alg), "priv": b(secureRandom(64))]
        } else {
            let suite = HPKESuite.of(alg)!.suite
            switch suite.kem {
            case .p256: jwk = ["kty": "EC", "crv": "P-256", "alg": .string(alg), "d": b(try ECDHKey.generate(crv: "P-256").d)]
            case .p384: jwk = ["kty": "EC", "crv": "P-384", "alg": .string(alg), "d": b(try ECDHKey.generate(crv: "P-384").d)]
            case .p521: jwk = ["kty": "EC", "crv": "P-521", "alg": .string(alg), "d": b(try ECDHKey.generate(crv: "P-521").d)]
            case .x25519: jwk = ["kty": "OKP", "crv": "X25519", "alg": .string(alg), "d": b(Curve25519.KeyAgreement.PrivateKey().rawRepresentation)]
            case .x448: jwk = ["kty": "OKP", "crv": "X448", "alg": .string(alg), "d": b(secureRandom(56))]
            case .mlkem512, .mlkem768, .mlkem1024: jwk = ["kty": "AKP", "alg": .string(alg), "priv": b(secureRandom(64))]
            case .xwing, .mlkem768P256, .mlkem1024P384: jwk = ["kty": "AKP", "alg": .string(alg), "priv": b(secureRandom(32))]
            }
        }
        if let kid { jwk["kid"] = .string(kid) }
        return try JWEDecryptionKey(jwk: jwk)
    }

    /// A key from a private JWK: RSA, EC (`d`; P-256/384/521), OKP X25519/X448 (`d`), or AKP (`alg` an ML-KEM or HPKE
    /// alg; `priv` the 64-octet ML-KEM seed `d || z`, or the 32-octet seed of an X-Wing or ML-KEM/ECDH hybrid key).
    /// The public members, when present, must match the private key.
    public init(jwk: JSONObject) throws {
        func bytes(_ name: String) throws -> Data {
            guard let s = jwk.string(name), let d = Base64URL.decode(s), !d.isEmpty else { throw OIDCError.usage("The private JWK has no valid \"\(name)\"") }
            return d
        }
        if let use = jwk.string("use"), use != "enc" { throw OIDCError.usage("A decryption key's use must be \"enc\", not \"\(use)\"") }
        let alg = jwk.string("alg")
        if let alg, !jweKeyManagementAlgorithms.contains(alg) { throw OIDCError.usage("Unsupported JWE alg \(alg)") }
        let material: Material
        var pub: JSONObject
        switch jwk.string("kty") {
        case "RSA":
            if let alg, alg != "RSA-OAEP-256" { throw OIDCError.usage("An RSA key decrypts RSA-OAEP-256, not \(alg)") }
            let members = try ["n", "e", "d", "p", "q", "dp", "dq", "qi"].map(bytes)
            let key: _RSA.Encryption.PrivateKey
            do { key = try _RSA.Encryption.PrivateKey(derRepresentation: DER.rsaPrivateKey(members: members)) } catch {
                throw OIDCError.usage("Unusable RSA key (RSA keys must be at least 2048 bits)")
            }
            guard key.keySizeInBits >= 2048 else { throw OIDCError.usage("RSA keys must be at least 2048 bits") }
            material = .rsa(key)
            pub = ["kty": "RSA", "n": .string(Base64URL.encode(DER.unsigned(members[0]))), "e": .string(Base64URL.encode(DER.unsigned(members[1])))]
        case "EC":
            let crv = jwk.string("crv") ?? ""
            if let alg {
                let kem = HPKESuite.of(alg)?.suite.kem
                let fits = ecdhAlgs[alg] != nil || (crv == "P-256" && kem == .p256) || (crv == "P-384" && kem == .p384) || (crv == "P-521" && kem == .p521)
                guard fits else { throw OIDCError.usage("An EC \(crv) key does not decrypt \(alg)") }
            }
            let key: ECDHKey
            do { key = try ECDHKey.make(crv: crv, d: try bytes("d")) } catch let e as OIDCError { throw e } catch { throw OIDCError.usage("Invalid EC private key") }
            material = .ec(key)
            let point = key.publicPoint.dropFirst()
            pub = ["kty": "EC", "crv": .string(crv), "x": .string(Base64URL.encode(point.prefix(key.size))), "y": .string(Base64URL.encode(point.suffix(key.size)))]
        case "OKP":
            let crv = jwk.string("crv")
            let d = try bytes("d")
            let x: Data
            switch crv {
            case "X25519":
                guard let k = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: d) else { throw OIDCError.usage("Invalid X25519 private key") }
                material = .x25519(k)
                x = k.publicKey.rawRepresentation
            case "X448":
                guard d.count == 56 else { throw OIDCError.usage("Invalid X448 private key") }
                material = .x448(d)
                x = x448PublicKey(d)
            default: throw OIDCError.usage("Unsupported OKP curve \(crv ?? "(none)") for decryption (X25519, X448)")
            }
            guard let alg, let suite = HPKESuite.of(alg)?.suite else { throw OIDCError.usage("An \(crv!) key must name its HPKE alg") }
            guard (crv == "X25519" && suite.kem == .x25519) || (crv == "X448" && suite.kem == .x448) else { throw OIDCError.usage("An \(crv!) key does not decrypt \(alg)") }
            pub = ["kty": "OKP", "crv": .string(crv!), "x": .string(Base64URL.encode(x))]
        case "AKP":
            guard let alg else { throw OIDCError.usage("An AKP key must name its algorithm (alg)") }
            let priv = try bytes("priv")
            let suite = HPKESuite.of(alg)?.suite
            if let kem = mlkemAlgs[alg]?.0 ?? suite?.kem.mlkem {
                guard let pair = kem.keyPair(seed: priv) else { throw OIDCError.usage("An ML-KEM private key is its 64-octet seed d || z") }
                material = .kem(kem, privateKey: pair.privateKey)
                pub = ["kty": "AKP", "pub": .string(Base64URL.encode(pair.publicKey))]
            } else if let suite, [.xwing, .mlkem768P256, .mlkem1024P384].contains(suite.kem) {
                guard priv.count == 32, let expanded = try? HybridKEM.expand(suite.kem, seed: priv) else { throw OIDCError.usage("A \(alg) private key is its 32-octet seed") }
                material = .hybrid(suite.kem, seed: priv, publicKey: expanded.publicKey)
                pub = ["kty": "AKP", "pub": .string(Base64URL.encode(expanded.publicKey))]
            } else {
                throw OIDCError.usage("An AKP key does not decrypt \(alg)")
            }
        default:
            throw OIDCError.usage("Unsupported key type \(jwk.string("kty") ?? "(none)") for decryption")
        }
        // The public members given must be the ones the private key makes.
        for (name, value) in pub where name != "kty" {
            if let given = jwk.string(name), given != value.stringValue { throw OIDCError.usage("The JWK's \(name) does not match its private key") }
        }
        pub["use"] = "enc"
        if let alg { pub["alg"] = .string(alg) }
        let kid = jwk.string("kid") ?? jwkThumbprint(pub)
        pub["kid"] = .string(kid)
        var priv = pub
        for (k, v) in jwk where pub[k] == nil && k != "key_ops" { priv[k] = v }
        self.alg = alg
        self.kid = kid
        self.publicJWK = pub
        self.privateJWK = priv
        self.material = material
    }

    /// The key kept in `store` under `name`, or a new one for `alg` kept there. With a ``KeychainTokenStore`` the
    /// private key is kept in the Keychain. A kept key for another alg is replaced.
    public static func loadOrCreate(store: any TokenStore, alg: String, name: String? = nil) async throws -> JWEDecryptionKey {
        let name = name ?? "oidc-caep-jwe-\(alg.lowercased())"
        if let data = try await store.get(name), let jwk = try? JSONValue.parseObject(data), let key = try? JWEDecryptionKey(jwk: jwk), key.canDecrypt(alg) {
            return key
        }
        let key = try generate(alg: alg)
        try await store.set(name, try JSONValue.object(key.privateJWK).jsonData())
        return key
    }
}

// MARK: - KDFs

/// RFC 7518 section 4.6.2 Concat KDF (NIST SP 800-56A), SHA-256.
func concatKDF(_ z: Data, keyLength: Int, algorithmID: String, apu: Data, apv: Data) -> Data {
    let id = Data(algorithmID.utf8)
    let otherInfo = u32(id.count) + id + u32(apu.count) + apu + u32(apv.count) + apv + u32(keyLength * 8)
    var out = Data(), counter = 1
    while out.count < keyLength {
        out.append(Data(SHA256.hash(data: u32(counter) + z + otherInfo)))
        counter += 1
    }
    return Data(out.prefix(keyLength))
}

/// The ML-KEM JWE KDF: KMAC256 keyed with the shared secret over `uint32be(len(AlgorithmID)) || AlgorithmID ||
/// uint32be(L * 8)`, empty customization, L octets.
func mlkemKDF(_ sharedSecret: Data, algorithmID: String, length: Int) -> Data {
    let id = Data(algorithmID.utf8)
    return kmac256(key: sharedSecret, message: u32(id.count) + id + u32(length * 8), length: length)
}

/// HMAC with the KDF of an HPKE suite (1 SHA-256, 2 SHA-384, 3 SHA-512).
func hpkeHMAC(_ kdf: Int, key: Data, data: Data) -> Data {
    let k = SymmetricKey(data: key)
    switch kdf {
    case 2: return Data(HMAC<SHA384>.authenticationCode(for: data, using: k))
    case 3: return Data(HMAC<SHA512>.authenticationCode(for: data, using: k))
    default: return Data(HMAC<SHA256>.authenticationCode(for: data, using: k))
    }
}

private func hashLength(_ kdf: Int) -> Int { kdf == 2 ? 48 : kdf == 3 ? 64 : 32 }

/// RFC 9180 LabeledExtract / LabeledExpand.
func hpkeLabeledExtract(_ kdf: Int, suiteID: Data, salt: Data, label: String, ikm: Data) -> Data {
    hpkeHMAC(kdf, key: salt.isEmpty ? Data(count: hashLength(kdf)) : salt, data: Data("HPKE-v1".utf8) + suiteID + Data(label.utf8) + ikm)
}

func hpkeLabeledExpand(_ kdf: Int, suiteID: Data, prk: Data, label: String, info: Data, length: Int) -> Data {
    let labeled = u16(length) + Data("HPKE-v1".utf8) + suiteID + Data(label.utf8) + info
    var out = Data(), t = Data(), i: UInt8 = 1
    while out.count < length {
        t = hpkeHMAC(kdf, key: prk, data: t + labeled + Data([i]))
        out.append(t)
        i += 1
    }
    return Data(out.prefix(length))
}

/// DHKEM ExtractAndExpand (RFC 9180 section 4.1).
func dhkemSharedSecret(_ kem: HPKEKem, dh: Data, kemContext: Data) -> Data {
    let suiteID = Data("KEM".utf8) + u16(kem.rawValue)
    let prk = hpkeLabeledExtract(kem.dhkemKDF, suiteID: suiteID, salt: Data(), label: "eae_prk", ikm: dh)
    return hpkeLabeledExpand(kem.dhkemKDF, suiteID: suiteID, prk: prk, label: "shared_secret", info: kemContext, length: hashLength(kem.dhkemKDF))
}

/// The base-mode key schedule: (key, base_nonce). RFC 9180 section 5.1 for the HKDF suites, the one-stage SHAKE256
/// schedule of draft-ietf-hpke-hpke for the post-quantum ones.
func hpkeKeySchedule(_ suite: HPKESuite, sharedSecret: Data, info: Data) -> (key: Data, nonce: Data) {
    let suiteID = Data("HPKE".utf8) + u16(suite.kem.rawValue) + u16(suite.kdf) + u16(suite.aead)
    if suite.kem.isPostQuantum {
        // LabeledDerive(ikm, "secret", context, L) = SHAKE256(ikm || "HPKE-v1" || suite_id || lengthPrefixed(label) || I2OSP(L, 2) || context, L)
        let length = suite.nk + 12 + 64
        let secrets = u16(0) + u16(sharedSecret.count) + sharedSecret
        let context = Data([0]) + u16(0) + u16(info.count) + info
        let label = Data("secret".utf8)
        let secret = shake256(secrets + Data("HPKE-v1".utf8) + suiteID + u16(label.count) + label + u16(length) + context, length: length)
        return (Data(secret.prefix(suite.nk)), Data(secret.dropFirst(suite.nk).prefix(12)))
    }
    let pskIDHash = hpkeLabeledExtract(suite.kdf, suiteID: suiteID, salt: Data(), label: "psk_id_hash", ikm: Data())
    let infoHash = hpkeLabeledExtract(suite.kdf, suiteID: suiteID, salt: Data(), label: "info_hash", ikm: info)
    let context = Data([0]) + pskIDHash + infoHash
    let secret = hpkeLabeledExtract(suite.kdf, suiteID: suiteID, salt: sharedSecret, label: "secret", ikm: Data())
    return (hpkeLabeledExpand(suite.kdf, suiteID: suiteID, prk: secret, label: "key", info: context, length: suite.nk),
            hpkeLabeledExpand(suite.kdf, suiteID: suiteID, prk: secret, label: "base_nonce", info: context, length: 12))
}

/// AEAD Open for the HPKE AEADs: AES-128-GCM (1), AES-256-GCM (2), ChaCha20-Poly1305 (3). `ct` carries the tag.
func hpkeAEADOpen(_ aead: Int, key: Data, nonce: Data, aad: Data, ct: Data) throws -> Data {
    guard ct.count >= 16 else { throw decryptionFailed }
    let body = ct.prefix(ct.count - 16), tag = ct.suffix(16)
    if aead == 3 {
        let box = try ChaChaPoly.SealedBox(nonce: try ChaChaPoly.Nonce(data: nonce), ciphertext: body, tag: tag)
        return try ChaChaPoly.open(box, using: SymmetricKey(data: key), authenticating: aad)
    }
    let box = try AES.GCM.SealedBox(nonce: try AES.GCM.Nonce(data: nonce), ciphertext: body, tag: tag)
    return try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad)
}

// MARK: - Hybrid KEMs (X-Wing, MLKEM768-P256, MLKEM1024-P384)

/// The hybrid KEMs of draft-irtf-cfrg-concrete-hybrid-kems, as HPKE-8 to HPKE-13 use them.
enum HybridKEM {
    static let xwingLabel = Data([0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c])
    private static let p256Order = Data([0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                         0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51])
    private static let p384Order = Data([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                         0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37, 0x2D, 0xDF,
                                         0x58, 0x1A, 0x0D, 0xB2, 0x48, 0xB0, 0xA7, 0x7A, 0xEC, 0xEC, 0x19, 0x6A, 0xCC, 0xC5, 0x29, 0x73])

    struct Expanded {
        let mlkemPrivate: Data
        let mlkemPublic: Data
        let tradPrivate: Data
        let tradPublic: Data
        var publicKey: Data { mlkemPublic + tradPublic }
    }

    static func mlkem(_ kem: HPKEKem) -> MLKEM { kem == .mlkem1024P384 ? .mlkem1024 : .mlkem768 }
    static func label(_ kem: HPKEKem) -> Data {
        switch kem {
        case .xwing: return xwingLabel
        case .mlkem1024P384: return Data("MLKEM1024-P384".utf8)
        default: return Data("MLKEM768-P256".utf8)
        }
    }

    /// RandomScalar: the first window of the seed that is a valid scalar (rejection sampling).
    private static func randomScalar(_ seed: Data, size: Int, order: Data) -> Data? {
        var start = 0
        let s = [UInt8](seed)
        while start + size <= s.count {
            let k = Data(s[start..<(start + size)])
            if k.contains(where: { $0 != 0 }), k.lexicographicallyPrecedes(order) { return k }
            start += size
        }
        return nil
    }

    /// The key pair from a 32-octet seed: SHAKE256(seed) gives ML-KEM's d || z, then the traditional key's seed.
    static func expand(_ kem: HPKEKem, seed: Data) throws -> Expanded {
        let pq = mlkem(kem)
        if kem == .xwing {
            let e = shake256(seed, length: 96)
            guard let ml = pq.keyPair(seed: Data(e.prefix(64))) else { throw decryptionFailed }
            let skX = Data(e.suffix(32))
            let pkX = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: skX).publicKey.rawRepresentation
            return Expanded(mlkemPrivate: ml.privateKey, mlkemPublic: ml.publicKey, tradPrivate: skX, tradPublic: pkX)
        }
        let p384 = kem == .mlkem1024P384
        let e = shake256(seed, length: 64 + (p384 ? 48 : 128))
        guard let ml = pq.keyPair(seed: Data(e.prefix(64))),
              let d = randomScalar(Data(e.dropFirst(64)), size: p384 ? 48 : 32, order: p384 ? p384Order : p256Order) else { throw decryptionFailed }
        let key = try ECDHKey.make(crv: p384 ? "P-384" : "P-256", d: d)
        return Expanded(mlkemPrivate: ml.privateKey, mlkemPublic: ml.publicKey, tradPrivate: d, tradPublic: key.publicPoint)
    }

    /// Decap: the combined shared secret SHA3-256(ss_PQ || ss_T || ct_T || ek_T || Label).
    static func decap(_ kem: HPKEKem, seed: Data, enc: Data) throws -> Data {
        let k = try expand(kem, seed: seed)
        let pq = mlkem(kem)
        guard enc.count == kem.encSize else { throw decryptionFailed }
        let ctPQ = Data(enc.prefix(pq.ciphertextSize)), ctT = Data(enc.dropFirst(pq.ciphertextSize))
        guard let ssPQ = pq.decapsulate(privateKey: k.mlkemPrivate, ciphertext: ctPQ) else { throw decryptionFailed }
        let ssT: Data
        if kem == .xwing {
            guard let peer = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: ctT),
                  let s = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: k.tradPrivate).sharedSecretFromKeyAgreement(with: peer) else { throw decryptionFailed }
            ssT = s.withUnsafeBytes { Data($0) }
        } else {
            guard let z = try ECDHKey.make(crv: kem == .mlkem1024P384 ? "P-384" : "P-256", d: k.tradPrivate).agree(point: ctT) else { throw decryptionFailed }
            ssT = z
        }
        return sha3_256(ssPQ + ssT + ctT + k.tradPublic + label(kem))
    }
}

// MARK: - HPKE

/// The HPKE `info` of the key-encryption form: "JOSE-HPKE rcpt" || 0xFF || enc || 0xFF.
func hpkeRecipientInfo(_ enc: String) -> Data { Data("JOSE-HPKE rcpt".utf8) + Data([0xFF]) + Data(enc.utf8) + Data([0xFF]) }

/// HPKE base-mode Open of one message (`ct` with its tag) for `suite`.
private func hpkeOpen(_ suite: HPKESuite, _ material: JWEDecryptionKey.Material, enc: Data, info: Data, aad: Data, ct: Data) throws -> Data {
    guard enc.count == suite.kem.encSize else { throw decryptionFailed }
    let sharedSecret: Data
    switch material {
    case .ec(let key):
        let expected: HPKEKem = key.crv == "P-256" ? .p256 : key.crv == "P-384" ? .p384 : .p521
        guard suite.kem == expected, let dh = key.agree(point: enc) else { throw decryptionFailed }
        sharedSecret = dhkemSharedSecret(suite.kem, dh: dh, kemContext: enc + key.publicPoint)
    case .x25519(let key):
        guard suite.kem == .x25519, let peer = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: enc),
              let s = try? key.sharedSecretFromKeyAgreement(with: peer) else { throw decryptionFailed }
        let dh = s.withUnsafeBytes { Data($0) }
        guard dh.contains(where: { $0 != 0 }) else { throw decryptionFailed }
        sharedSecret = dhkemSharedSecret(.x25519, dh: dh, kemContext: enc + key.publicKey.rawRepresentation)
    case .x448(let key):
        guard suite.kem == .x448, let dh = x448(privateKey: key, peer: enc) else { throw decryptionFailed }
        sharedSecret = dhkemSharedSecret(.x448, dh: dh, kemContext: enc + x448PublicKey(key))
    case .kem(let kem, let sk):
        guard suite.kem.mlkem == kem, let ss = kem.decapsulate(privateKey: sk, ciphertext: enc) else { throw decryptionFailed }
        sharedSecret = ss
    case .hybrid(let kem, let seed, _):
        guard suite.kem == kem else { throw decryptionFailed }
        sharedSecret = try HybridKEM.decap(kem, seed: seed, enc: enc)
    case .rsa:
        throw decryptionFailed
    }
    let (key, nonce) = hpkeKeySchedule(suite, sharedSecret: sharedSecret, info: info)
    return try hpkeAEADOpen(suite.aead, key: key, nonce: nonce, aad: aad, ct: ct)
}

// MARK: - Key management

/// The CEK of one JWE (not for integrated HPKE: see ``decryptJWE(_:keys:policy:)``).
private func unwrapCEK(_ material: JWEDecryptionKey.Material, alg: String, header: JSONObject, encryptedKey: Data, enc: String) throws -> Data {
    guard let cekLen = cekLength(enc) else { throw decryptionFailed }
    if alg == "RSA-OAEP-256" {
        guard case .rsa(let key) = material else { throw decryptionFailed }
        return try key.decrypt(encryptedKey, padding: .PKCS1_OAEP_SHA256)
    }
    if let kekLength = ecdhAlgs[alg] {
        guard case .ec(let key) = material, let epk = header["epk"]?.objectValue,
              epk.string("kty") == "EC", epk.string("crv") == key.crv,
              let x = epk.string("x").flatMap(Base64URL.decode), let y = epk.string("y").flatMap(Base64URL.decode),
              x.count == key.size, y.count == key.size, let z = key.agree(point: Data([4]) + x + y) else { throw decryptionFailed }
        func optional(_ name: String) throws -> Data {
            guard let s = header.string(name) else { return Data() }
            guard let d = Base64URL.decode(s) else { throw decryptionFailed }
            return d
        }
        let apu = try optional("apu"), apv = try optional("apv")
        if kekLength == 0 {
            guard encryptedKey.isEmpty else { throw decryptionFailed }
            return concatKDF(z, keyLength: cekLen, algorithmID: enc, apu: apu, apv: apv)
        }
        let kek = concatKDF(z, keyLength: kekLength, algorithmID: alg, apu: apu, apv: apv)
        return try AES.KeyWrap.unwrap(encryptedKey, using: SymmetricKey(data: kek)).withUnsafeBytes { Data($0) }
    }
    if let (kem, kekLength) = mlkemAlgs[alg] {
        guard case .kem(let mk, let sk) = material, mk == kem, let ct = header.string("ek").flatMap(Base64URL.decode),
              let ss = kem.decapsulate(privateKey: sk, ciphertext: ct) else { throw decryptionFailed }
        if kekLength == 0 {
            guard encryptedKey.isEmpty else { throw decryptionFailed }
            return mlkemKDF(ss, algorithmID: enc, length: cekLen)
        }
        let kek = mlkemKDF(ss, algorithmID: alg, length: kekLength)
        return try AES.KeyWrap.unwrap(encryptedKey, using: SymmetricKey(data: kek)).withUnsafeBytes { Data($0) }
    }
    guard let (suite, ke) = HPKESuite.of(alg), ke, let ek = header.string("ek").flatMap(Base64URL.decode) else { throw decryptionFailed }
    return try hpkeOpen(suite, material, enc: ek, info: hpkeRecipientInfo(enc), aad: Data(), ct: encryptedKey)
}

// MARK: - Content

/// Decrypts JWE content (RFC 7518 sections 5.2 and 5.3) with `cek`; the AAD is ASCII(b64u(protected header)).
private func decryptContent(enc: String, cek: Data, iv: Data, ciphertext: Data, tag: Data, aad: Data) throws -> Data {
    guard cek.count == cekLength(enc) else { throw decryptionFailed }
    if gcmEncs[enc] != nil {
        guard iv.count == 12, tag.count == 16 else { throw decryptionFailed }
        let box = try AES.GCM.SealedBox(nonce: try AES.GCM.Nonce(data: iv), ciphertext: ciphertext, tag: tag)
        return try AES.GCM.open(box, using: SymmetricKey(data: cek), authenticating: aad)
    }
    // AES_CBC_HMAC_SHA2: MAC_KEY || ENC_KEY; the tag is the first half of HMAC(aad || iv || ciphertext || AL).
    let half = cek.count / 2
    guard iv.count == 16, tag.count == half else { throw decryptionFailed }
    let al = u32(0) + u32(aad.count * 8)
    let macKey = SymmetricKey(data: cek.prefix(half))
    let input = aad + iv + ciphertext + al
    let mac: Data
    switch half {
    case 24: mac = Data(HMAC<SHA384>.authenticationCode(for: input, using: macKey))
    case 32: mac = Data(HMAC<SHA512>.authenticationCode(for: input, using: macKey))
    default: mac = Data(HMAC<SHA256>.authenticationCode(for: input, using: macKey))
    }
    guard timingSafeEqualData(Data(mac.prefix(half)), tag) else { throw decryptionFailed }
    return try AES._CBC.decrypt(ciphertext, using: SymmetricKey(data: cek.suffix(half)), iv: try AES._CBC.IV(ivBytes: iv))
}

private func timingSafeEqualData(_ a: Data, _ b: Data) -> Bool {
    guard a.count == b.count else { return false }
    var diff: UInt8 = 0
    for (x, y) in zip(a, b) { diff |= x ^ y }
    return diff == 0
}

// MARK: - Decrypting a JWE

/// What a JWE may use: `algs` (the registered alg), `encs` (the registered enc, or the policy's set).
struct JWEPolicy: Sendable {
    let algs: Set<String>
    let encs: Set<String>
}

/// Decrypts a compact JWE with the first of `keys` that fits its `alg` (and its `kid`, when one of the keys has it).
/// Header and policy problems are ``JOSEError/invalid(_:)`` / ``JOSEError/algNotAllowed(_:)``; every cryptographic
/// failure, whatever its cause (a wrong key, a bad tag, a bad key wrap, a malformed `ek` or `epk`), is the one
/// ``JOSEError/decryptionFailed``. Returns the protected header and the plaintext.
func decryptJWE(_ token: String, keys: [JWEDecryptionKey], policy: JWEPolicy) throws -> (header: JSONObject, plaintext: Data) {
    let parts = token.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
    guard parts.count == 5 else { throw JOSEError.invalid("Invalid Compact JWE") }
    guard let headerBytes = Base64URL.decode(parts[0]), let header = try? JSONValue.parseObject(headerBytes) else {
        throw JOSEError.invalid("Invalid JWE Protected Header")
    }
    guard let alg = header.string("alg") else { throw JOSEError.invalid("JWE header has no alg") }
    let enc = header.string("enc")
    if header["crit"] != nil { throw JOSEError.notSupported("Extension Header Parameter in crit is not recognized") }
    if header["zip"] != nil { throw JOSEError.notSupported("JWE compression (zip) is refused") }
    guard jweKeyManagementAlgorithms.contains(alg), policy.algs.contains(alg) else {
        throw JOSEError.algNotAllowed("\"alg\" (Algorithm) Header Parameter value not allowed")
    }
    let integrated = HPKESuite.of(alg).flatMap { $0.keyEncryption ? nil : $0.suite }
    if integrated != nil {
        if enc != nil { throw JOSEError.invalid("Integrated HPKE has no enc") }
    } else if enc == nil || !jweContentEncryptionAlgorithms.contains(enc!) || !policy.encs.contains(enc!) {
        throw JOSEError.algNotAllowed("\"enc\" (Encryption Algorithm) Header Parameter value not allowed")
    }
    var segments: [Data] = []
    for p in parts.dropFirst() {
        guard let d = Base64URL.decode(p) else { throw JOSEError.invalid("Invalid Compact JWE encoding") }
        segments.append(d)
    }
    let (encryptedKey, iv, ciphertext, tag) = (segments[0], segments[1], segments[2], segments[3])
    let fitting = keys.filter { $0.canDecrypt(alg) }
    let kid = header.string("kid")
    let byKid = fitting.filter { $0.kid == kid }
    let candidates = byKid.isEmpty ? fitting : byKid
    guard !candidates.isEmpty else { throw JOSEError.noMatchingKey }
    let aad = Data(parts[0].utf8)
    for key in candidates {
        let plaintext: Data?
        if let suite = integrated {
            plaintext = iv.isEmpty && tag.isEmpty ? try? hpkeOpen(suite, key.material, enc: encryptedKey, info: Data(), aad: aad, ct: ciphertext) : nil
        } else {
            // A failed key unwrap continues with a random CEK, so it fails at the tag like any other (RFC 7516 section 11.5).
            let e = enc!, length = cekLength(e)!
            var cek = (try? unwrapCEK(key.material, alg: alg, header: header, encryptedKey: encryptedKey, enc: e)) ?? Data()
            if cek.count != length { cek = secureRandom(length) }
            plaintext = try? decryptContent(enc: e, cek: cek, iv: iv, ciphertext: ciphertext, tag: tag, aad: aad)
        }
        if let plaintext { return (header, plaintext) }
    }
    throw decryptionFailed
}

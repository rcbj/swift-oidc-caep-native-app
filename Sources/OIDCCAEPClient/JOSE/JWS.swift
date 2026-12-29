// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import Crypto
import _CryptoExtras
import Foundation

/// Asymmetric JWS algorithms this library can verify. A public client has no secret, so HS* (MACed with a
/// client secret) is not among them.
///
/// `EdDSA` (RFC 8037) verifies Ed25519 and Ed448 keys: the key's `crv` decides. `Ed25519` is the RFC 9864
/// fully specified name, Ed25519 keys only. The post-quantum algorithms use AKP keys (RFC 9964): ML-DSA
/// (FIPS 204), SLH-DSA (FIPS 205) and the composite ML-DSA algorithms of draft-ietf-jose-pq-composite-sigs
/// (-07, plus ML-DSA-65-Ed25519 and ML-DSA-87-Ed448 from -03; both ECDSA encodings are accepted).
public let asymmetricJWSAlgorithms: [String] = [
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "ES256K", "EdDSA", "Ed25519",
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
    "ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
    "ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448",
]

/// ID token algorithms this library can verify.
public let supportedIDTokenAlgorithms: [String] = asymmetricJWSAlgorithms

/// Why a JWS or JWT was not accepted, in the terms of the `jose` library the JavaScript client uses, so
/// that a SET's error can be classified the same way (a bad token, or a check that may pass later).
enum JOSEError: Error, CustomStringConvertible {
    case invalid(String)                 // JWSInvalid / JWTInvalid: malformed
    case notSupported(String)            // JOSENotSupported: e.g. an unknown `crit`
    case algNotAllowed(String)           // JOSEAlgNotAllowed
    case signatureFailed                 // JWSSignatureVerificationFailed
    case claimFailed(claim: String, String)  // JWTClaimValidationFailed
    case expired(claim: String, String)  // JWTExpired
    case noMatchingKey                   // JWKSNoMatchingKey: may pass after the JWKS is fetched again
    case jwksUnavailable(String)         // the JWKS could not be fetched or read: may pass later
    case decryptionFailed                // JWEDecryptionFailed: every cryptographic failure of a JWE, alike

    var description: String {
        switch self {
        case .invalid(let m), .notSupported(let m), .algNotAllowed(let m), .jwksUnavailable(let m): return m
        case .signatureFailed: return "signature verification failed"
        case .claimFailed(_, let m), .expired(_, let m): return m
        case .noMatchingKey: return "no applicable key found in the JSON Web Key Set"
        case .decryptionFailed: return "decryption operation failed"
        }
    }

    /// The token itself is bad; anything else may pass on a later attempt.
    var isDefinite: Bool {
        switch self {
        case .noMatchingKey, .jwksUnavailable: return false
        default: return true
        }
    }
}

/// A compact JWS, split and decoded (signature not yet verified).
struct CompactJWS {
    let header: JSONObject
    let payload: Data
    let signingInput: Data
    let signature: Data

    init(_ token: String) throws {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { throw JOSEError.invalid("Invalid Compact JWS") }
        guard let h = Base64URL.decode(String(parts[0])), let header = try? parseJOSEObject(h) else {
            throw JOSEError.invalid("Invalid JWS Protected Header")
        }
        guard let payload = Base64URL.decode(String(parts[1])), let signature = Base64URL.decode(String(parts[2])) else {
            throw JOSEError.invalid("Invalid Compact JWS encoding")
        }
        self.header = header
        self.payload = payload
        self.signingInput = Data("\(parts[0]).\(parts[1])".utf8)
        self.signature = signature
    }

    var alg: String? { header.string("alg") }
}

/// Whether `data` is JSON text as JOSE carries it: UTF-8 (RFC 7515 §4, RFC 7519 §7.2, RFC 8259 §8.1), with no
/// byte order mark. JSON in UTF-16 or UTF-32, which a JSON decoder may detect and accept on its own, always
/// has a zero byte (every structural character is ASCII), and UTF-8 JSON text never has one (a control
/// character in a string must be escaped), so a zero byte refuses it.
func isJOSEUTF8(_ data: Data) -> Bool {
    String(data: data, encoding: .utf8) != nil && !data.contains(0) && !data.starts(with: [0xEF, 0xBB, 0xBF])
}

/// A JOSE header or JWT claims set: a JSON object in UTF-8, refused before it is parsed when it is not.
func parseJOSEObject(_ data: Data) throws -> JSONObject {
    guard isJOSEUTF8(data) else { throw JOSEError.invalid("Not UTF-8 JSON") }
    return try JSONValue.parseObject(data)
}

/// Decodes a JWS's protected header without verifying anything.
public func decodeProtectedHeader(_ token: String) throws -> JSONObject {
    do { return try CompactJWS(token).header } catch { throw OIDCError.validation("Not a valid compact JWS") }
}

/// Decodes a JWT's payload without verifying anything. For display only: never trust what it returns.
public func decodeUnverifiedJWTPayload(_ token: String) -> JSONObject? {
    let parts = token.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 3, let data = Base64URL.decode(String(parts[1])) else { return nil }
    return try? JSONValue.parseObject(data)
}

// MARK: - Keys

/// A public key from a JWK (RFC 7517), ready to verify signatures.
enum VerificationKey {
    case rsa(_RSA.Signing.PublicKey)
    case p256(P256.Signing.PublicKey)
    case p384(P384.Signing.PublicKey)
    case p521(P521.Signing.PublicKey)
    case ed25519(Curve25519.Signing.PublicKey)
    /// Ed448, the 57-octet RFC 8032 public key.
    case ed448(Data)
    /// secp256k1, the point as x || y.
    case secp256k1(Data)
    /// An AKP key (RFC 9964), bound to the one algorithm it names.
    case akp(alg: String, pub: Data)

    init(jwk: JSONObject) throws {
        func bytes(_ name: String) throws -> Data {
            guard let s = jwk.string(name), let d = Base64URL.decode(s), !d.isEmpty else { throw JOSEError.invalid("JWK member \(name) is missing or invalid") }
            return d
        }
        switch jwk.string("kty") {
        case "RSA":
            do { self = .rsa(try _RSA.Signing.PublicKey(n: try bytes("n"), e: try bytes("e"))) } catch let e as JOSEError { throw e } catch {
                throw JOSEError.invalid("Unusable RSA key (RSA keys must be at least 2048 bits)")
            }
        case "EC":
            let x = try bytes("x"), y = try bytes("y")
            let raw = x + y
            do {
                switch jwk.string("crv") {
                case "P-256": self = .p256(try P256.Signing.PublicKey(rawRepresentation: raw))
                case "P-384": self = .p384(try P384.Signing.PublicKey(rawRepresentation: raw))
                case "P-521": self = .p521(try P521.Signing.PublicKey(rawRepresentation: raw))
                case "secp256k1":
                    guard x.count == 32, y.count == 32 else { throw JOSEError.invalid("Invalid EC public key") }
                    self = .secp256k1(raw)
                default: throw JOSEError.notSupported("Unsupported EC curve \(jwk.string("crv") ?? "(none)")")
                }
            } catch let e as JOSEError { throw e } catch { throw JOSEError.invalid("Invalid EC public key") }
        case "OKP":
            switch jwk.string("crv") {
            case "Ed25519":
                do { self = .ed25519(try Curve25519.Signing.PublicKey(rawRepresentation: try bytes("x"))) } catch let e as JOSEError { throw e } catch {
                    throw JOSEError.invalid("Invalid Ed25519 public key")
                }
            case "Ed448":
                let x = try bytes("x")
                guard x.count == 57 else { throw JOSEError.invalid("Invalid Ed448 public key") }
                self = .ed448(x)
            default:
                throw JOSEError.notSupported("Unsupported OKP curve \(jwk.string("crv") ?? "(none)")")
            }
        case "AKP":
            // RFC 9964 §3: `alg` is required and the key is used with that algorithm only.
            guard let alg = jwk.string("alg"), akpAlgorithms.contains(alg) else {
                throw JOSEError.notSupported("Unsupported AKP algorithm \(jwk.string("alg") ?? "(none)")")
            }
            let pub = try bytes("pub")
            guard isAKPPublicKeyLength(pub.count, for: alg) else { throw JOSEError.invalid("Invalid \(alg) public key") }
            self = .akp(alg: alg, pub: pub)
        default:
            throw JOSEError.notSupported("Unsupported key type \(jwk.string("kty") ?? "(none)")")
        }
    }

    /// The `iya` provider's verification of `signature` over `input` with algorithm `alg`: the rows of
    /// Providers.swift that jwt-kit does not provide (secp256k1, Ed448, the RFC 9864 name `Ed25519`, ML-DSA,
    /// SLH-DSA and the composites). A key of the wrong type for `alg`, or a `standard` row, fails here: the
    /// classical algorithms are jwt-kit's (StandardJOSE.swift), reached through verifyJWSSignature.
    func verify(alg: String, signature: Data, input: Data) -> Bool {
        switch (self, alg) {
        case (.secp256k1(let key), "ES256K"):
            return es256kVerify(publicKey: key, message: input, signature: signature)
        case (.ed25519(let key), "Ed25519"):
            return signature.count == 64 && key.isValidSignature(signature, for: input)
        case (.ed448(let key), "EdDSA"):
            return ed448Verify(publicKey: key, message: input, signature: signature)
        case (.akp(let keyAlg, let pub), _) where keyAlg == alg:
            return verifyAKP(alg: alg, publicKey: pub, message: input, signature: signature)
        default:
            return false
        }
    }
}

/// Verifies one JWS signature with `jwk`, through the provider Providers.swift names for `alg` and the
/// key. The key is checked first, the same way for both providers (`VerificationKey(jwk:)`: RSA 2048 bits or
/// more, a valid point, an AKP key of the right length), and must fit `alg`.
func verifyJWSSignature(jwk: JSONObject, alg: String, signature: Data, input: Data) async -> Bool {
    guard isUsableKey(jwk, for: alg), let key = try? VerificationKey(jwk: jwk) else { return false }
    switch jwsVerificationProvider(alg: alg, jwk: jwk) {
    case .standard: return await StandardJWS.verifySignature(jwk: jwk, alg: alg, signature: signature, input: input)
    case .iya: return key.verify(alg: alg, signature: signature, input: input)
    case nil: return false
    }
}

/// `jwk(_:isUsableFor:)` without `use`, `key_ops` and `alg` (which select keys from a JWKS): the key type
/// and curve only, for a key that arrives on its own (a DPoP proof's `jwk`).
private func isUsableKey(_ key: JSONObject, for alg: String) -> Bool {
    var bare = key
    bare["use"] = nil
    bare["key_ops"] = nil
    if bare.string("kty") != "AKP" { bare["alg"] = nil }
    return jwk(bare, isUsableFor: alg)
}

/// Whether a JWK can be used to verify a signature made with `alg` (its `kty`, `crv`, `use`, `alg` and `key_ops`).
func jwk(_ jwk: JSONObject, isUsableFor alg: String) -> Bool {
    if let use = jwk.string("use"), use != "sig" { return false }
    if let ops = jwk["key_ops"]?.stringArrayValue, !ops.contains("verify") { return false }
    if let a = jwk.string("alg"), a != alg { return false }
    let kty = jwk.string("kty"), crv = jwk.string("crv")
    switch alg {
    case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512": return kty == "RSA"
    case "ES256": return kty == "EC" && crv == "P-256"
    case "ES384": return kty == "EC" && crv == "P-384"
    case "ES512": return kty == "EC" && crv == "P-521"
    case "ES256K": return kty == "EC" && crv == "secp256k1"
    case "EdDSA": return kty == "OKP" && (crv == "Ed25519" || crv == "Ed448")
    case "Ed25519": return kty == "OKP" && crv == "Ed25519"
    // An AKP key must name its algorithm (RFC 9964 §3).
    case _ where akpAlgorithms.contains(alg): return kty == "AKP" && jwk.string("alg") == alg
    default: return false
    }
}

/// RFC 7638 JWK SHA-256 thumbprint of a public key.
public func jwkThumbprint(_ jwk: JSONObject) -> String {
    let members: [String]
    switch jwk.string("kty") {
    case "EC": members = ["crv", "kty", "x", "y"]
    case "RSA": members = ["e", "kty", "n"]
    case "OKP": members = ["crv", "kty", "x"]
    case "AKP": members = ["alg", "kty", "pub"]   // RFC 9964 §5
    default: members = []
    }
    let json = "{" + members.map { "\"\($0)\":\"\(jwk.string($0) ?? "")\"" }.joined(separator: ",") + "}"
    return Base64URL.encode(Data(SHA256.hash(data: Data(json.utf8))))
}

// MARK: - Key sets

/// A JSON Web Key Set fetched from a `jwks_uri`, cached, and fetched again when a token names a key it
/// does not hold (a rotation), at most once per cooldown — the behaviour of `jose`'s `createRemoteJWKSet`.
actor RemoteJWKSet {
    let url: URL
    private let http: HTTPClient
    private let cooldown: TimeInterval
    private let cacheMaxAge: TimeInterval
    private let now: @Sendable () -> Date
    private var keys: [JSONObject]?
    private var fetchedAt: Date?
    private var inflight: Task<[JSONObject], Error>?

    init(url: URL, http: HTTPClient, cooldown: TimeInterval = 30, cacheMaxAge: TimeInterval = 600, now: @escaping @Sendable () -> Date) {
        self.url = url
        self.http = http
        self.cooldown = cooldown
        self.cacheMaxAge = cacheMaxAge
        self.now = now
    }

    /// The keys that may have signed a token with this header.
    func candidates(for header: JSONObject) async throws -> [JSONObject] {
        guard let alg = header.string("alg") else { throw JOSEError.invalid("JWS header has no alg") }
        let kid = header.string("kid")
        func matching(_ keys: [JSONObject]) -> [JSONObject] {
            keys.filter { (kid == nil || $0.string("kid") == kid) && jwk($0, isUsableFor: alg) }
        }
        let fresh = fetchedAt.map { now().timeIntervalSince($0) < cacheMaxAge } ?? false
        if keys == nil || !fresh { _ = try await reload() }
        var found = matching(keys ?? [])
        if found.isEmpty, let at = fetchedAt, now().timeIntervalSince(at) >= cooldown {
            found = matching(try await reload())
        }
        if found.isEmpty { throw JOSEError.noMatchingKey }
        return found
    }

    private func reload() async throws -> [JSONObject] {
        if let inflight { return try await inflight.value }
        let task = Task { [http, url] () throws -> [JSONObject] in
            let res: HTTPResponse
            do { res = try await http.get(url, headers: ["accept": "application/json, application/jwk-set+json"]) } catch {
                throw JOSEError.jwksUnavailable("Could not fetch the JWKS at \(url.absoluteString): \(error.localizedDescription)")
            }
            guard res.isOK, let doc = try? JSONValue.parseObject(res.body), let list = doc["keys"]?.arrayValue else {
                throw JOSEError.jwksUnavailable("The JWKS at \(url.absoluteString) is not a JSON Web Key Set (HTTP \(res.status))")
            }
            return list.compactMap(\.objectValue)
        }
        inflight = task
        defer { inflight = nil }
        let fetched = try await task.value
        keys = fetched
        fetchedAt = now()
        return fetched
    }
}

// MARK: - Verifying JWTs

struct JWTVerifyOptions {
    var algorithms: [String]
    var issuer: String?
    /// The token's `aud` must contain one of these.
    var audience: [String]?
    var clockTolerance: TimeInterval = 0
    /// Refuse a token whose `iat` is older than this (seconds).
    var maxTokenAge: TimeInterval?
    var requiredClaims: [String] = []
    var now: Date
}

/// Verifies a compact JWS JWT's signature against `keys` and its registered claims, the way `jose`'s
/// `jwtVerify` does. Returns the protected header and the claims.
func verifyJWT(_ token: String, keys: RemoteJWKSet, options o: JWTVerifyOptions) async throws -> (header: JSONObject, claims: JSONObject) {
    let jws = try CompactJWS(token)
    guard let alg = jws.alg else { throw JOSEError.invalid("JWS header has no alg") }
    guard o.algorithms.contains(alg) else { throw JOSEError.algNotAllowed("\"alg\" (Algorithm) Header Parameter value not allowed") }
    if jws.header["crit"] != nil { throw JOSEError.notSupported("Extension Header Parameter in crit is not recognized") }
    if jws.header["b64"] != nil { throw JOSEError.notSupported("b64 is not supported") }
    // A `kid` that is present must be a string (RFC 7515 §4.1.4), whichever provider would verify.
    if let kid = jws.header["kid"], kid.stringValue == nil { throw JOSEError.invalid("JWS header kid must be a string") }

    let candidates = try await keys.candidates(for: jws.header)
    var verified = false
    for jwk in candidates {
        // The key is checked the same way whichever provider verifies (RSA 2048 bits or more, valid points).
        guard let key = try? VerificationKey(jwk: jwk) else { continue }
        switch jwsVerificationProvider(alg: alg, jwk: jwk) {
        case .standard:
            verified = await StandardJWS.verify(token: token, jwk: jwk, alg: alg, signingInput: jws.signingInput,
                                                signature: jws.signature, payload: jws.payload)
        case .iya:
            verified = key.verify(alg: alg, signature: jws.signature, input: jws.signingInput)
        case nil:
            verified = false
        }
        if verified { break }
    }
    guard verified else { throw JOSEError.signatureFailed }

    // The claims set must be UTF-8 (RFC 7519 §7.2), checked here for both providers, before it is parsed.
    guard isJOSEUTF8(jws.payload) else { throw JOSEError.invalid("JWT Claims Set must be UTF-8") }
    guard let claims = try? parseJOSEObject(jws.payload) else { throw JOSEError.invalid("JWT Claims Set must be a top-level JSON object") }
    try validateClaims(claims, options: o)
    return (jws.header, claims)
}

func validateClaims(_ claims: JSONObject, options o: JWTVerifyOptions) throws {
    for name in o.requiredClaims where claims[name] == nil {
        throw JOSEError.claimFailed(claim: name, "missing required \"\(name)\" claim")
    }
    if let issuer = o.issuer, claims.string("iss") != issuer {
        throw JOSEError.claimFailed(claim: "iss", "unexpected \"iss\" claim value")
    }
    if let audience = o.audience {
        let aud: [String] = claims["aud"]?.stringValue.map { [$0] } ?? claims["aud"]?.stringArrayValue ?? []
        if !aud.contains(where: audience.contains) { throw JOSEError.claimFailed(claim: "aud", "unexpected \"aud\" claim value") }
    }
    let now = o.now.timeIntervalSince1970.rounded(.down)
    let tol = o.clockTolerance
    if let iat = claims["iat"], iat.doubleValue == nil { throw JOSEError.claimFailed(claim: "iat", "\"iat\" claim must be a number") }
    if let nbf = claims["nbf"] {
        guard let v = nbf.doubleValue else { throw JOSEError.claimFailed(claim: "nbf", "\"nbf\" claim must be a number") }
        if v > now + tol { throw JOSEError.claimFailed(claim: "nbf", "\"nbf\" claim timestamp check failed") }
    }
    if let exp = claims["exp"] {
        guard let v = exp.doubleValue else { throw JOSEError.claimFailed(claim: "exp", "\"exp\" claim must be a number") }
        if v <= now - tol { throw JOSEError.expired(claim: "exp", "\"exp\" claim timestamp check failed") }
    }
    if let max = o.maxTokenAge {
        guard let iat = claims["iat"]?.doubleValue else { throw JOSEError.claimFailed(claim: "iat", "missing required \"iat\" claim") }
        let age = now - iat
        if age - tol > max { throw JOSEError.expired(claim: "iat", "\"iat\" claim timestamp check failed (too far in the past)") }
        if age < 0 - tol { throw JOSEError.claimFailed(claim: "iat", "\"iat\" claim timestamp check failed (it should be in the past)") }
    }
}

// MARK: - Signing (DPoP proofs)

/// Creates compact JWS tokens with a private key (DPoP proofs, and test fixtures).
public protocol JWSSigner: Sendable {
    /// The JWS `alg` this key signs with.
    var alg: String { get }
    /// The public key, as a JWK (no private members).
    var publicJWK: JSONObject { get }
    /// The JWS signature over `data` (for ECDSA, `r || s`).
    func sign(_ data: Data) throws -> Data
}

/// Signs `claims` as a compact JWS with `signer`, under `header` (its `alg` is set from the signer).
public func signJWS(header: JSONObject, claims: JSONObject, signer: any JWSSigner) throws -> String {
    var h = header
    h["alg"] = .string(signer.alg)
    let input = Base64URL.encode(try JSONValue.object(h).jsonData()) + "." + Base64URL.encode(try JSONValue.object(claims).jsonData())
    return input + "." + Base64URL.encode(try signer.sign(Data(input.utf8)))
}

/// An ES256 / ES384 / ES512 signer with a software key (CryptoKit / swift-crypto).
public struct SoftwareECSigner: JWSSigner {
    enum Key: @unchecked Sendable {
        case p256(P256.Signing.PrivateKey), p384(P384.Signing.PrivateKey), p521(P521.Signing.PrivateKey)
    }
    let key: Key
    public let alg: String

    /// A new key for `alg` (ES256, ES384 or ES512).
    public init(alg: String = "ES256") throws {
        switch alg {
        case "ES256": key = .p256(P256.Signing.PrivateKey())
        case "ES384": key = .p384(P384.Signing.PrivateKey())
        case "ES512": key = .p521(P521.Signing.PrivateKey())
        default: throw OIDCError.usage("Unsupported EC algorithm \(alg)")
        }
        self.alg = alg
    }

    /// A key restored from its raw private representation (``rawPrivateKey``).
    public init(alg: String, rawPrivateKey: Data) throws {
        switch alg {
        case "ES256": key = .p256(try P256.Signing.PrivateKey(rawRepresentation: rawPrivateKey))
        case "ES384": key = .p384(try P384.Signing.PrivateKey(rawRepresentation: rawPrivateKey))
        case "ES512": key = .p521(try P521.Signing.PrivateKey(rawRepresentation: rawPrivateKey))
        default: throw OIDCError.usage("Unsupported EC algorithm \(alg)")
        }
        self.alg = alg
    }

    /// The private key's raw bytes, for a store that keeps it (``KeychainKeyStore``).
    public var rawPrivateKey: Data {
        switch key {
        case .p256(let k): return k.rawRepresentation
        case .p384(let k): return k.rawRepresentation
        case .p521(let k): return k.rawRepresentation
        }
    }

    public var publicJWK: JSONObject {
        let (crv, raw): (String, Data)
        switch key {
        case .p256(let k): (crv, raw) = ("P-256", k.publicKey.rawRepresentation)
        case .p384(let k): (crv, raw) = ("P-384", k.publicKey.rawRepresentation)
        case .p521(let k): (crv, raw) = ("P-521", k.publicKey.rawRepresentation)
        }
        let half = raw.count / 2
        return ["kty": "EC", "crv": .string(crv), "x": .string(Base64URL.encode(raw.prefix(half))), "y": .string(Base64URL.encode(raw.suffix(half)))]
    }

    public func sign(_ data: Data) throws -> Data {
        switch key {
        case .p256(let k): return try k.signature(for: SHA256.hash(data: data)).rawRepresentation
        case .p384(let k): return try k.signature(for: SHA384.hash(data: data)).rawRepresentation
        case .p521(let k): return try k.signature(for: SHA512.hash(data: data)).rawRepresentation
        }
    }
}

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The primitives DPoP signing and JWE decryption need beyond CryptoKit / swift-crypto: the vendored C code of the
// COIDCCAEPCrypto target (ML-DSA and SLH-DSA signing, Ed448, X448, secp256k1, ML-KEM, SHA3-256, KMAC256) behind
// Swift signatures, randomness, and the little DER this library reads and writes (RFC 5915 EC private keys, RFC 3279
// ECDSA signatures, PKCS #1 RSA private keys).

import COIDCCAEPCrypto
import Crypto
import Foundation

/// `count` octets from the system's cryptographically secure generator.
func secureRandom(_ count: Int) -> Data {
    var generator = SystemRandomNumberGenerator()
    return Data((0..<count).map { _ in UInt8.random(in: 0...255, using: &generator) })
}

extension Data {
    /// The bytes as a C pointer and length (the pointer may be nil when empty).
    func withCBytes<R>(_ body: (UnsafePointer<UInt8>?, Int) throws -> R) rethrows -> R {
        try withUnsafeBytes { try body($0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
    }

    /// Fills `count` octets through a C function; nil when it reports failure (0).
    static func filled(_ count: Int, _ body: (UnsafeMutablePointer<UInt8>) -> Int32) -> Data? {
        var out = Data(count: count)
        let ok = out.withUnsafeMutableBytes { body($0.bindMemory(to: UInt8.self).baseAddress!) }
        return ok == 1 ? out : nil
    }
}

func u32(_ n: Int) -> Data { Data([UInt8(truncatingIfNeeded: n >> 24), UInt8(truncatingIfNeeded: n >> 16), UInt8(truncatingIfNeeded: n >> 8), UInt8(truncatingIfNeeded: n)]) }
func u16(_ n: Int) -> Data { Data([UInt8(truncatingIfNeeded: n >> 8), UInt8(truncatingIfNeeded: n)]) }

// MARK: - Keccak

func sha3_256(_ data: Data) -> Data {
    Data.filled(32) { o in data.withCBytes { m, n in oidccaep_sha3_256(o, m, n) }; return 1 }!
}

/// KMAC256 (SP 800-185 section 4) with `length` octets of output.
func kmac256(key: Data, message: Data, customization: Data = Data(), length: Int) -> Data {
    Data.filled(length) { o in
        key.withCBytes { k, kn in message.withCBytes { m, mn in customization.withCBytes { c, cn in oidccaep_kmac256(k, kn, m, mn, c, cn, o, length) } } }
        return 1
    }!
}

// MARK: - Signatures

/// ML-DSA public key and signature sizes (FIPS 204 table 2).
func mldsaPublicKeySize(_ level: Int32) -> Int { level == 44 ? 1312 : level == 65 ? 1952 : 2592 }
func mldsaSignatureSize(_ level: Int32) -> Int { level == 44 ? 2420 : level == 65 ? 3309 : 4627 }

/// The ML-DSA public key of a 32-octet seed.
func mldsaPublicKey(level: Int32, seed: Data) -> Data? {
    guard seed.count == 32 else { return nil }
    let size = mldsaPublicKeySize(level)
    return Data.filled(size) { o in seed.withCBytes { s, _ in oidccaep_mldsa_public_key(level, s, o, size) } }
}

/// Pure ML-DSA.Sign, hedged (fresh randomness), with context `ctx`.
func mldsaSign(level: Int32, seed: Data, message: Data, context: Data = Data()) throws -> Data {
    let size = mldsaSignatureSize(level), rnd = secureRandom(32)
    guard seed.count == 32, let sig = Data.filled(size, { o in
        seed.withCBytes { s, _ in message.withCBytes { m, mn in context.withCBytes { c, cn in rnd.withCBytes { r, _ in
            oidccaep_mldsa_sign(level, s, m, mn, c, cn, r, o, size)
        } } } }
    }) else { throw OIDCError(kind: .general, "ML-DSA signing failed", code: "invalid_key") }
    return sig
}

/// An SLH-DSA-*-128s key pair from SK.seed || SK.prf || PK.seed (48 octets): (64-octet private key, 32-octet public key).
func slhdsa128sKeyPair(shake: Bool, seed: Data) -> (privateKey: Data, publicKey: Data)? {
    guard seed.count == 48 else { return nil }
    var sk = Data(count: 64), pk = Data(count: 32)
    let ok = sk.withUnsafeMutableBytes { s in pk.withUnsafeMutableBytes { p in seed.withCBytes { d, _ in
        oidccaep_slhdsa_128s_keygen(shake ? 1 : 0, d, s.bindMemory(to: UInt8.self).baseAddress, p.bindMemory(to: UInt8.self).baseAddress)
    } } }
    return ok == 1 ? (sk, pk) : nil
}

/// Pure SLH-DSA-*-128s signing (randomized), empty context.
func slhdsa128sSign(shake: Bool, privateKey: Data, message: Data) throws -> Data {
    let addrnd = secureRandom(16)
    guard privateKey.count == 64, let sig = Data.filled(7856, { o in
        privateKey.withCBytes { k, _ in message.withCBytes { m, mn in addrnd.withCBytes { r, _ in
            oidccaep_slhdsa_128s_sign(shake ? 1 : 0, k, m, mn, nil, 0, r, o, 7856)
        } } }
    }) else { throw OIDCError(kind: .general, "SLH-DSA signing failed", code: "invalid_key") }
    return sig
}

func ed448PublicKey(_ privateKey: Data) -> Data? {
    guard privateKey.count == 57 else { return nil }
    return Data.filled(57) { o in privateKey.withCBytes { k, _ in oidccaep_ed448_public_key(k, o) } }
}

func ed448Sign(privateKey: Data, message: Data) throws -> Data {
    guard privateKey.count == 57, let sig = Data.filled(114, { o in
        privateKey.withCBytes { k, _ in message.withCBytes { m, mn in oidccaep_ed448_sign(k, m, mn, o) } }
    }) else { throw OIDCError(kind: .general, "Ed448 signing failed", code: "invalid_key") }
    return sig
}

/// The x || y public key of a secp256k1 private key; nil for an invalid key.
func secp256k1PublicKey(_ privateKey: Data) -> Data? {
    guard privateKey.count == 32 else { return nil }
    return Data.filled(64) { o in privateKey.withCBytes { k, _ in oidccaep_secp256k1_public_key(k, o) } }
}

/// ES256K: r || s over SHA-256(message).
func es256kSign(privateKey: Data, message: Data) throws -> Data {
    let digest = Data(SHA256.hash(data: message)), seed = secureRandom(32)
    guard privateKey.count == 32, let sig = Data.filled(64, { o in
        privateKey.withCBytes { k, _ in digest.withCBytes { d, _ in seed.withCBytes { s, _ in oidccaep_secp256k1_sign(k, d, s, o) } } }
    }) else { throw OIDCError(kind: .general, "ES256K signing failed", code: "invalid_key") }
    return sig
}

// MARK: - Key agreement and KEMs

func x448PublicKey(_ privateKey: Data) -> Data {
    Data.filled(56) { o in privateKey.withCBytes { k, _ in oidccaep_x448_public_key(o, k) }; return 1 }!
}

/// X448(priv, peer); nil for a small-order peer key.
func x448(privateKey: Data, peer: Data) -> Data? {
    guard privateKey.count == 56, peer.count == 56 else { return nil }
    return Data.filled(56) { o in privateKey.withCBytes { k, _ in peer.withCBytes { p, _ in oidccaep_x448(o, k, p) } } }
}

/// The ML-KEM parameter sets (FIPS 203) with their key and ciphertext sizes.
enum MLKEM: Int32, Sendable {
    case mlkem512 = 512, mlkem768 = 768, mlkem1024 = 1024

    var publicKeySize: Int { switch self { case .mlkem512: return 800; case .mlkem768: return 1184; case .mlkem1024: return 1568 } }
    var privateKeySize: Int { switch self { case .mlkem512: return 1632; case .mlkem768: return 2400; case .mlkem1024: return 3168 } }
    var ciphertextSize: Int { switch self { case .mlkem512: return 768; case .mlkem768: return 1088; case .mlkem1024: return 1568 } }

    /// The (encapsulation, decapsulation) keys of the 64-octet seed d || z (ML-KEM.KeyGen_internal).
    func keyPair(seed: Data) -> (publicKey: Data, privateKey: Data)? {
        guard seed.count == 64 else { return nil }
        var pk = Data(count: publicKeySize), sk = Data(count: privateKeySize)
        let ok = pk.withUnsafeMutableBytes { p in sk.withUnsafeMutableBytes { s in seed.withCBytes { d, _ in
            oidccaep_mlkem_keypair(rawValue, p.bindMemory(to: UInt8.self).baseAddress, s.bindMemory(to: UInt8.self).baseAddress, d)
        } } }
        return ok == 1 ? (pk, sk) : nil
    }

    /// ML-KEM.Decaps; nil only for a ciphertext of the wrong size (a bad one gives the implicit-rejection secret).
    func decapsulate(privateKey: Data, ciphertext: Data) -> Data? {
        guard privateKey.count == privateKeySize, ciphertext.count == ciphertextSize else { return nil }
        return Data.filled(32) { o in ciphertext.withCBytes { c, _ in privateKey.withCBytes { k, _ in oidccaep_mlkem_decaps(rawValue, o, c, k) } } }
    }

    /// ML-KEM.Encaps with fresh randomness: (ciphertext, shared secret). For senders and tests; this library only decrypts.
    func encapsulate(publicKey: Data) -> (ciphertext: Data, sharedSecret: Data)? {
        guard publicKey.count == publicKeySize else { return nil }
        let coins = secureRandom(32)
        var ct = Data(count: ciphertextSize), ss = Data(count: 32)
        let ok = ct.withUnsafeMutableBytes { c in ss.withUnsafeMutableBytes { s in publicKey.withCBytes { p, _ in coins.withCBytes { r, _ in
            oidccaep_mlkem_encaps(rawValue, c.bindMemory(to: UInt8.self).baseAddress, s.bindMemory(to: UInt8.self).baseAddress, p, r)
        } } } }
        return ok == 1 ? (ct, ss) : nil
    }
}

// MARK: - DER

/// The few DER structures this library reads and writes.
enum DER {
    /// One TLV: tag, contents, and what follows it.
    static func read(_ data: Data) -> (tag: UInt8, contents: Data, rest: Data)? {
        let b = [UInt8](data)
        guard b.count >= 2 else { return nil }
        var i = 1, length = 0
        if b[i] & 0x80 == 0 {
            length = Int(b[i]); i += 1
        } else {
            let n = Int(b[i] & 0x7F); i += 1
            guard n >= 1, n <= 4, b.count >= i + n else { return nil }
            for _ in 0..<n { length = length << 8 | Int(b[i]); i += 1 }
        }
        guard b.count >= i + length else { return nil }
        return (b[0], Data(b[i..<(i + length)]), Data(b[(i + length)...]))
    }

    /// The elements of a SEQUENCE's contents.
    static func elements(_ contents: Data) -> [(tag: UInt8, contents: Data)]? {
        var out: [(UInt8, Data)] = [], rest = contents
        while !rest.isEmpty {
            guard let e = read(rest) else { return nil }
            out.append((e.tag, e.contents))
            rest = e.rest
        }
        return out
    }

    static func tlv(_ tag: UInt8, _ contents: Data) -> Data {
        var out = Data([tag])
        let n = contents.count
        if n < 0x80 {
            out.append(UInt8(n))
        } else {
            var len = [UInt8](), v = n
            while v > 0 { len.insert(UInt8(v & 0xFF), at: 0); v >>= 8 }
            out.append(0x80 | UInt8(len.count))
            out.append(contentsOf: len)
        }
        out.append(contents)
        return out
    }

    /// A non-negative INTEGER from big-endian octets.
    static func integer(_ value: Data) -> Data {
        var v = [UInt8](value)
        while v.count > 1, v[0] == 0 { v.removeFirst() }
        if v.isEmpty { v = [0] }
        if v[0] & 0x80 != 0 { v.insert(0, at: 0) }
        return tlv(0x02, Data(v))
    }

    static func sequence(_ items: [Data]) -> Data { tlv(0x30, items.reduce(Data(), +)) }

    /// An INTEGER's contents as unsigned big-endian octets (no sign octet).
    static func unsigned(_ contents: Data) -> Data {
        var v = [UInt8](contents)
        while v.count > 1, v[0] == 0 { v.removeFirst() }
        return Data(v)
    }

    /// Left-pads (or trims leading zeros of) `value` to `size` octets.
    static func fixed(_ value: Data, _ size: Int) -> Data {
        let v = unsigned(value)
        if v.count >= size { return Data(v.suffix(size)) }
        return Data(count: size - v.count) + v
    }

    /// An RFC 3279 Ecdsa-Sig-Value from r || s.
    static func ecdsaSignature(raw: Data) -> Data {
        let half = raw.count / 2
        return sequence([integer(raw.prefix(half)), integer(raw.suffix(half))])
    }

    static let secp256r1OID = Data([0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07])
    static let secp384r1OID = Data([0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22])

    /// RFC 5915 ECPrivateKey with the curve OID and no public key.
    static func ecPrivateKey(_ d: Data, curveOID: Data) -> Data {
        sequence([integer(Data([1])), tlv(0x04, d), tlv(0xA0, curveOID)])
    }

    /// The private scalar of an RFC 5915 ECPrivateKey.
    static func ecPrivateScalar(_ der: Data) -> Data? {
        guard let seq = read(der), seq.tag == 0x30, seq.rest.isEmpty, let e = elements(seq.contents), e.count >= 2,
              e[0].tag == 0x02, e[0].contents == Data([1]), e[1].tag == 0x04 else { return nil }
        return e[1].contents
    }

    /// The members of an RSA private key in PKCS #1 (RSAPrivateKey) or PKCS #8 (PrivateKeyInfo around it):
    /// n, e, d, p, q, dp, dq, qi.
    static func rsaPrivateKey(_ der: Data) -> [Data]? {
        guard let seq = read(der), seq.tag == 0x30, let e = elements(seq.contents) else { return nil }
        if e.count == 3, e[1].tag == 0x30, e[2].tag == 0x04 { return rsaPrivateKey(e[2].contents) }   // PKCS #8
        guard e.count >= 9, e.prefix(9).allSatisfy({ $0.tag == 0x02 }) else { return nil }
        return e[1..<9].map { unsigned($0.contents) }
    }

    /// A PKCS #1 RSAPrivateKey from n, e, d, p, q, dp, dq, qi.
    static func rsaPrivateKey(members: [Data]) -> Data {
        sequence([integer(Data([0]))] + members.map(integer))
    }
}

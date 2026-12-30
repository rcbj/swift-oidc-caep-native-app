// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#if canImport(CryptoKit) && canImport(Security)
import CryptoKit
import Foundation
import Security

/// OPT-IN: a token cache key kept in the Keychain, so entries encrypted with it (in ``KeychainTokenStore``, or
/// any persistent store) stay readable across launches on this device and nowhere else. Off by default because
/// it needs what `swift run` and an unsigned app may lack: a code signature the Keychain can tie the item to, and
/// for the data protection keychain a `keychain-access-groups` entitlement. When it cannot read or create its
/// key, every cache operation fails with `cache_key_unavailable`, naming the cause.
///
/// The item is a generic password, never synchronised (`kSecAttrSynchronizable` false).
/// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` is set only with `useDataProtectionKeychain: true`: the login
/// keychain (the default, which needs no entitlement) ignores accessibility classes, so there the item is
/// protected as the login keychain is and can move with it (a keychain file copied to another Mac). The Secure
/// Enclave wrapping below is what ties the key to this Mac there.
///
/// With ``SecureEnclaveWrapping/ifAvailable`` (the default) or ``SecureEnclaveWrapping/required``, the 32-octet
/// key is stored only wrapped (ECIES: P-256 ECDH with a `SecureEnclave.P256.KeyAgreement` key, HKDF-SHA-256,
/// AES-GCM), so reading the item yields nothing usable off this Mac's Secure Enclave. **With `.ifAvailable`, a Mac
/// without a Secure Enclave, or a build the Secure Enclave refuses (unsigned), gets the key stored unwrapped in the
/// item, with one warning**, and an item already stored unwrapped is used as it is. `.required` refuses both:
/// it never creates nor accepts an unwrapped item.
///
/// ```swift
/// let options = AccountManagerOptions(cache: TokenCacheOptions(keyProvider: KeychainCacheKeyProvider()))
/// ```
public actor KeychainCacheKeyProvider: CacheKeyProvider, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public enum SecureEnclaveWrapping: Sendable {
        /// Wrap with the Secure Enclave when the Mac has one and it creates a key; otherwise keep the key in the
        /// Keychain item unwrapped (with a warning).
        case ifAvailable
        /// Wrap with the Secure Enclave, or fail with `cache_key_unavailable`.
        case required
        /// Keep the key in the Keychain item unwrapped.
        case never
    }

    private let service: String
    private let account: String
    private let accessGroup: String?
    private let useDataProtectionKeychain: Bool
    private let wrapping: SecureEnclaveWrapping
    private var loaded: (enc: CacheKey, index: SymmetricKey)?

    public init(service: String = defaultKeychainService("cache-key"), account: String = "token-cache-key", accessGroup: String? = nil,
                useDataProtectionKeychain: Bool = false, secureEnclave: SecureEnclaveWrapping = .ifAvailable) {
        self.service = service
        self.account = account
        self.accessGroup = accessGroup
        self.useDataProtectionKeychain = useDataProtectionKeychain
        wrapping = secureEnclave
    }

    public nonisolated var description: String { "KeychainCacheKeyProvider(service: \(service), account: \(account), key: <redacted>)" }
    public nonisolated var debugDescription: String { description }
    public nonisolated var customMirror: Mirror { Mirror(self, children: ["service": service, "account": account, "key": "<redacted>"]) }

    public func current() throws -> CacheKey { try keys().enc }
    public func byId(_ kid: String) throws -> CacheKey? { let k = try keys().enc; return k.kid == kid ? k : nil }
    public func indexKey() throws -> SymmetricKey { try keys().index }

    /// Deletes the key: every entry written with it becomes unreadable (everyone signs in again).
    public func delete() throws {
        loaded = nil
        let status = SecItemDelete(query() as CFDictionary)
        if status != errSecSuccess && status != errSecItemNotFound { throw failure("delete", status) }
    }

    private func keys() throws -> (enc: CacheKey, index: SymmetricKey) {
        if let loaded { return loaded }
        var master = try loadMaster() ?? createMaster()
        defer { wipe(&master) }
        let ikm = SymmetricKey(data: master)
        let salt = Data(SecureCache.aadLabel.utf8)
        let enc = HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, salt: salt, info: Data("encryption".utf8), outputByteCount: 32)
        let index = HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, salt: salt, info: Data("slot-index".utf8), outputByteCount: 32)
        let kid = "kc-" + Base64URL.encode(Data(SHA256.hash(data: Data(HMAC<SHA256>.authenticationCode(for: Data("kid".utf8), using: index)))).prefix(9))
        let result = (try CacheKey(kid: kid, key: enc), index)
        loaded = result
        return result
    }

    // MARK: The item

    private func loadMaster() throws -> Data? {
        var q = query()
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else { throw failure("read", status) }
        guard let o = try? JSONValue.parseObject(data) else { throw unavailable("its Keychain item is not one this library wrote") }
        if let raw = o.string("key").flatMap(Base64URL.decode), raw.count == 32 {
            guard wrapping != .required else {
                throw unavailable("its Keychain item holds the key unwrapped, and secureEnclave is .required (delete() it to make a wrapped one)")
            }
            return raw
        }
        guard let se = o.string("se").flatMap(Base64URL.decode), let epk = o.string("epk").flatMap(Base64URL.decode),
              let box = o.string("box").flatMap(Base64URL.decode) else { throw unavailable("its Keychain item is not one this library wrote") }
        do {
            let enclaveKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: se)
            let wrap = try Self.wrappingKey(enclaveKey.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: epk)))
            return try AES.GCM.open(AES.GCM.SealedBox(combined: box), using: wrap)
        } catch {
            throw unavailable("the Secure Enclave could not unwrap it (\(error.localizedDescription))")
        }
    }

    private func createMaster() throws -> Data {
        let master = secureRandom(32)
        var item: JSONObject = ["key": .string(Base64URL.encode(master))]
        if wrapping != .never {
            do {
                guard SecureEnclave.isAvailable else { throw unavailable("this Mac has no Secure Enclave") }
                let enclaveKey = try SecureEnclave.P256.KeyAgreement.PrivateKey()
                let ephemeral = P256.KeyAgreement.PrivateKey()
                let wrap = try Self.wrappingKey(ephemeral.sharedSecretFromKeyAgreement(with: enclaveKey.publicKey))
                guard let box = try AES.GCM.seal(master, using: wrap).combined else { throw unavailable("AES-GCM gave no combined form") }
                item = ["se": .string(Base64URL.encode(enclaveKey.dataRepresentation)),
                        "epk": .string(Base64URL.encode(ephemeral.publicKey.x963Representation)),
                        "box": .string(Base64URL.encode(box))]
            } catch {
                if wrapping == .required { throw unavailable("the Secure Enclave could not wrap it (\(error.localizedDescription))") }
                OIDCLog.log(.warning, "KeychainCacheKeyProvider: the Secure Enclave could not wrap the token cache key; it is kept in the Keychain unwrapped.")
            }
        }
        var add = query()
        add[kSecValueData as String] = try JSONValue.object(item).jsonData()
        add[kSecAttrSynchronizable as String] = false
        if useDataProtectionKeychain { add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly }
        let status = SecItemAdd(add as CFDictionary, nil)
        if status == errSecDuplicateItem, let raced = try loadMaster() { return raced }
        guard status == errSecSuccess else { throw failure("create", status) }
        return master
    }

    private static func wrappingKey(_ secret: SharedSecret) -> SymmetricKey {
        secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(SecureCache.aadLabel.utf8), sharedInfo: Data("cache-key-wrap".utf8), outputByteCount: 32)
    }

    private func query() -> [String: Any] {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account]
        if let accessGroup { q[kSecAttrAccessGroup as String] = accessGroup }
        if useDataProtectionKeychain { q[kSecUseDataProtectionKeychain as String] = true }
        return q
    }

    private func failure(_ action: String, _ status: OSStatus) -> OIDCError {
        let message = SecCopyErrorMessageString(status, nil) as String? ?? "OSStatus \(status)"
        return unavailable("the Keychain \(action) failed: \(message). It needs a signed app (and, for the data protection keychain, a keychain-access-groups entitlement)")
    }

    private func unavailable(_ why: String) -> OIDCError {
        OIDCError(kind: .general, "KeychainCacheKeyProvider: no token cache key: \(why)", code: "cache_key_unavailable")
    }
}
#endif

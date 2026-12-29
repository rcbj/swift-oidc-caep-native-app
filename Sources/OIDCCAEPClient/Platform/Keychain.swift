// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#if canImport(Security)
import Foundation
import Security

/// One lock per Keychain item (service, access group, account) for the whole process, so that every
/// ``KeychainItems`` naming an item — every ``KeychainTokenStore`` instance, however many `defaultTokenStore()`
/// made — serialises its reads and writes of it, and a compare-and-set is atomic across them.
private let keychainItemLocks = Locked<[String: NSLock]>([:])

/// Generic-password items of one Keychain service.
struct KeychainItems: Sendable {
    let service: String
    let accessGroup: String?
    let useDataProtectionKeychain: Bool

    private func withItemLock<T>(_ account: String, _ body: () throws -> T) rethrows -> T {
        let name = [service, accessGroup ?? "", useDataProtectionKeychain ? "dp" : "file", account].joined(separator: "\u{0}")
        let lock = keychainItemLocks.withLock { locks -> NSLock in
            if let held = locks[name] { return held }
            let made = NSLock()
            locks[name] = made
            return made
        }
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    private func query(_ account: String) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let accessGroup { q[kSecAttrAccessGroup as String] = accessGroup }
        if useDataProtectionKeychain { q[kSecUseDataProtectionKeychain as String] = true }
        return q
    }

    func get(_ account: String) throws -> Data? {
        try withItemLock(account) { try getUnlocked(account) }
    }

    func set(_ account: String, _ value: Data) throws {
        try withItemLock(account) {
            try setUnlocked(account, value)
            settle(account, value)
        }
    }

    func delete(_ account: String) throws {
        try withItemLock(account) {
            try deleteUnlocked(account)
            settle(account, nil)
        }
    }

    /// Waits (briefly, holding the item's lock) until a read returns what was just written. The file-based login
    /// keychain can answer a read made right after an update with the value before it, and a compare-and-set
    /// that read it would succeed against a value already replaced. Bounded: about 200 ms at most.
    private func settle(_ account: String, _ written: Data?) {
        for _ in 0..<100 {
            if (try? getUnlocked(account)) == written { return }
            usleep(2_000)
        }
    }

    /// Writes `next` (deletes when nil) only if the item is exactly `expected` (absent when nil). Atomic among
    /// every user of the item in this process; another process using the same item is not serialised.
    func compareAndSet(_ account: String, expected: Data?, _ next: Data?) throws -> Bool {
        try withItemLock(account) {
            guard try getUnlocked(account) == expected else { return false }
            if let next { try setUnlocked(account, next) } else { try deleteUnlocked(account) }
            settle(account, next)
            return true
        }
    }

    private func getUnlocked(_ account: String) throws -> Data? {
        var q = query(account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        try check(status, "read")
        return result as? Data
    }

    private func setUnlocked(_ account: String, _ value: Data) throws {
        var attributes: [String: Any] = [kSecValueData as String: value]
        if useDataProtectionKeychain { attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly }
        let status = SecItemUpdate(query(account) as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            var add = query(account)
            for (k, v) in attributes { add[k] = v }
            try check(SecItemAdd(add as CFDictionary, nil), "write")
        } else {
            try check(status, "write")
        }
    }

    private func deleteUnlocked(_ account: String) throws {
        let status = SecItemDelete(query(account) as CFDictionary)
        if status != errSecItemNotFound { try check(status, "delete") }
    }

    private func check(_ status: OSStatus, _ action: String) throws {
        guard status != errSecSuccess else { return }
        let message = SecCopyErrorMessageString(status, nil) as String? ?? "OSStatus \(status)"
        throw OIDCError(kind: .general, "Keychain \(action) failed: \(message)", code: "keychain_error")
    }
}

/// Tokens (and an ``AccountManager``'s account list) in the Keychain, as generic-password items of one
/// service. They survive relaunches, so every signed-in account stays signed in.
///
/// Pair it with DPoP (ideally ``SecureEnclaveKeyStore``): a DPoP-bound refresh token is useless without the
/// key it is bound to.
public actor KeychainTokenStore: TokenStore {
    private let items: KeychainItems

    /// - Parameters:
    ///   - service: The Keychain service the items are stored under.
    ///   - accessGroup: A Keychain access group shared with other apps of the same team.
    ///   - useDataProtectionKeychain: Use the data protection keychain (needs a signed app with a
    ///     `keychain-access-groups` entitlement on macOS). Default: the login keychain.
    public init(service: String = defaultKeychainService("tokens"), accessGroup: String? = nil, useDataProtectionKeychain: Bool = false) {
        items = KeychainItems(service: service, accessGroup: accessGroup, useDataProtectionKeychain: useDataProtectionKeychain)
    }

    public func get(_ key: String) throws -> Data? { try items.get(key) }
    public func set(_ key: String, _ value: Data) throws { try items.set(key, value) }
    public func delete(_ key: String) throws { try items.delete(key) }
    /// Atomic among every `KeychainTokenStore` in this process that names the same item (a process-wide lock per
    /// service, access group and account). The Keychain has no conditional write, so two processes sharing one
    /// service are not serialised.
    public func compareAndSet(_ key: String, expected: Data?, _ next: Data?) throws -> Bool {
        try items.compareAndSet(key, expected: expected, next)
    }
    public nonisolated var isPersistent: Bool { true }
    /// The Keychain encrypts its items at rest. Set ``TokenCacheOptions/keyProvider`` (e.g. `KeychainCacheKeyProvider`)
    /// to encrypt them as well.
    public nonisolated var protectsEntriesAtRest: Bool { true }
}

/// A software DPoP key (``SoftwareSigner``, any of ``dpopAlgorithms``) whose private JWK is kept in the Keychain. Use
/// it where the Secure Enclave is unavailable, or for an algorithm it cannot hold (anything but ES256, post-quantum
/// keys included); ``SecureEnclaveKeyStore`` keeps a P-256 key nothing can read out, this store a key the app's
/// process can.
public actor KeychainKeyStore: DPoPKeyStore {
    private let items: KeychainItems
    private let account: String

    public init(service: String = defaultKeychainService("dpop"), account: String = "dpop-key", accessGroup: String? = nil, useDataProtectionKeychain: Bool = false) {
        items = KeychainItems(service: service, accessGroup: accessGroup, useDataProtectionKeychain: useDataProtectionKeychain)
        self.account = account
    }

    public func load(alg: String) throws -> (any JWSSigner)? {
        guard let data = try items.get(account), let saved = try? JSONValue.parseObject(data) else { return nil }
        // Earlier versions kept {"alg", "key": raw EC private key}; now the private JWK.
        if saved["kty"] == nil {
            guard saved.string("alg") == alg, let raw = saved.string("key").flatMap(Base64URL.decode) else { return nil }
            return try SoftwareECSigner(alg: alg, rawPrivateKey: raw)
        }
        guard let signer = try? SoftwareSigner(jwk: saved), signer.alg == alg else { return nil }
        return signer
    }

    public func create(alg: String) throws -> any JWSSigner {
        let signer = try SoftwareSigner.generate(alg: alg)
        try items.set(account, try JSONValue.object(signer.privateJWK).jsonData())
        return signer
    }

    public func delete() throws { try items.delete(account) }
    public nonisolated var supportedAlgorithms: [String] { dpopAlgorithms }
    public nonisolated var isExtractable: Bool { true }
}
#endif

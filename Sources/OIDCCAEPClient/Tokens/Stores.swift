// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import Foundation

/// Where tokens (and an ``AccountManager``'s account list) are kept: opaque values by key.
///
/// ``MemoryTokenStore`` keeps nothing past the process. ``KeychainTokenStore`` (Apple platforms) keeps the
/// values in the Keychain, so a relaunch keeps every signed-in account.
///
/// ``TokenManager`` and ``AccountManager`` never name a slot by an account key and, with a cache key, never write
/// a token in the clear: see ``TokenCacheOptions`` and `Documentation/token-cache.md`.
public protocol TokenStore: Sendable {
    func get(_ key: String) async throws -> Data?
    func set(_ key: String, _ value: Data) async throws
    func delete(_ key: String) async throws
    /// Whether values outlive the process. A persistent store without DPoP logs a warning.
    var isPersistent: Bool { get }
    /// Writes `next` (deletes the entry when nil) only if the entry is exactly `expected` now (absent when nil),
    /// and says whether it did. The default reads, compares and writes: it is atomic only if the store is used
    /// by one task at a time. Implement it atomically in a store several processes share (a transaction, a
    /// conditional write).
    func compareAndSet(_ key: String, expected: Data?, _ next: Data?) async throws -> Bool
    /// The cache key the store comes with, used when ``TokenCacheOptions/keyProvider`` is nil. Default nil.
    var defaultCacheKeyProvider: (any CacheKeyProvider)? { get }
    /// The store encrypts what it holds itself (the Keychain), so no warning is logged when it has no cache key.
    /// Default false.
    var protectsEntriesAtRest: Bool { get }
}

extension TokenStore {
    public var isPersistent: Bool { true }
    public var defaultCacheKeyProvider: (any CacheKeyProvider)? { nil }
    public var protectsEntriesAtRest: Bool { false }

    public func compareAndSet(_ key: String, expected: Data?, _ next: Data?) async throws -> Bool {
        guard try await get(key) == expected else { return false }
        if let next { try await set(key, next) } else { try await delete(key) }
        return true
    }

    func getJSON(_ key: String) async throws -> JSONObject? {
        guard let data = try await get(key) else { return nil }
        return try? JSONValue.parseObject(data)
    }

    func setJSON(_ key: String, _ value: JSONObject) async throws {
        try await set(key, try JSONValue.object(value).jsonData())
    }
}

/// Where tokens are cached unless an app says otherwise: the platform's secure storage when it has one
/// (the Keychain, ``KeychainTokenStore``, on macOS and iOS), and memory (``MemoryTokenStore``) otherwise.
public func defaultTokenStore(service: String = defaultKeychainService("tokens")) -> any TokenStore {
    #if canImport(Security)
    return KeychainTokenStore(service: service)
    #else
    return MemoryTokenStore()
    #endif
}

/// A Keychain service name of this app's own: `<bundle id>.oidc-<purpose>` (or `oidc-caep-client.<purpose>`
/// for a binary without a bundle id), so two apps using the library never share items.
public func defaultKeychainService(_ purpose: String) -> String {
    Bundle.main.bundleIdentifier.map { "\($0).oidc-\(purpose)" } ?? "oidc-caep-client.\(purpose)"
}

/// Tokens in memory only: nothing persists, so a relaunch means signing in again (or resuming silently
/// with `prompt=none` while the provider's session lasts).
///
/// Every entry ``TokenManager`` and ``AccountManager`` write here is encrypted (AES-256-GCM) with a random key the
/// store generates when it is created and holds in memory only (``defaultCacheKeyProvider``), so a memory dump
/// shows no token in the clear unless it also finds that key. ``compareAndSet(_:expected:_:)`` is atomic.
public actor MemoryTokenStore: TokenStore {
    private var values: [String: Data] = [:]
    private nonisolated let cacheKey = MemoryCacheKeyProvider()
    public init() {}
    public func get(_ key: String) -> Data? { values[key] }
    public func set(_ key: String, _ value: Data) { values[key] = value }
    public func delete(_ key: String) {
        if var old = values.removeValue(forKey: key) { wipe(&old) }
    }
    public func compareAndSet(_ key: String, expected: Data?, _ next: Data?) -> Bool {
        guard values[key] == expected else { return false }
        if let next { values[key] = next } else { delete(key) }
        return true
    }
    public var keys: [String] { Array(values.keys) }
    public nonisolated var isPersistent: Bool { false }
    public nonisolated var defaultCacheKeyProvider: (any CacheKeyProvider)? { cacheKey }
}

/// One authorization request in progress: what the callback needs to check the response and redeem the code.
public struct AuthorizationTransaction: Codable, Sendable, Equatable {
    public var state: String
    public var nonce: String
    public var codeVerifier: String
    public var redirectURI: String
    public var maxAge: Int?
    public var acrValues: String?
    public var expectedSub: String?
    public var context: JSONValue?
    public var issuer: String
    public var clientID: String
    /// When the request was created (seconds since 1970).
    public var createdAt: TimeInterval
}

/// A logout request in progress (RP-Initiated Logout), kept to check the `state` it returns with.
public struct LogoutTransaction: Codable, Sendable, Equatable {
    public var state: String
    public var context: JSONValue?
    public var createdAt: TimeInterval
}

/// Authorization and logout transactions between the request and its callback, keyed by `state`. `take`
/// removes the entry as it reads it, so each transaction (and therefore each response) is used once.
///
/// A native app receives the callback in the same process that made the request, so the default,
/// ``MemoryTransactionStore``, is enough.
public protocol TransactionStore: Sendable {
    func set(_ id: String, _ value: Data) async
    /// Reads and removes a transaction.
    func take(_ id: String) async -> Data?
    /// Removes transactions created before `cutoff` (abandoned sign-ins).
    func sweep(createdBefore cutoff: Date) async
}

/// Transactions in memory.
public actor MemoryTransactionStore: TransactionStore {
    private var values: [String: (data: Data, at: Date)] = [:]
    public init() {}
    public func set(_ id: String, _ value: Data) { values[id] = (value, Date()) }
    public func take(_ id: String) -> Data? {
        guard !id.isEmpty else { return nil }
        return values.removeValue(forKey: id)?.data
    }
    public func sweep(createdBefore cutoff: Date) {
        values = values.filter { $0.value.at >= cutoff }
    }
}

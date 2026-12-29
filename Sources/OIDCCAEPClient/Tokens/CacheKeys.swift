// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import Crypto
import Foundation

/// One AES-256-GCM key for the token cache, named by `kid`. Its `description` never shows the key.
public struct CacheKey: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public let kid: String
    public let key: SymmetricKey

    /// `key` must be 256 bits.
    public init(kid: String, key: SymmetricKey) throws {
        guard key.bitCount == 256 else { throw OIDCError.usage("A token cache key must be 256 bits (it is \(key.bitCount))") }
        guard !kid.isEmpty else { throw OIDCError.usage("A token cache key needs a kid") }
        self.kid = kid
        self.key = key
    }

    public var description: String { "CacheKey(kid: \(kid), key: <redacted>)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["kid": kid, "key": "<redacted>"]) }
}

/// Where the token cache's keys come from (see `Documentation/token-cache.md`).
///
/// - ``current()`` is the key new entries are written with.
/// - ``byId(_:)`` finds the key an entry was written with, so after a rotation the older entries stay readable
///   until they expire. Nil: the entry cannot be read, and is treated as no session.
/// - ``indexKey()`` is the HMAC-SHA-256 key slot names are made with. It must stay the same across rotations,
///   or every entry is lost.
///
/// Built in: ``MemoryCacheKeyProvider`` (a random key for the life of the process; ``MemoryTokenStore``'s own),
/// ``StaticCacheKeyProvider`` (keys from the app's configuration), ``CallbackCacheKeyProvider`` (a KMS or any
/// other source the app reaches), and on Apple platforms `KeychainCacheKeyProvider` (opt-in).
public protocol CacheKeyProvider: Sendable {
    func current() async throws -> CacheKey
    func byId(_ kid: String) async throws -> CacheKey?
    func indexKey() async throws -> SymmetricKey
}

/// Random keys generated when the provider is created and held in memory only: never written anywhere, never
/// exported, never logged. Entries written with them cannot be read by any other process, or after a relaunch.
public final class MemoryCacheKeyProvider: CacheKeyProvider, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable,
                                           @unchecked Sendable {
    // Immutable after init; SymmetricKey is a value type whose bytes swift-crypto zeroes when freed.
    private let key: CacheKey
    private let index: SymmetricKey

    public init() {
        // swiftlint:disable:next force_try
        key = try! CacheKey(kid: "mem-" + Base64URL.encode(secureRandom(6)), key: SymmetricKey(size: .bits256))
        index = SymmetricKey(size: .bits256)
    }

    public func current() -> CacheKey { key }
    public func byId(_ kid: String) -> CacheKey? { kid == key.kid ? key : nil }
    public func indexKey() -> SymmetricKey { index }
    public var description: String { "MemoryCacheKeyProvider(kid: \(key.kid))" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["kid": key.kid]) }
}

/// Keys the application supplies, e.g. from its configuration or secret store: for a store several processes
/// (or launches) share. Rotate by adding a key and making it `currentKid`; keep the old one until the entries
/// written with it have expired (``TokenCacheOptions/absoluteLifetime``).
public struct StaticCacheKeyProvider: CacheKeyProvider, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    private let keys: [String: CacheKey]
    private let currentKid: String
    private let index: SymmetricKey

    /// - Parameters:
    ///   - currentKid: The key new entries are written with; must be in `keys`.
    ///   - keys: 32-octet AES keys by `kid`.
    ///   - indexKey: A 32-octet HMAC key for slot names. Keep it when rotating `keys`.
    public init(currentKid: String, keys: [String: Data], indexKey: Data) throws {
        guard keys[currentKid] != nil else { throw OIDCError.usage("StaticCacheKeyProvider: currentKid \(currentKid) is not one of the keys") }
        guard indexKey.count == 32 else { throw OIDCError.usage("StaticCacheKeyProvider: indexKey must be 32 octets") }
        var built: [String: CacheKey] = [:]
        for (kid, data) in keys {
            guard data.count == 32 else { throw OIDCError.usage("StaticCacheKeyProvider: key \(kid) must be 32 octets") }
            built[kid] = try CacheKey(kid: kid, key: SymmetricKey(data: data))
        }
        self.keys = built
        self.currentKid = currentKid
        index = SymmetricKey(data: indexKey)
    }

    public func current() -> CacheKey { keys[currentKid]! }
    public func byId(_ kid: String) -> CacheKey? { keys[kid] }
    public func indexKey() -> SymmetricKey { index }
    public var description: String { "StaticCacheKeyProvider(currentKid: \(currentKid), kids: \(keys.keys.sorted()))" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["currentKid": currentKid]) }
}

/// Keys from the application's own callbacks, e.g. a KMS that unwraps a data key. The library depends on no KMS
/// SDK: the callbacks are the app's. Cache what they return where the KMS is slow; they are called per entry.
public struct CallbackCacheKeyProvider: CacheKeyProvider, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    let currentKey: @Sendable () async throws -> CacheKey
    let keyById: @Sendable (String) async throws -> CacheKey?
    let index: @Sendable () async throws -> SymmetricKey

    public init(current: @escaping @Sendable () async throws -> CacheKey, byId: @escaping @Sendable (String) async throws -> CacheKey?,
                indexKey: @escaping @Sendable () async throws -> SymmetricKey) {
        currentKey = current
        keyById = byId
        index = indexKey
    }

    public func current() async throws -> CacheKey { try await currentKey() }
    public func byId(_ kid: String) async throws -> CacheKey? { try await keyById(kid) }
    public func indexKey() async throws -> SymmetricKey { try await index() }
    public var description: String { "CallbackCacheKeyProvider(keys: <redacted>)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["keys": "<redacted>"]) }
}

/// Token cache settings shared by ``TokenManager`` and ``AccountManager``. Every default needs nothing outside
/// the process.
public struct TokenCacheOptions: Sendable {
    /// The keys entries are encrypted with. Nil (the default): the store's own (``MemoryTokenStore`` has a random
    /// in-memory key); a store with none (``KeychainTokenStore``, or the app's own) keeps its entries unencrypted
    /// as before — the Keychain encrypts them at rest itself; an app's store gets one warning.
    public var keyProvider: (any CacheKeyProvider)?
    /// Seconds since an entry was last read after which it is no session. Default 24 hours; 0 turns it off.
    public var idleTimeout: TimeInterval
    /// Seconds since sign-in after which an entry is no session, whatever its refreshes. Default 30 days; 0 turns it off.
    public var absoluteLifetime: TimeInterval

    public init(keyProvider: (any CacheKeyProvider)? = nil, idleTimeout: TimeInterval = 86_400, absoluteLifetime: TimeInterval = 30 * 86_400) {
        self.keyProvider = keyProvider
        self.idleTimeout = idleTimeout
        self.absoluteLifetime = absoluteLifetime
    }
}

/// Overwrites the bytes of `data` with zeros. Best effort: copies Swift made earlier are not reached.
func wipe(_ data: inout Data) {
    data.withUnsafeMutableBytes { raw in
        guard let base = raw.baseAddress else { return }
        memset(base, 0, raw.count)
    }
}

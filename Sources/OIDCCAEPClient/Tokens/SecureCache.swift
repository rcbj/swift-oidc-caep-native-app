// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import Crypto
import Foundation

/// One entry as read: what was stored, and the exact bytes it was read as (the version a compare-and-set
/// names).
struct CacheEntry: Sendable {
    var payload: Data
    let raw: Data
    /// When the session was written (a sign-in). Nil when unknown: an entry adopted from an earlier version,
    /// which recorded none. Never stamped with the time it was read.
    let createdAt: Double?
    /// Where the absolute lifetime counts from: `createdAt`, or when an entry of unknown age was adopted.
    let lifetimeStart: Double
    let lastUsedAt: Double
}

enum CacheRead: Sendable {
    case none
    /// Past its idle timeout or absolute lifetime; it has been deleted.
    case expired
    /// Written with a key this process does not have (yet, or any longer). Not a session here, and not to be
    /// deleted or written over: a process holding that key still reads it.
    case unreadable
    case entry(CacheEntry)
}

/// What every ``TokenManager`` and ``AccountManager`` entry goes through on its way to a ``TokenStore``:
///
/// - the slot is `c1.` + base64url(HMAC-SHA-256(indexKey, namespace LF key)), or SHA-256 without a key provider,
///   so a store never holds an account key;
/// - the value is a record `{ w, createdAt, lastUsedAt, value }` (`adoptedAt` instead of `createdAt` for an
///   entry an earlier version wrote, whose age is unknown) (`w` a random write id, so every write's
///   bytes differ and a compare-and-set never mistakes a later write for the one it read); with a key provider
///   it is sealed in `{ v: 1, kid, nonce, ct }` (AES-256-GCM, a fresh nonce per write, the additional data
///   binding it to its namespace, slot and kid);
/// - lifetimes are checked at the read, and `lastUsedAt` written back at most once a minute, by compare-and-set.
///
/// An entry that does not open (a wrong key, a forged or altered entry, plaintext where a key is configured) is
/// deleted and read as no session.
struct SecureCache: Sendable {
    static let aadLabel = "iya-token-cache/v1"
    static let touchInterval: Double = 60

    let store: any TokenStore
    let namespace: String
    let provider: (any CacheKeyProvider)?
    let idleTimeout: TimeInterval
    let absoluteLifetime: TimeInterval
    let now: @Sendable () -> Date

    func slot(_ key: String) async throws -> String {
        let input = Data("\(namespace)\n\(key)".utf8)
        if let provider {
            let mac = HMAC<SHA256>.authenticationCode(for: input, using: try await provider.indexKey())
            return "c1." + Base64URL.encode(Data(mac))
        }
        return "c1." + Base64URL.encode(Data(SHA256.hash(data: input)))
    }

    /// `touch`: this read is a use (the app asked for the entry), so it may move `lastUsedAt` on. A background
    /// refresh's reads are not, so they leave the idle timeout running.
    func read(_ key: String, touch: Bool = true) async throws -> CacheRead {
        let slot = try await slot(key)
        guard let raw = try await store.get(slot) else {
            try await adoptLegacy(key, slot: slot)
            return try await readSlot(slot, raw: try await store.get(slot), touch: touch)
        }
        return try await readSlot(slot, raw: raw, touch: touch)
    }

    private func readSlot(_ slot: String, raw: Data?, touch: Bool) async throws -> CacheRead {
        guard let raw else { return .none }
        // A key provider that fails (the Keychain locked, a KMS down) throws from open() and deletes nothing.
        let entry: CacheEntry
        switch try await open(slot, raw) {
        case .entry(let e):
            entry = e
        case .unknownKey:
            // Written with a key this process does not have (yet, or any longer): a miss, never a deletion, so a
            // rolling rotation in which some processes hold the new key first loses nobody's session.
            return .unreadable
        case .malformed:
            // Altered, forged, or plaintext where entries are encrypted: never accepted, and removed.
            _ = try? await store.compareAndSet(slot, expected: raw, nil)
            return .none
        }
        let t = now().timeIntervalSince1970
        if (absoluteLifetime > 0 && t - entry.lifetimeStart >= absoluteLifetime) || (idleTimeout > 0 && t - entry.lastUsedAt >= idleTimeout) {
            _ = try? await store.compareAndSet(slot, expected: raw, nil)
            return .expired
        }
        if touch, t - entry.lastUsedAt >= Self.touchInterval {
            // Cheap reads: one write a minute at most, and none at all when another write got there first.
            if let next = try? await seal(slot, payload: entry.payload, createdAt: entry.createdAt, adoptedAt: entry.lifetimeStart, lastUsedAt: t),
               (try? await store.compareAndSet(slot, expected: raw, next)) == true {
                return .entry(CacheEntry(payload: entry.payload, raw: next, createdAt: entry.createdAt, lifetimeStart: entry.lifetimeStart, lastUsedAt: t))
            }
        }
        return .entry(entry)
    }

    /// An entry written by an earlier version under the key itself. Without a key provider it is moved to its
    /// slot, so an upgrade keeps everyone signed in; with one it is deleted, since a plaintext entry is never
    /// accepted where entries are meant to be encrypted. Its creation time is unknown and stays unknown (an
    /// ending security event covers it); the absolute lifetime counts from the adoption.
    private func adoptLegacy(_ key: String, slot: String) async throws {
        guard var legacy = try? await store.get(key) else { return }
        defer { wipe(&legacy) }
        if provider == nil {
            let t = now().timeIntervalSince1970
            _ = try await store.compareAndSet(slot, expected: nil, try await seal(slot, payload: legacy, createdAt: nil, adoptedAt: t, lastUsedAt: t))
        }
        try? await store.delete(key)
    }

    /// Writes an entry whatever is there (a sign-in). `createdAt` nil: now.
    @discardableResult
    func write(_ key: String, _ payload: Data, createdAt: Double? = nil) async throws -> Data {
        let slot = try await slot(key)
        let t = now().timeIntervalSince1970
        let sealed = try await seal(slot, payload: payload, createdAt: createdAt ?? t, adoptedAt: nil, lastUsedAt: t)
        try await store.set(slot, sealed)
        return sealed
    }

    /// Replaces the entry read as `expected` (its `raw`), and nothing else: false when it was changed or deleted since.
    /// The entry keeps the `createdAt` and `lastUsedAt` given: a refresh is not a use.
    func replace(_ key: String, expected: CacheEntry, _ payload: Data) async throws -> Bool {
        let slot = try await slot(key)
        return try await store.compareAndSet(slot, expected: expected.raw,
                                             try await seal(slot, payload: payload, createdAt: expected.createdAt,
                                                            adoptedAt: expected.lifetimeStart, lastUsedAt: expected.lastUsedAt))
    }

    /// Deletes the entry read as `expected`, and nothing written since: false when it was changed or deleted.
    func remove(_ key: String, expected: Data) async throws -> Bool {
        try await store.compareAndSet(try await slot(key), expected: expected, nil)
    }

    func delete(_ key: String) async throws {
        try await store.delete(try await slot(key))
    }

    // MARK: The record and its envelope

    /// `adoptedAt` is written only when `createdAt` is nil.
    private func seal(_ slot: String, payload: Data, createdAt: Double?, adoptedAt: Double?, lastUsedAt: Double) async throws -> Data {
        var fields: JSONObject = [
            "w": .string(Base64URL.encode(secureRandom(12))),
            "lastUsedAt": .number(lastUsedAt),
            "value": .string(Base64URL.encode(payload)),
        ]
        if let createdAt { fields["createdAt"] = .number(createdAt) } else { fields["adoptedAt"] = .number(adoptedAt ?? lastUsedAt) }
        var record = try JSONValue.object(fields).jsonData()
        guard let provider else { return record }
        defer { wipe(&record) }
        let key = try await provider.current()
        let box = try AES.GCM.seal(record, using: key.key, nonce: AES.GCM.Nonce(), authenticating: Self.aad(namespace, slot, key.kid))
        return try JSONValue.object([
            "v": 1, "kid": .string(key.kid),
            "nonce": .string(Base64URL.encode(Data(box.nonce))),
            "ct": .string(Base64URL.encode(box.ciphertext + box.tag)),
        ]).jsonData()
    }

    enum Opened {
        case entry(CacheEntry)
        /// A well-formed envelope under a kid the provider does not know (or an envelope where no key is configured).
        case unknownKey
        /// Not an entry this cache wrote, or one whose tag does not verify.
        case malformed
    }

    /// Throws only when the key provider does.
    private func open(_ slot: String, _ raw: Data) async throws -> Opened {
        guard let outer = try? JSONValue.parseObject(raw) else { return .malformed }
        var record: Data
        if let provider {
            guard outer["v"]?.intValue == 1, let kid = outer.string("kid"),
                  let nonce = outer.string("nonce").flatMap(Base64URL.decode), nonce.count == 12,
                  let ct = outer.string("ct").flatMap(Base64URL.decode), ct.count >= 16 else { return .malformed }
            guard let key = try await provider.byId(kid) else { return .unknownKey }
            guard let box = try? AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: ct.dropLast(16), tag: ct.suffix(16)),
                  let opened = try? AES.GCM.open(box, using: key.key, authenticating: Self.aad(namespace, slot, kid)) else { return .malformed }
            record = opened
        } else {
            // Unencrypted by configuration; an envelope here was written with a key this cache is not given.
            if outer["v"] != nil, outer.string("kid") != nil { return .unknownKey }
            record = raw
        }
        defer { if provider != nil { wipe(&record) } }
        guard let o = try? JSONValue.parseObject(record), let start = o["createdAt"]?.doubleValue ?? o["adoptedAt"]?.doubleValue,
              let used = o["lastUsedAt"]?.doubleValue, let value = o.string("value").flatMap(Base64URL.decode) else { return .malformed }
        return .entry(CacheEntry(payload: value, raw: raw, createdAt: o["createdAt"]?.doubleValue, lifetimeStart: start, lastUsedAt: used))
    }

    /// The label, namespace, slot and kid, each with a four-octet big-endian length.
    static func aad(_ namespace: String, _ slot: String, _ kid: String) -> Data {
        var out = Data()
        for part in [aadLabel, namespace, slot, kid] {
            let bytes = Data(part.utf8)
            var length = UInt32(bytes.count).bigEndian
            out.append(Data(bytes: &length, count: 4))
            out.append(bytes)
        }
        return out
    }
}

/// One warning per process for an application store with no key provider.
let plaintextStoreWarned = Locked(false)

/// The key provider a store is used with: the one configured, else the store's own.
func resolveCacheKeyProvider(_ options: TokenCacheOptions, store: any TokenStore, owner: String) -> (any CacheKeyProvider)? {
    if let p = options.keyProvider { return p }
    if let p = store.defaultCacheKeyProvider { return p }
    if !store.protectsEntriesAtRest {
        let first = plaintextStoreWarned.withLock { warned -> Bool in
            defer { warned = true }
            return !warned
        }
        if first {
            OIDCLog.log(.warning, "\(owner): the token store has no cache key, so its entries are not encrypted. Set TokenCacheOptions.keyProvider (StaticCacheKeyProvider or CallbackCacheKeyProvider).")
        }
    }
    return nil
}

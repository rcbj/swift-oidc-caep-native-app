// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import Foundation

extension OIDCError {
    /// Any error as an ``OIDCError`` (kept as is when it already is one).
    static func wrap(_ error: Error) -> OIDCError {
        error as? OIDCError ?? OIDCError(kind: .general, error.localizedDescription, underlying: error)
    }
}

/// Caches token sets per key and keeps them fresh. By default they are cached in the Keychain on Apple
/// platforms and in memory elsewhere (``defaultTokenStore(service:)``).
///
/// - ``getTokenSet(_:forceRefresh:)`` always returns tokens valid for at least `refreshSkew`, refreshing on demand.
/// - With `autoRefresh` (the default), a timer refreshes each key's tokens `refreshSkew` before they expire.
/// - Concurrent refreshes of one key are merged into one token-endpoint call, and a refresh and a delete of
///   one key never interleave, so a rotating refresh token is never presented twice and revoked tokens are
///   never written back.
/// - ``set(_:_:schedule:)`` with `schedule: false`, and ``unschedule(_:)``, keep a key's tokens without
///   refreshing them.
/// - Entries are encrypted, named by a keyed hash and checked for their idle timeout and absolute lifetime at
///   every read (``TokenCacheOptions``). A refresh writes back by compare-and-set against the entry it read, so
///   it never brings back tokens deleted (signed out, revoked) while it ran, in this process or another one
///   sharing the store.
public actor TokenManager {
    public enum Event: Sendable {
        /// New tokens obtained with the refresh token.
        case refreshed(key: String, tokenSet: TokenSet)
        /// A refresh failed (the tokens are dropped when the grant is invalid).
        case refreshError(key: String, error: OIDCError)
        /// The key's tokens could not be renewed and were removed.
        case expired(key: String)
        /// The key's tokens were deleted with ``delete(_:revoke:)``.
        case removed(key: String)
    }

    public nonisolated let events = EventHub<Event>()
    public nonisolated let client: OIDCClient
    let store: any TokenStore
    let cache: SecureCache
    let refreshSkew: TimeInterval
    let autoRefresh: Bool
    let minRefreshDelay: TimeInterval
    let retryDelay: TimeInterval

    private var timers: [String: (id: UUID, task: Task<Void, Never>)] = [:]
    private var wanted: Set<String> = []
    private var inflight: [String: Task<TokenSet, Error>] = [:]
    private let locks = KeyedAsyncLock()

    public init(client: OIDCClient, store: any TokenStore = defaultTokenStore(), refreshSkew: TimeInterval = 60, autoRefresh: Bool = true,
                minRefreshDelay: TimeInterval = 1, retryDelay: TimeInterval = 5, cache: TokenCacheOptions = .init()) {
        let provider = resolveCacheKeyProvider(cache, store: store, owner: "TokenManager")
        self.init(client: client, store: store, provider: provider, cache: cache, refreshSkew: refreshSkew, autoRefresh: autoRefresh,
                  minRefreshDelay: minRefreshDelay, retryDelay: retryDelay)
    }

    init(client: OIDCClient, store: any TokenStore, provider: (any CacheKeyProvider)?, cache options: TokenCacheOptions, refreshSkew: TimeInterval,
         autoRefresh: Bool = true, minRefreshDelay: TimeInterval = 1, retryDelay: TimeInterval = 5) {
        self.client = client
        self.store = store
        let clock = client.options.now
        cache = SecureCache(store: store, namespace: "tokens", provider: provider, idleTimeout: options.idleTimeout,
                            absoluteLifetime: options.absoluteLifetime, now: clock)
        self.refreshSkew = refreshSkew
        self.autoRefresh = autoRefresh
        self.minRefreshDelay = minRefreshDelay
        self.retryDelay = retryDelay
    }

    private var now: Date { client.options.now() }

    /// Stores tokens for a key and (unless `schedule` is false) schedules their proactive refresh.
    @discardableResult
    public func set(_ key: String, _ tokenSet: TokenSet, schedule: Bool = true) async throws -> TokenSet {
        var data = try JSONValue.object(tokenSet.json).jsonData()
        defer { wipe(&data) }
        // A new sign-in: its absolute lifetime starts now.
        try await cache.write(key, data)
        if schedule { wanted.insert(key) } else { unschedule(key) }
        scheduleTimer(key, tokenSet)
        return tokenSet
    }

    /// Schedules the proactive refresh of the tokens already stored for `key`.
    public func schedule(_ key: String) async {
        wanted.insert(key)
        if let ts = try? await get(key) { scheduleTimer(key, ts) }
    }

    /// Stops refreshing `key`'s tokens in the background; they stay stored.
    public func unschedule(_ key: String) {
        wanted.remove(key)
        timers.removeValue(forKey: key)?.task.cancel()
    }

    /// The cached tokens (possibly expired) for `key`. Throws `cache_entry_unreadable` when the entry was
    /// written with a cache key this process does not have (during a key rotation): it is not a session here,
    /// and it is left alone for the processes that hold that key.
    public func get(_ key: String) async throws -> TokenSet? {
        try await read(key)?.tokenSet
    }

    /// The tokens for `key` without counting as a use (the idle timeout is left alone).
    func peek(_ key: String) async throws -> TokenSet? {
        try await read(key, touch: false)?.tokenSet
    }

    static func unreadable(_ key: String) -> OIDCError {
        OIDCError(kind: .general, "The cached entry for \(key) is under a cache key this process does not have", code: "cache_entry_unreadable")
    }

    /// The entry and the version it was read as. An expired entry is deleted, unscheduled and reported as
    /// `.expired`, and read as none. `touch` false: not a use (a background refresh), so the idle timeout runs on.
    private func read(_ key: String, touch: Bool = true) async throws -> (tokenSet: TokenSet, entry: CacheEntry)? {
        switch try await cache.read(key, touch: touch) {
        case .none:
            return nil
        case .unreadable:
            throw Self.unreadable(key)
        case .expired:
            unschedule(key)
            events.emit(.expired(key: key))
            return nil
        case .entry(var entry):
            defer { wipe(&entry.payload) }
            guard let json = try? JSONValue.parseObject(entry.payload), let ts = try? TokenSet(json: json) else { return nil }
            return (ts, entry)
        }
    }

    /// A usable access token for `key`, refreshing first if it is expired or about to expire. Prefer
    /// ``getTokenSet(_:forceRefresh:)`` when the token may be DPoP-bound: its `tokenType` decides the header.
    public func getAccessToken(_ key: String, forceRefresh: Bool = false) async throws -> String {
        try await getTokenSet(key, forceRefresh: forceRefresh).accessToken
    }

    /// The cached token set for `key`, refreshed first if the access token is (nearly) expired.
    public func getTokenSet(_ key: String, forceRefresh: Bool = false) async throws -> TokenSet {
        guard var ts = try await get(key) else { throw OIDCError(kind: .general, "No tokens cached for \(key)", code: "no_tokens") }
        if forceRefresh || ts.isExpired(skew: refreshSkew, now: now) {
            if ts.refreshToken != nil {
                ts = try await refresh(key)
            } else if ts.isExpired(now: now) {
                await drop(key, .expired(key: key))
                throw OIDCError(kind: .general, "Access token expired and no refresh_token is available", code: "token_expired")
            }
        }
        return ts
    }

    /// Refreshes the tokens for `key` now. Concurrent calls share one request.
    @discardableResult
    public func refresh(_ key: String) async throws -> TokenSet {
        if let running = inflight[key] { return try await running.value }
        // Cleared by the task itself, before its awaiters resume: a refresh asked for after this one finished
        // is a new refresh.
        let task = Task { () throws -> TokenSet in
            defer { self.inflight[key] = nil }
            return try await self.performRefresh(key)
        }
        inflight[key] = task
        return try await task.value
    }

    private func performRefresh(_ key: String) async throws -> TokenSet {
        guard let before = try await read(key, touch: false)?.tokenSet else { throw OIDCError(kind: .general, "No tokens cached for \(key)", code: "no_tokens") }
        do {
            return try await locks.withLock(Self.lockName(key)) { try await self.refreshHoldingLock(key, before: before) }
        } catch {
            let e = OIDCError.wrap(error)
            events.emit(.refreshError(key: key, error: e))
            if e.kind == .oauth, e.code == "invalid_client" { await drop(key, .expired(key: key)) }
            throw e
        }
    }

    private func refreshHoldingLock(_ key: String, before: TokenSet) async throws -> TokenSet {
        guard let read0 = try await read(key, touch: false) else { throw OIDCError(kind: .general, "Tokens for \(key) were removed", code: "no_tokens") }
        var (current, entry) = read0
        // Another refresh (here, or in another process sharing the store) may have finished while this one waited.
        if current.accessToken != before.accessToken, !current.isExpired(skew: refreshSkew, now: now) {
            scheduleTimer(key, current)
            return current
        }
        let sent = current.refreshToken
        let next: TokenSet
        do {
            next = try await client.refresh(current)
        } catch let e as OIDCError where e.kind == .oauth && e.code == "invalid_grant" {
            // Refused: either another process rotated the refresh token first (then its tokens are, or are about
            // to be, in the store), or the grant is gone (then so is the session). A re-read tells which; when the
            // store still holds the token just refused, it is read once more after a moment, since the process that
            // won may still be validating its response. Only the entry this refresh saw is deleted.
            var seen: CacheEntry?
            for attempt in 0..<2 {
                if attempt > 0 { try? await Task.sleep(nanoseconds: UInt64(Self.rotationGrace * 1_000_000_000)) }
                guard let again = try await read(key, touch: false) else { break }
                if again.tokenSet.refreshToken != sent {
                    scheduleTimer(key, again.tokenSet)
                    return again.tokenSet
                }
                seen = again.entry
            }
            // Delete the entry while it still holds the refused token; a concurrent write of its last-used time
            // only means trying again, and another writer's tokens are kept.
            var attempts = 0
            while let current = seen, attempts < 8 {
                attempts += 1
                if try await cache.remove(key, expectedRaw: current.raw) {
                    seen = nil
                    break
                }
                guard let again = try await read(key, touch: false) else {
                    seen = nil
                    break
                }
                if again.tokenSet.refreshToken != sent {
                    scheduleTimer(key, again.tokenSet)
                    return again.tokenSet
                }
                seen = again.entry
            }
            if seen != nil {
                // Every compare-and-set lost to another writer: the refused session is still stored.
                throw OIDCError(kind: .general, "The tokens for \(key) kept changing while a refused refresh token was being removed",
                                code: "cache_busy")
            }
            unschedule(key)
            events.emit(.expired(key: key))
            throw e
        }
        var data = try JSONValue.object(next.json).jsonData()
        defer { wipe(&data) }
        // Write back only over the entry this refresh read. It may have been deleted (signed out, revoked) or
        // replaced while the request was in flight; then the new tokens are revoked rather than left valid at the OP.
        while true {
            if try await cache.replace(key, expected: entry, data) { break }
            guard let again = try await read(key, touch: false) else {
                await client.revokeQuietly(accessToken: next.accessToken, refreshToken: next.refreshToken)
                throw OIDCError(kind: .general, "Tokens for \(key) were removed during refresh", code: "no_tokens")
            }
            let (latest, latestEntry) = again
            if latest.refreshToken != sent || latest.accessToken != current.accessToken {
                // Another writer stored other tokens meanwhile: keep theirs. Ours are not revoked: they may share
                // a grant with theirs, and revoking a refresh token can end the whole grant (RFC 7009 §2.1).
                scheduleTimer(key, latest)
                return latest
            }
            // Only its last-used time changed: try again over the entry as it is now.
            (current, entry) = (latest, latestEntry)
        }
        scheduleTimer(key, next)
        events.emit(.refreshed(key: key, tokenSet: next))
        return next
    }

    /// Removes the tokens for `key`, optionally revoking them at the OP (RFC 7009). A refresh in flight
    /// finishes first, so it cannot write its tokens back after they were removed (e.g. on a CAEP
    /// session-revoked).
    @discardableResult
    public func delete(_ key: String, revoke: Bool = false) async throws -> TokenSet? {
        let held = try await locks.withLock(Self.lockName(key)) { () -> TokenSet? in
            // Unreadable here (another process's key, a key provider that cannot decrypt) is still removed: the slot
            // is found from the index key alone. Without the index key it cannot be found, and that throws
            // `cache_key_unavailable`; a store failure throws too. Either way nothing is announced as removed.
            let held = try? await self.peek(key)
            try await self.cache.deleteFindingSlot(key)
            await self.unschedule(key)
            self.events.emit(.removed(key: key))
            return held
        }
        if revoke, let held { await client.revokeQuietly(accessToken: held.accessToken, refreshToken: held.refreshToken) }
        return held
    }

    /// When the tokens for `key` were written (a sign-in); nil when there are none or the time is unknown.
    /// Not a use: the idle timeout is left alone.
    func sessionCreatedAt(_ key: String) async throws -> Double? {
        if case .entry(var entry) = try await cache.read(key, touch: false) {
            wipe(&entry.payload)
            return entry.createdAt
        }
        return nil
    }

    /// What a security event's removal does with an entry under a cache key this process does not have.
    enum UnreadableRemoval: Sendable {
        /// Leave it, and report it (within the redelivery window: a process holding the key may remove it).
        case refuse
        /// Remove it, by compare-and-set, only if it still carries this sign-in marker, captured when the event
        /// first failed; nil (nothing captured) keeps it. A newer sign-in is kept.
        case ifGeneration(String?)
    }

    enum RemovalOutcome: Sendable, Equatable {
        case removed
        /// A newer sign-in was kept.
        case kept
        /// Under a key this process lacks, and left (``UnreadableRemoval/refuse``), with its sign-in marker.
        case unreadable(generation: String?)
    }

    /// Removes the tokens for `key` if they were written at or before `cutoff` (seconds since 1970), or at a time
    /// that is unknown (an entry adopted from an earlier version): what a security event about an earlier session
    /// ends, without ending a sign-in made after it. An entry this process cannot decrypt is handled as `unreadable`
    /// says. A store failure throws, so the event can be tried again.
    func removeIfCreated(atOrBefore cutoff: Double, _ key: String, unreadable: UnreadableRemoval = .refuse) async throws -> RemovalOutcome {
        try await locks.withLock(Self.lockName(key)) { () -> RemovalOutcome in
            for _ in 0..<8 {
                switch try await self.cache.read(key, touch: false) {
                case .none, .expired:
                    await self.unschedule(key)
                    return .removed
                case .unreadable(let generation, let raw):
                    guard case .ifGeneration(let captured) = unreadable else { return .unreadable(generation: generation) }
                    guard let captured, captured == generation else { return .kept }
                    if try await self.cache.remove(key, expectedRaw: raw) {
                        await self.unschedule(key)
                        self.events.emit(.removed(key: key))
                        return .removed
                    }
                case .entry(var entry):
                    wipe(&entry.payload)
                    if let created = entry.createdAt, created > cutoff { return .kept }
                    if try await self.cache.remove(key, expectedRaw: entry.raw) {
                        await self.unschedule(key)
                        self.events.emit(.removed(key: key))
                        return .removed
                    }
                }
                // Written by another process since: decide again on what is there now.
            }
            throw OIDCError(kind: .general, "The tokens for \(key) kept changing while a security event was removing them", code: "cache_busy")
        }
    }

    /// Cancels every refresh timer (call on shutdown).
    public func close() {
        for t in timers.values { t.task.cancel() }
        timers.removeAll()
        wanted.removeAll()
    }

    private func drop(_ key: String, _ event: Event) async {
        unschedule(key)
        try? await cache.delete(key)
        events.emit(event)
    }

    private func scheduleTimer(_ key: String, _ ts: TokenSet) {
        timers.removeValue(forKey: key)?.task.cancel()
        guard autoRefresh, wanted.contains(key), let expiresAt = ts.expiresAt, ts.refreshToken != nil else { return }
        let due = Double(expiresAt) - ts.effectiveSkew(refreshSkew) - now.timeIntervalSince1970
        startTimer(key, delay: max(minRefreshDelay, due))
    }

    private func startTimer(_ key: String, delay: TimeInterval) {
        let id = UUID()
        let task = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(min(delay, 86_400 * 30) * 1_000_000_000))
            if Task.isCancelled { return }
            await self?.timerFired(key, id: id)
        }
        timers[key] = (id, task)
    }

    private func timerFired(_ key: String, id: UUID) async {
        guard timers[key]?.id == id else { return }
        timers[key] = nil
        do { _ = try await refresh(key) } catch { await retry(key) }
    }

    /// After a transient background-refresh failure (already reported as `.refreshError`), try again later.
    private func retry(_ key: String) async {
        guard let ts = try? await get(key), timers[key] == nil, wanted.contains(key) else { return }
        if ts.isExpired(now: now) {
            await drop(key, .expired(key: key))
            return
        }
        startTimer(key, delay: retryDelay)
    }

    private static func lockName(_ key: String) -> String { "refresh:\(key)" }

    /// How long a refused refresh waits before its second look at the store (seconds).
    static let rotationGrace: TimeInterval = 0.25
}

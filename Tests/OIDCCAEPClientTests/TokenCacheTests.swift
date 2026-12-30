// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import Crypto
import Foundation
import XCTest
@testable import OIDCCAEPClient

/// An application's own store: no cache key of its own, and the protocol's default (non-atomic) compare-and-set.
actor PlainAppStore: TokenStore {
    var values: [String: Data] = [:]
    func get(_ key: String) -> Data? { values[key] }
    func set(_ key: String, _ value: Data) { values[key] = value }
    func delete(_ key: String) { values[key] = nil }
}

/// An application's store whose deletions of the slots named in `failing` (or of every slot) fail.
actor FailingDeletesStore: TokenStore {
    var values: [String: Data] = [:]
    var failing: Set<String> = []
    var failAll = false
    func failDeletes(of slots: Set<String>, all: Bool = false) {
        failing = slots
        failAll = all
    }
    func get(_ key: String) -> Data? { values[key] }
    func set(_ key: String, _ value: Data) { values[key] = value }
    func delete(_ key: String) throws {
        try refuse(key)
        values[key] = nil
    }
    func compareAndSet(_ key: String, expected: Data?, _ next: Data?) throws -> Bool {
        if next == nil { try refuse(key) }
        guard values[key] == expected else { return false }
        values[key] = next
        return true
    }
    private func refuse(_ key: String) throws {
        if failAll || failing.contains(key) { throw OIDCError(kind: .general, "store unavailable", code: "test_store_down") }
    }
}

/// The slot an ``AccountManager`` over an application store without a cache key keeps `key`'s tokens in.
func plainTokenSlot(_ key: String) -> String {
    "c1." + Base64URL.encode(Data(SHA256.hash(data: Data("tokens\n\(key)".utf8))))
}

/// A clock a test moves.
final class TestClock: @unchecked Sendable {
    private let t = Locked(Date())
    var now: Date { t.current }
    func advance(_ seconds: TimeInterval) { t.withLock { $0 = $0.addingTimeInterval(seconds) } }
}

func staticProvider(current: String = "k1", kids: [String] = ["k1"]) throws -> StaticCacheKeyProvider {
    var keys: [String: Data] = [:]
    for kid in kids { keys[kid] = Data(SHA256.hash(data: Data(kid.utf8))) }
    return try StaticCacheKeyProvider(currentKid: current, keys: keys, indexKey: Data(repeating: 7, count: 32))
}

final class TokenCacheTests: XCTestCase {
    private func signedIn(_ op: StubOP, clock: TestClock? = nil) async throws -> (OIDCClient, TokenSet) {
        let client = try await makeClient(op) { o in if let clock { o.now = { clock.now } } }
        return (client, try await client.authorize(using: StubBrowser(op: op)).tokenSet)
    }

    // MARK: 1–3: envelopes and slots

    func testMemoryStoreEntriesAreEncryptedUnderHashedSlots() async throws {
        let op = StubOP()
        let (client, ts) = try await signedIn(op)
        let store = MemoryTokenStore()
        let tokens = TokenManager(client: client, store: store, autoRefresh: false)
        try await tokens.set("acct-alice", ts)
        let keys = await store.keys
        XCTAssertEqual(keys.count, 1)
        XCTAssertFalse(keys[0].contains("acct-alice"))
        XCTAssertTrue(keys[0].hasPrefix("c1."))
        let raw = try unwrapped(await store.get(keys[0]))
        let text = String(decoding: raw, as: UTF8.self)
        for secret in [ts.accessToken, ts.refreshToken!, ts.idToken!, "user-1"] { XCTAssertFalse(text.contains(secret)) }
        let envelope = try JSONValue.parseObject(raw)
        XCTAssertEqual(envelope["v"]?.intValue, 1)
        XCTAssertEqual(envelope.string("nonce").flatMap(Base64URL.decode)?.count, 12)
        XCTAssertNotNil(envelope.string("kid"))
        let back = try await tokens.get("acct-alice")
        XCTAssertEqual(back, ts)

        // A fresh nonce per write: the same tokens written again are different bytes.
        try await tokens.set("acct-alice", ts)
        let again = try unwrapped(await store.get(keys[0]))
        XCTAssertNotEqual(raw, again)
    }

    func testAnAlteredEntryIsNoSessionAndIsDeleted() async throws {
        let op = StubOP()
        let (client, ts) = try await signedIn(op)
        let store = MemoryTokenStore()
        let tokens = TokenManager(client: client, store: store, autoRefresh: false)
        try await tokens.set("k", ts)
        let slot = await store.keys[0]
        var envelope = try JSONValue.parseObject(try unwrapped(await store.get(slot)))
        var ct = try XCTUnwrap(envelope.string("ct").flatMap(Base64URL.decode))
        ct[0] ^= 1
        envelope["ct"] = .string(Base64URL.encode(ct))
        await store.set(slot, try JSONValue.object(envelope).jsonData())
        let read = try await tokens.get("k")
        XCTAssertNil(read)
        let left = await store.keys
        XCTAssertEqual(left, [])
    }

    func testAnEntryMovedToAnotherSlotDoesNotOpen() async throws {
        let op = StubOP()
        let (client, ts) = try await signedIn(op)
        let store = MemoryTokenStore()
        let tokens = TokenManager(client: client, store: store, autoRefresh: false)
        try await tokens.set("alice", ts)
        let aliceSlot = await store.keys[0]
        try await tokens.set("bob", TokenSet(accessToken: "bob-at"))
        let bobSlot = await store.keys.first { $0 != aliceSlot }!
        // Alice's sealed entry pasted into Bob's slot: the additional data names the slot, so it does not open.
        await store.set(bobSlot, try unwrapped(await store.get(aliceSlot)))
        let bob = try await tokens.get("bob")
        XCTAssertNil(bob)
        let alice = try await tokens.get("alice")
        XCTAssertEqual(alice, ts)
    }

    func testAnAppStoreWithoutAKeyStaysUnencryptedAdoptsLegacyEntriesAndWarnsOnce() async throws {
        let op = StubOP()
        let (client, ts) = try await signedIn(op)
        plaintextStoreWarned.withLock { $0 = false }
        let lines = Locked<[String]>([])
        let saved = OIDCLog.handler
        OIDCLog.handler = { level, message in if level == .warning { lines.withLock { $0.append(message) } } }
        defer { OIDCLog.handler = saved }

        let store = PlainAppStore()
        // What an earlier version wrote: the token JSON under the key itself.
        await store.set("legacy", try JSONValue.object(ts.json).jsonData())
        let tokens = TokenManager(client: client, store: store, autoRefresh: false)
        _ = TokenManager(client: client, store: store, autoRefresh: false)
        let adopted = try await tokens.get("legacy")
        XCTAssertEqual(adopted, ts, "an upgrade keeps the session")
        let keys = await store.values.keys.sorted()
        XCTAssertEqual(keys.count, 1)
        XCTAssertTrue(keys[0].hasPrefix("c1."))
        let record = try JSONValue.parseObject(try unwrapped(await store.get(keys[0])))
        XCTAssertNil(record["v"], "no envelope without a key")
        XCTAssertNil(record["createdAt"], "its creation time is unknown, and not stamped with the time it was read")
        XCTAssertNotNil(record["adoptedAt"], "the absolute lifetime counts from the adoption")
        XCTAssertEqual(lines.current.filter { $0.contains("TokenCacheOptions.keyProvider") }.count, 1)
    }

    func testALegacyPlaintextEntryIsDeletedWhenAKeyIsConfigured() async throws {
        let op = StubOP()
        let (client, ts) = try await signedIn(op)
        let store = PlainAppStore()
        await store.set("legacy", try JSONValue.object(ts.json).jsonData())
        let tokens = TokenManager(client: client, store: store, autoRefresh: false, cache: TokenCacheOptions(keyProvider: try staticProvider()))
        let read = try await tokens.get("legacy")
        XCTAssertNil(read)
        let keys = await store.values.keys
        XCTAssertTrue(keys.isEmpty)
    }

    func testRotationKeepsOlderEntriesReadable() async throws {
        let op = StubOP()
        let (client, ts) = try await signedIn(op)
        let store = PlainAppStore()
        let before = TokenManager(client: client, store: store, autoRefresh: false, cache: TokenCacheOptions(keyProvider: try staticProvider()))
        try await before.set("k", ts)
        let after = TokenManager(client: client, store: store, autoRefresh: false,
                                 cache: TokenCacheOptions(keyProvider: try staticProvider(current: "k2", kids: ["k1", "k2"])))
        let read = try await after.get("k")
        XCTAssertEqual(read, ts)
        try await after.set("k", ts)
        let slot = await store.values.keys.first!
        let kid = try JSONValue.parseObject(try unwrapped(await store.get(slot))).string("kid")
        XCTAssertEqual(kid, "k2")
        let gone = TokenManager(client: client, store: store, autoRefresh: false,
                                cache: TokenCacheOptions(keyProvider: try staticProvider(current: "k3", kids: ["k3"])))
        do {
            _ = try await gone.get("k")
            XCTFail("an entry under a kid this process lacks was read")
        } catch let e as OIDCError {
            XCTAssertEqual(e.code, "cache_entry_unreadable", "an entry under a kid this process lacks is reported, not taken for none")
        }
        let kept = await store.values.count
        XCTAssertEqual(kept, 1, "and is kept: a process that has the key still reads it (rolling rotation)")
        let stillThere = try await after.get("k")
        XCTAssertEqual(stillThere, ts)
    }

    func testAFailingKeyProviderDeletesNothing() async throws {
        let op = StubOP()
        let (client, ts) = try await signedIn(op)
        let store = PlainAppStore()
        let good = try staticProvider()
        let writer = TokenManager(client: client, store: store, autoRefresh: false, cache: TokenCacheOptions(keyProvider: good))
        try await writer.set("k", ts)
        let failing = CallbackCacheKeyProvider(current: { good.current() }, byId: { _ in throw StubError("KMS unavailable") },
                                               indexKey: { good.indexKey() })
        let reader = TokenManager(client: client, store: store, autoRefresh: false, cache: TokenCacheOptions(keyProvider: failing))
        do {
            _ = try await reader.get("k")
            XCTFail("a provider failure is an error, not a missing session")
        } catch {}
        let kept = await store.values.count
        XCTAssertEqual(kept, 1)
        let back = try await writer.get("k")
        XCTAssertEqual(back, ts, "the entry survived the provider's failure")
    }

    func testAMalformedEnvelopeIsDeleted() async throws {
        let op = StubOP()
        let (client, ts) = try await signedIn(op)
        let store = PlainAppStore()
        let tokens = TokenManager(client: client, store: store, autoRefresh: false, cache: TokenCacheOptions(keyProvider: try staticProvider()))
        try await tokens.set("k", ts)
        let slot = await store.values.keys.first!
        await store.set(slot, Data("{\"v\":1,\"kid\":\"k1\"}".utf8))
        let read = try await tokens.get("k")
        XCTAssertNil(read)
        let left = await store.values.count
        XCTAssertEqual(left, 0)
    }

    func testARefreshDoesNotOverwriteASignInMadeAfterADelete() async throws {
        let op = StubOP()
        let (client, ts) = try await signedIn(op)
        await op.configure { $0.tokenDelay = 200_000_000 }
        let store = MemoryTokenStore()
        let a = TokenManager(client: client, store: store, autoRefresh: false)
        let b = TokenManager(client: client, store: store, autoRefresh: false)
        try await a.set("k", ts)
        async let refreshed = a.refresh("k")
        try await Task.sleep(nanoseconds: 50_000_000)
        // Revoked, then signed in again, while the refresh is in flight: the same slot, a new write.
        try await b.delete("k")
        let again = TokenSet(accessToken: "after-sign-in", refreshToken: "rt-after-sign-in")
        try await b.set("k", again)
        let result = try? await refreshed
        let stored = try await b.get("k")
        XCTAssertEqual(stored?.accessToken, "after-sign-in", "the refresh did not write the revoked session's tokens over the new sign-in")
        if let result { XCTAssertEqual(result.accessToken, "after-sign-in") }
    }

    func testEveryManagerOverOneMemoryStoreSharesItsKey() async throws {
        let op = StubOP()
        let (client, ts) = try await signedIn(op)
        let store = MemoryTokenStore()
        try await TokenManager(client: client, store: store, autoRefresh: false).set("k", ts)
        let other = try await TokenManager(client: client, store: store, autoRefresh: false).get("k")
        XCTAssertEqual(other, ts, "the key is the store's, not the manager's")
        let elsewhere = try await TokenManager(client: client, store: MemoryTokenStore(), autoRefresh: false).get("k")
        XCTAssertNil(elsewhere)
    }

    // MARK: 5: lifetimes

    func testIdleTimeoutIsCountedFromTheLastRead() async throws {
        let op = StubOP()
        let clock = TestClock()
        let (client, ts) = try await signedIn(op, clock: clock)
        let tokens = TokenManager(client: client, store: MemoryTokenStore(), autoRefresh: false)
        let expired = Locked(0)
        let sub = tokens.events.subscribe { if case .expired = $0 { expired.withLock { $0 += 1 } } }
        defer { sub.cancel() }
        try await tokens.set("k", ts)
        clock.advance(23 * 3600)
        let a = try await tokens.get("k")
        XCTAssertNotNil(a)
        clock.advance(23 * 3600)
        let b = try await tokens.get("k")
        XCTAssertNotNil(b, "the read 23 hours ago reset the idle timer")
        clock.advance(24 * 3600 + 1)
        let c = try await tokens.get("k")
        XCTAssertNil(c)
        XCTAssertEqual(expired.current, 1)
        await XCTAssertThrowsCode("no_tokens") { try await tokens.getTokenSet("k") }
    }

    func testAbsoluteLifetimeEndsTheEntryWhateverItsUse() async throws {
        let op = StubOP()
        let clock = TestClock()
        let (client, ts) = try await signedIn(op, clock: clock)
        let tokens = TokenManager(client: client, store: MemoryTokenStore(), autoRefresh: false,
                                  cache: TokenCacheOptions(idleTimeout: 0, absoluteLifetime: 7 * 86_400))
        try await tokens.set("k", ts)
        for _ in 0..<6 {
            clock.advance(86_400)
            let read = try await tokens.get("k")
            XCTAssertNotNil(read)
        }
        clock.advance(86_400)
        let read = try await tokens.get("k")
        XCTAssertNil(read)
    }

    func testZeroTurnsEachLifetimeOff() async throws {
        let op = StubOP()
        let clock = TestClock()
        let (client, ts) = try await signedIn(op, clock: clock)
        let tokens = TokenManager(client: client, store: MemoryTokenStore(), autoRefresh: false,
                                  cache: TokenCacheOptions(idleTimeout: 0, absoluteLifetime: 0))
        try await tokens.set("k", ts)
        clock.advance(400 * 86_400)
        let read = try await tokens.get("k")
        XCTAssertEqual(read, ts)
    }

    func testARefreshIsNotAUseSoTheIdleTimeoutRunsOn() async throws {
        let op = StubOP()
        await op.configure { $0.refreshIDToken = false }
        let clock = TestClock()
        let client = try await makeClient(op, dpop: false) { $0.now = { clock.now } }
        let ts = try await client.authorize(using: StubBrowser(op: op)).tokenSet
        let tokens = TokenManager(client: client, store: MemoryTokenStore(), autoRefresh: false)
        try await tokens.set("k", ts)
        clock.advance(23 * 3600)
        let refreshed = try await tokens.refresh("k")
        XCTAssertNotEqual(refreshed.accessToken, ts.accessToken)
        clock.advance(3600 + 1)
        let read = try await tokens.get("k")
        XCTAssertNil(read, "24 hours without a use: the refresh in between did not count as one")
    }

    // MARK: 6: refresh

    func testARefreshNeverBringsBackTokensDeletedWhileItRan() async throws {
        let op = StubOP()
        let (client, ts) = try await signedIn(op)
        await op.configure { $0.tokenDelay = 200_000_000 }
        let store = MemoryTokenStore()
        let a = TokenManager(client: client, store: store, autoRefresh: false)
        let b = TokenManager(client: client, store: store, autoRefresh: false)
        try await a.set("k", ts)
        async let refreshed = a.refresh("k")
        try await Task.sleep(nanoseconds: 50_000_000)
        try await b.delete("k")
        do {
            _ = try await refreshed
            XCTFail("the refresh wrote back over a deleted entry")
        } catch let e as OIDCError {
            XCTAssertEqual(e.code, "no_tokens")
        }
        let left = await store.keys
        XCTAssertEqual(left, [])
        let revoked = await op.revoked
        XCTAssertEqual(revoked.count, 2, "the tokens the refresh obtained were revoked")
    }

    func testInvalidGrantAfterARotationElsewhereTakesTheRotatedTokens() async throws {
        let op = StubOP()
        let (client, ts) = try await signedIn(op)
        await op.configure { $0.tokenDelay = 100_000_000 }
        let store = MemoryTokenStore()
        let a = TokenManager(client: client, store: store, autoRefresh: false)
        let b = TokenManager(client: client, store: store, autoRefresh: false)
        try await a.set("k", ts)
        // Two processes over one store, each with its own lock: both present the same refresh token, the OP
        // rotates it for one and refuses the other.
        async let x = a.refresh("k")
        async let y = b.refresh("k")
        let (one, two) = try await (x, y)
        XCTAssertEqual(one.refreshToken, two.refreshToken)
        let stored = try await a.get("k")
        XCTAssertEqual(stored?.refreshToken, one.refreshToken)
        await op.configure { $0.tokenDelay = 0 }
        let next = try await b.refresh("k")
        XCTAssertNotEqual(next.refreshToken, one.refreshToken, "the stored refresh token is the live one")
    }

    func testBarrierStartedRefreshesAcrossManagersLeaveOneLiveEntry() async throws {
        let op = StubOP()
        let (client, ts) = try await signedIn(op)
        await op.configure { $0.tokenDelay = 5_000_000 }
        let store = MemoryTokenStore()
        let managers = (0..<4).map { _ in TokenManager(client: client, store: store, autoRefresh: false) }
        try await managers[0].set("k", ts)
        for _ in 0..<8 {
            let gate = Gate()
            try await withThrowingTaskGroup(of: TokenSet?.self) { group in
                for m in managers {
                    for _ in 0..<3 {
                        group.addTask {
                            await gate.wait()
                            return try? await m.refresh("k")
                        }
                    }
                }
                await gate.open()
                for try await _ in group {}
            }
            let stored = try await managers[1].get("k")
            XCTAssertNotNil(stored)
        }
        await op.configure { $0.tokenDelay = 0 }
        let final = try await managers[2].refresh("k")
        XCTAssertNotNil(final.refreshToken, "the entry left holds a refresh token the OP still honours")
    }

    // MARK: 4: Shared Signals

    private func twoManagersWithAliceAndBob() async throws -> (StubOP, AccountManager, AccountManager, Account, Account) {
        let op = StubOP()
        let store = MemoryTokenStore()
        let client = try await makeClient(op)
        let first = try await AccountManager(client: client, options: AccountManagerOptions(store: store)).restore()
        let alice = try await first.signIn(using: StubBrowser(op: op)).account
        await op.configure {
            $0.sub = "user-2"
            $0.sid = "sid-2"
        }
        let bob = try await first.addAccount(using: StubBrowser(op: op)).account
        let second = try await AccountManager(client: client, options: AccountManagerOptions(store: store)).restore()
        return (op, first, second, alice, bob)
    }

    private func event(_ type: String, _ subject: JSONObject) -> SecurityEvent {
        SecurityEvent(type: type, payload: [:], set: ["sub_id": .object(subject), "jti": "j", "iss": .string(ISSUER),
                                                      "iat": .number(Date().timeIntervalSince1970)], raw: "")
    }

    func testEachEndingEventRemovesExactlyTheAccountItIsAbout() async throws {
        for type in AccountManager.endingEvents {
            let (_, first, second, alice, bob) = try await twoManagersWithAliceAndBob()
            let ended = try await second.applySecurityEvent(event(type, Subject.issSub(ISSUER, "user-1")))
            XCTAssertEqual(ended.map(\.key), [alice.key], type)
            let aliceTokens = try await first.tokens.get(alice.key)
            XCTAssertNil(aliceTokens, "\(type): gone from the shared store")
            let bobTokens = try await first.tokens.get(bob.key)
            XCTAssertNotNil(bobTokens, "\(type): nobody else's")
            let status = await second.get(alice.key)?.status
            XCTAssertEqual(status, .ended)
            await first.close()
            await second.close()
        }
    }

    func testASessionRevokedNamingASessionEndsOnlyThatSession() async throws {
        let (_, first, second, alice, bob) = try await twoManagersWithAliceAndBob()
        let subject = Subject.complex(["user": .object(Subject.issSub(ISSUER, "user-2")), "session": .object(Subject.opaque("sid-other"))])
        let none = try await second.applySecurityEvent(event(CAEP.sessionRevoked, subject))
        XCTAssertEqual(none.count, 0, "another session of bob's")
        let named = Subject.complex(["user": .object(Subject.issSub(ISSUER, "user-2")), "session": .object(Subject.opaque("sid-2"))])
        let ended = try await second.applySecurityEvent(event(CAEP.sessionRevoked, named))
        XCTAssertEqual(ended.map(\.key), [bob.key])
        let aliceTokens = try await first.tokens.get(alice.key)
        XCTAssertNotNil(aliceTokens)
    }

    func testOnlySessionRevokedNarrowsToASessionAndASessionAloneNamesItsOwners() async throws {
        // A user and another of bob's sessions: an account-wide event ends bob all the same.
        var (_, first, second, alice, bob) = try await twoManagersWithAliceAndBob()
        let elsewhere = Subject.complex(["user": .object(Subject.issSub(ISSUER, "user-2")), "session": .object(Subject.opaque("sid-other"))])
        let disabled = try await second.applySecurityEvent(event(RISC.accountDisabled, elsewhere))
        XCTAssertEqual(disabled.map(\.key), [bob.key])
        let aliceKept = try await first.tokens.get(alice.key)
        XCTAssertNotNil(aliceKept)
        await first.close()
        await second.close()

        // A session alone: an account-wide event ends its owner's accounts; a session-revoked only that session.
        (_, first, second, alice, bob) = try await twoManagersWithAliceAndBob()
        let sessionOnly = Subject.complex(["session": .object(Subject.opaque("sid-2"))])
        let revoked = try await second.applySecurityEvent(event(CAEP.credentialChange, sessionOnly))
        XCTAssertEqual(revoked.map(\.key), [bob.key], "the owner of sid-2")
        let none = try await second.applySecurityEvent(event(CAEP.sessionRevoked, Subject.complex(["session": .object(Subject.opaque("sid-unknown"))])))
        XCTAssertEqual(none.count, 0)
        await first.close()
        await second.close()
    }

    /// Alice signed in through a process on k1; another, on k2 as well, refreshed her tokens, so they are now under
    /// k2. The account manager returned is on k1 alone: it can read the list and not her tokens.
    private func aliceUnderAKeyTheManagerLacks(_ op: StubOP = StubOP()) async throws -> (AccountManager, TokenManager, Account) {
        let store = PlainAppStore()
        let client = try await makeClient(op)
        let old = try staticProvider()
        let first = try await AccountManager(client: client, options: AccountManagerOptions(store: store, cache: TokenCacheOptions(keyProvider: old))).restore()
        let alice = try await first.signIn(using: StubBrowser(op: op)).account
        await first.close()
        let rotated = TokenManager(client: client, store: store, autoRefresh: false,
                                   cache: TokenCacheOptions(keyProvider: try staticProvider(current: "k2", kids: ["k1", "k2"])))
        _ = try await rotated.refresh(alice.key)
        let lagging = AccountManager(client: client, options: AccountManagerOptions(store: store, cache: TokenCacheOptions(keyProvider: old)))
        _ = try await lagging.restore()
        return (lagging, rotated, alice)
    }

    func testUnreadableTokensAreLeftWithinTheWindowAndPastItOnlyTheSameSignInIsDeleted() async throws {
        let revoked = event(CAEP.sessionRevoked, Subject.issSub(ISSUER, "user-1"))
        var (lagging, rotated, alice) = try await aliceUnderAKeyTheManagerLacks()
        var firstTry = RemovalContext(retriedAsOf: nil, pastWindow: false)
        do {
            _ = try await lagging.applySecurityEvent(revoked, context: firstTry)
            XCTFail("tokens this process cannot read were taken as removed")
        } catch let e as OIDCError {
            XCTAssertEqual(e.code, "cache_entry_unreadable")
        }
        let held = try await rotated.get(alice.key)
        XCTAssertNotNil(held, "within the window they are left for a process that holds the key")
        let past = try await lagging.applySecurityEvent(revoked, context: RemovalContext(
            retriedAsOf: Date().timeIntervalSince1970, pastWindow: true, state: firstTry.state))
        XCTAssertEqual(past.map(\.key), [alice.key], "past it, the sign-in captured at the first failure is deleted")
        let gone = try await rotated.get(alice.key)
        XCTAssertNil(gone)
        await lagging.close()

        // A newer sign-in between the first failure and the retry is kept.
        (lagging, rotated, alice) = try await aliceUnderAKeyTheManagerLacks()
        firstTry = RemovalContext(retriedAsOf: nil, pastWindow: false)
        _ = try? await lagging.applySecurityEvent(revoked, context: firstTry)
        let tokens = try await unwrapped(await rotated.get(alice.key))
        try await rotated.set(alice.key, tokens)
        let kept = try await lagging.applySecurityEvent(revoked, context: RemovalContext(
            retriedAsOf: Date().timeIntervalSince1970, pastWindow: true, state: firstTry.state))
        XCTAssertEqual(kept.count, 0)
        let still = try await rotated.get(alice.key)
        XCTAssertNotNil(still, "a sign-in made after the first failure carries another marker")

        // A capture that holds nothing for the account (lost, or never made for it) keeps it, past the window too:
        // never a fresh capture there once the list was read.
        let missing = RemovalContext(retriedAsOf: Date().timeIntervalSince1970, pastWindow: true, state: RemovalState(capture: .captured([:])))
        let none = try await lagging.applySecurityEvent(revoked, context: missing)
        XCTAssertEqual(none.count, 0)
        let stillHeld = try await rotated.get(alice.key)
        XCTAssertNotNil(stillHeld)
        let status = await lagging.get(alice.key)?.status
        XCTAssertEqual(status, .signedIn)
        await lagging.close()
    }

    func testAnAccountListThisProcessCannotReadKeepsTheEventPendingUntilARetryCanReadIt() async throws {
        let op = StubOP()
        let store = PlainAppStore()
        let client = try await makeClient(op)
        func manager(_ provider: StaticCacheKeyProvider) -> AccountManager {
            AccountManager(client: client, options: AccountManagerOptions(store: store, cache: TokenCacheOptions(keyProvider: provider)))
        }
        let first = try await manager(try staticProvider()).restore()
        let alice = try await first.signIn(using: StubBrowser(op: op)).account
        await first.close()
        // A process on k2 rewrites the list and refreshes alice's tokens: both are now under k2.
        let rotated = try await manager(try staticProvider(current: "k2", kids: ["k1", "k2"])).restore()
        _ = try await rotated.tokens.refresh(alice.key)
        await rotated.close()
        let lagging = manager(try staticProvider())
        let revoked = event(CAEP.sessionRevoked, Subject.issSub(ISSUER, "user-1"))
        let retry = RemovalContext(retriedAsOf: Date().timeIntervalSince1970, pastWindow: true)
        do {
            _ = try await lagging.applySecurityEvent(revoked, context: retry)
            XCTFail("an unreadable account list was taken for an empty one")
        } catch let e as OIDCError {
            XCTAssertEqual(e.code, "cache_entry_unreadable", "the retry stays pending")
        }
        // A process on k1 that still knows k2 rewrites the list under k1; alice's tokens stay under k2.
        let fixer = try await manager(try staticProvider(current: "k1", kids: ["k1", "k2"])).restore()
        await fixer.close()
        let ended = try await lagging.applySecurityEvent(revoked, context: RemovalContext(
            retriedAsOf: Date().timeIntervalSince1970, pastWindow: true, state: retry.state))
        XCTAssertEqual(ended.map(\.key), [alice.key], "the first readable listing is the capture, and past the window it is deleted")
        let gone = try await fixer.tokens.get(alice.key)
        XCTAssertNil(gone, "the tokens under k2 are gone")
        await lagging.close()
    }

    func testALocalRetryPastItsLifetimeIsDroppedAndLoggedOnce() async throws {
        let (op, first, _, _, bob) = try await twoManagersWithAliceAndBob()
        try await first.activate(bob.key)
        let clock = TestClock()
        let receiver = SSFReceiver(SSFReceiverConfiguration(transmitterIssuer: ISSUER, authorization: .oidc(first.client) { try await first.getTokenSet() },
                                                            pollInterval: 3600, removalRedeliveryWindow: 0, pendingRemovalLifetime: 3600,
                                                            transport: op, onEventReceived: nil, now: { clock.now }))
        receiver.onRemoval(CAEP.sessionRevoked) { _, _ in throw OIDCError(kind: .general, "cannot remove", code: "test_store_down") }
        let dropped = Locked<[String]>([])
        let saved = OIDCLog.handler
        OIDCLog.handler = { _, message in if message.contains("Dropped SET") { dropped.withLock { $0.append(message) } } }
        defer { OIDCLog.handler = saved }
        _ = try await op.queueSET(type: CAEP.sessionRevoked, payload: [:], subId: Subject.issSub(ISSUER, "user-1"), jti: "lingering")
        _ = try await receiver.start(catchUp: true)
        await receiver.stop()
        var pending = await receiver.pendingRemovalCount
        XCTAssertEqual(pending, 1)
        clock.advance(3601)
        try await receiver.poll()
        try await receiver.poll()
        pending = await receiver.pendingRemovalCount
        XCTAssertEqual(pending, 0)
        XCTAssertEqual(dropped.current.count, 1)
        await first.close()
    }

    func testALocalRetryLastsTheWindowPlusTheAbsoluteLifetimePlusAMinute() async throws {
        XCTAssertEqual(SSFReceiver.defaultPendingRemovalLifetime(window: 900, absoluteLifetime: 30 * 86_400), 900 + 30 * 86_400 + 60)
        XCTAssertEqual(SSFReceiver.defaultPendingRemovalLifetime(window: 900, absoluteLifetime: 0), 900 + 30 * 86_400 + 60,
                       "an absolute lifetime that is off counts as 30 days")

        let op = StubOP()
        let store = FailingDeletesStore()
        let client = try await makeClient(op)
        let accounts = try await AccountManager(client: client, options: AccountManagerOptions(
            store: store, cache: TokenCacheOptions(absoluteLifetime: 1000))).restore()
        _ = try await accounts.signIn(using: StubBrowser(op: op)).account
        await op.configure {
            $0.sub = "user-2"
            $0.sid = "sid-2"
        }
        let bob = try await accounts.addAccount(using: StubBrowser(op: op)).account
        try await accounts.activate(bob.key)
        let clock = TestClock()
        let receiver = SSFReceiver(SSFReceiverConfiguration(transmitterIssuer: ISSUER, authorization: .oidc(client) { try await accounts.getTokenSet() },
                                                            pollInterval: 3600, removalRedeliveryWindow: 100, transport: op, onEventReceived: nil,
                                                            now: { clock.now }))
        receiver.endsAccounts(accounts)
        let lifetime = await receiver.pendingRemovalLifetime
        XCTAssertEqual(lifetime, 100 + 1000 + 60)
        await store.failDeletes(of: [plainTokenSlot(accountKey(iss: ISSUER, sub: "user-1"))])
        _ = try await op.queueSET(type: CAEP.sessionRevoked, payload: [:], subId: Subject.issSub(ISSUER, "user-1"), jti: "bounded")
        _ = try await receiver.start(catchUp: true)
        await receiver.stop()
        clock.advance(101)
        try await receiver.poll()
        var pending = await receiver.pendingRemovalCount
        XCTAssertEqual(pending, 1, "past the window, on the local list")
        clock.advance(1160 - 101)
        try await receiver.poll()
        pending = await receiver.pendingRemovalCount
        XCTAssertEqual(pending, 1, "kept at exactly the window plus the absolute lifetime plus 60 s from the first failure")
        clock.advance(1)
        try await receiver.poll()
        pending = await receiver.pendingRemovalCount
        XCTAssertEqual(pending, 0, "and dropped a second later")
        await accounts.close()
    }

    func testALateEventEndsOnlySessionsFromBeforeIt() async throws {
        let (_, first, _, alice, _) = try await twoManagersWithAliceAndBob()
        // A first delivery of a SET issued an hour ago: alice signed in after it.
        let late = SecurityEvent(type: CAEP.sessionRevoked, payload: [:],
                                 set: ["sub_id": .object(Subject.issSub(ISSUER, "user-1")), "jti": "late",
                                       "iat": .number(Date().timeIntervalSince1970 - 3600)], raw: "")
        let ended = try await first.applySecurityEvent(late)
        XCTAssertEqual(ended.count, 0, "a sign-in after the event plus 60 s is kept")
        let kept = try await first.tokens.get(alice.key)
        XCTAssertNotNil(kept)
        await first.close()
    }

    func testOtherEventsEndNothing() async throws {
        let (_, first, second, alice, bob) = try await twoManagersWithAliceAndBob()
        for type in [CAEP.assuranceLevelChange, CAEP.deviceComplianceChange, CAEP.riskLevelChange, RISC.accountEnabled] {
            let ended = try await second.applySecurityEvent(event(type, Subject.issSub(ISSUER, "user-1")))
            XCTAssertEqual(ended.count, 0, type)
        }
        for key in [alice.key, bob.key] {
            let held = try await first.tokens.get(key)
            XCTAssertNotNil(held)
        }
    }

    func testARevocationRacingARefreshWins() async throws {
        let (op, first, second, alice, _) = try await twoManagersWithAliceAndBob()
        await op.configure { $0.tokenDelay = 200_000_000 }
        async let refreshed = first.tokens.refresh(alice.key)
        try await Task.sleep(nanoseconds: 50_000_000)
        _ = try await second.applySecurityEvent(event(CAEP.sessionRevoked, Subject.issSub(ISSUER, "user-1")))
        _ = try? await refreshed
        let left = try await first.tokens.get(alice.key)
        XCTAssertNil(left, "the refresh did not write the revoked session back")
    }

    private func aliceAndBobOver(_ store: FailingDeletesStore) async throws -> (StubOP, AccountManager, Account, Account) {
        let op = StubOP()
        let client = try await makeClient(op)
        let accounts = try await AccountManager(client: client, options: AccountManagerOptions(store: store)).restore()
        let alice = try await accounts.signIn(using: StubBrowser(op: op)).account
        await op.configure {
            $0.sub = "user-2"
            $0.sid = "sid-2"
        }
        let bob = try await accounts.addAccount(using: StubBrowser(op: op)).account
        return (op, accounts, alice, bob)
    }

    func testWhenOneAccountCannotBeRemovedTheOthersStillAreAndThePassFailsOnce() async throws {
        let store = FailingDeletesStore()
        let (_, accounts, alice, bob) = try await aliceAndBobOver(store)
        let aliceSlot = plainTokenSlot(alice.key)
        let held = await store.values[aliceSlot]
        XCTAssertNotNil(held, "the test names alice's slot")
        // Alice comes first in the list, and her removal fails.
        await store.failDeletes(of: [aliceSlot])
        let ended = Locked<[String]>([])
        let sub = accounts.events.subscribe { if case .ended(let a, _) = $0 { ended.withLock { $0.append(a.key) } } }
        defer { sub.cancel() }
        // Both accounts carry the same verified address, so one event names both.
        do {
            _ = try await accounts.applySecurityEvent(event(RISC.accountDisabled, Subject.email("alice@example.test")))
            XCTFail("a removal that failed was not reported")
        } catch let e as OIDCError {
            XCTAssertEqual(e.code, "test_store_down")
        }
        XCTAssertEqual(ended.current, [bob.key], "bob was removed and announced although alice's removal failed first")
        let bobTokens = try await accounts.tokens.get(bob.key)
        XCTAssertNil(bobTokens)
        let aliceStatus = await accounts.get(alice.key)?.status
        XCTAssertEqual(aliceStatus, .signedIn, "alice is not marked ended while her tokens are still there")
        // The retry removes what is left.
        await store.failDeletes(of: [])
        let retried = try await accounts.applySecurityEvent(event(RISC.accountDisabled, Subject.email("alice@example.test")))
        XCTAssertEqual(retried.map(\.key), [alice.key])
        await accounts.close()
    }

    func testARetryEndsOnlySessionsFromBeforeTheEventAndThoseOfUnknownAge() async throws {
        let (_, first, _, alice, _) = try await twoManagersWithAliceAndBob()
        let now = Date().timeIntervalSince1970
        let kept = try await first.applySecurityEvent(event(CAEP.sessionRevoked, Subject.issSub(ISSUER, "user-1")), context: RemovalContext(retriedAsOf: now - 3600, pastWindow: false))
        XCTAssertEqual(kept.count, 0, "a session signed in after the event (plus the grace) is kept")
        let still = try await first.tokens.get(alice.key)
        XCTAssertNotNil(still)
        let ended = try await first.applySecurityEvent(event(CAEP.sessionRevoked, Subject.issSub(ISSUER, "user-1")), context: RemovalContext(retriedAsOf: now - 30, pastWindow: false))
        XCTAssertEqual(ended.map(\.key), [alice.key], "within the 60 s grace")
        await first.close()

        // An entry adopted from an earlier version has no creation time: it is covered by any retry.
        let op = StubOP()
        let (client, ts) = try await signedIn(op)
        let store = PlainAppStore()
        await store.set("legacy", try JSONValue.object(ts.json).jsonData())
        let tokens = TokenManager(client: client, store: store, autoRefresh: false)
        let created = try await tokens.sessionCreatedAt("legacy")
        XCTAssertNil(created, "unknown, never the time it was read")
        let removed = try await tokens.removeIfCreated(atOrBefore: 0, "legacy")
        XCTAssertEqual(removed, .removed)
        let left = try await tokens.get("legacy")
        XCTAssertNil(left)
    }

    func testARetryIsAsOfTheEarlierOfTheSetsIatAndItsFirstFailure() {
        let evt = event(CAEP.sessionRevoked, Subject.issSub(ISSUER, "user-1"))
        let early = SecurityEvent(type: CAEP.sessionRevoked, payload: [:], set: ["jti": "j", "iat": 1, "sub_id": .object(evt.subject ?? [:])], raw: "")
        XCTAssertEqual(SSFReceiver.retriedAsOf(early, Date(timeIntervalSince1970: 500)), 1, "iat 1 is earlier")
        let late = SecurityEvent(type: CAEP.sessionRevoked, payload: [:], set: ["jti": "j", "iat": 900], raw: "")
        XCTAssertEqual(SSFReceiver.retriedAsOf(late, Date(timeIntervalSince1970: 500)), 500, "an iat after the first arrival is not trusted")
    }

    func testTheLibrarysRemovalsRunFirstAndAThrowingAppHandlerDoesNotHoldTheSet() async throws {
        let (op, first, _, alice, bob) = try await twoManagersWithAliceAndBob()
        // The receiver polls with bob's tokens; the event is about alice.
        try await first.activate(bob.key)
        let receiver = SSFReceiver(SSFReceiverConfiguration(transmitterIssuer: ISSUER, authorization: .oidc(first.client) { try await first.getTokenSet() },
                                                            pollInterval: 3600, transport: op, onEventReceived: nil))
        let sawTokens = Locked<[Bool]>([])
        receiver.onSessionRevoked { _ in
            let held = try await first.tokens.get(alice.key)
            sawTokens.withLock { $0.append(held != nil) }
            throw OIDCError(kind: .general, "the app's handler failed", code: "app_failed")
        }
        receiver.endsAccounts(first)
        let errors = Locked<[String]>([])
        receiver.onError { e, _ in errors.withLock { $0.append(e.code ?? "") } }
        let jti = try await op.queueSET(type: CAEP.sessionRevoked, payload: [:], subId: Subject.issSub(ISSUER, "user-1"))
        _ = try await receiver.start(catchUp: true)
        await receiver.stop()
        XCTAssertEqual(sawTokens.current, [false], "the removal ran before the app's handler")
        XCTAssertEqual(errors.current, ["app_failed"], "the app's failure is logged")
        let acks = await op.acks
        XCTAssertTrue(acks.contains(jti), "and the SET acknowledged")
        let status = await first.get(alice.key)?.status
        XCTAssertEqual(status, .ended)
        await first.close()
    }

    func testAFailingRemovalIsRedeliveredForFifteenMinutesThenRefusedAndRetriedLocally() async throws {
        let store = FailingDeletesStore()
        let (op, accounts, alice, bob) = try await aliceAndBobOver(store)
        try await accounts.activate(bob.key)
        let clock = TestClock()
        let receiver = SSFReceiver(SSFReceiverConfiguration(transmitterIssuer: ISSUER, authorization: .oidc(accounts.client) { try await accounts.getTokenSet() },
                                                            pollInterval: 3600, transport: op, onEventReceived: nil, now: { clock.now }))
        receiver.endsAccounts(accounts)
        let errors = Locked<[String]>([])
        receiver.onError { e, _ in errors.withLock { $0.append(e.code ?? "") } }
        await store.failDeletes(of: [], all: true)
        let jti = try await op.queueSET(type: CAEP.sessionRevoked, payload: [:], subId: Subject.issSub(ISSUER, "user-1"))
        // The first delivery, then polls by hand.
        _ = try await receiver.start(catchUp: true)
        await receiver.stop()
        clock.advance(600)
        try await receiver.poll()
        try await receiver.poll()
        var queued = await op.queuedCount
        XCTAssertEqual(queued, 1, "within the window the SET is left for the transmitter")
        XCTAssertEqual(errors.current, ["test_store_down"], "the failure is logged once")
        var pending = await receiver.pendingRemovalCount
        XCTAssertEqual(pending, 0)

        clock.advance(301)
        try await receiver.poll()
        pending = await receiver.pendingRemovalCount
        XCTAssertEqual(pending, 1, "past fifteen minutes it is kept locally")
        try await receiver.poll()
        queued = await op.queuedCount
        XCTAssertEqual(queued, 0, "and refused at the transmitter")
        let refused = await op.setErrs[jti]
        XCTAssertNotNil(refused)
        XCTAssertEqual(errors.current, ["test_store_down", "removal_failed"], "logged once more, and not at each local retry")

        await store.failDeletes(of: [])
        try await receiver.poll()
        pending = await receiver.pendingRemovalCount
        XCTAssertEqual(pending, 0, "a later poll's retry removes it")
        let left = try await accounts.tokens.get(alice.key)
        XCTAssertNil(left)
        let status = await accounts.get(alice.key)?.status
        XCTAssertEqual(status, .ended)
        await accounts.close()
    }

    func testASetPushedOutOfTheFailureTrackingIsPastItsWindowNotGivenAFreshOne() async throws {
        let store = FailingDeletesStore()
        let (op, accounts, _, _) = try await aliceAndBobOver(store)
        await op.configure {
            $0.sub = "user-3"
            $0.sid = "sid-3"
        }
        let carol = try await accounts.addAccount(using: StubBrowser(op: op)).account
        try await accounts.activate(carol.key)
        let receiver = SSFReceiver(SSFReceiverConfiguration(transmitterIssuer: ISSUER, authorization: .oidc(accounts.client) { try await accounts.getTokenSet() },
                                                            pollInterval: 3600, maxTrackedRemovalFailures: 1, transport: op, onEventReceived: nil))
        receiver.endsAccounts(accounts)
        let errors = Locked<[String]>([])
        receiver.onError { e, _ in errors.withLock { $0.append(e.code ?? "") } }
        await store.failDeletes(of: [plainTokenSlot(accountKey(iss: ISSUER, sub: "user-1")), plainTokenSlot(accountKey(iss: ISSUER, sub: "user-2"))])
        _ = try await op.queueSET(type: CAEP.sessionRevoked, payload: [:], subId: Subject.issSub(ISSUER, "user-1"), jti: "a-first")
        _ = try await op.queueSET(type: CAEP.sessionRevoked, payload: [:], subId: Subject.issSub(ISSUER, "user-2"), jti: "b-second")
        _ = try await receiver.start(catchUp: true)
        await receiver.stop()
        // With room to track one failure, the second pushed the first out: it is refused and kept locally at once,
        // well inside fifteen minutes.
        let pending = await receiver.pendingRemovalCount
        XCTAssertEqual(pending, 1)
        try await receiver.poll()
        try await receiver.poll()
        let refused = await op.setErrs
        XCTAssertNotNil(refused["a-first"])
        XCTAssertNil(refused["b-second"], "the one still tracked is inside its window")
        XCTAssertEqual(errors.current.filter { $0 == "removal_failed" }.count, 1, "and the first is never tracked afresh")
        await accounts.close()
    }

    func testASetIssuedMoreThanFifteenMinutesAgoIsPastItsWindowAtItsFirstFailure() async throws {
        let store = FailingDeletesStore()
        let (op, accounts, _, bob) = try await aliceAndBobOver(store)
        try await accounts.activate(bob.key)
        let clock = TestClock()
        let receiver = SSFReceiver(SSFReceiverConfiguration(transmitterIssuer: ISSUER, authorization: .oidc(accounts.client) { try await accounts.getTokenSet() },
                                                            pollInterval: 3600, transport: op, onEventReceived: nil, now: { clock.now }))
        receiver.endsAccounts(accounts)
        let errors = Locked<[String]>([])
        receiver.onError { e, _ in errors.withLock { $0.append(e.code ?? "") } }
        await store.failDeletes(of: [plainTokenSlot(accountKey(iss: ISSUER, sub: "user-1"))])
        _ = try await op.queueSET(type: CAEP.sessionRevoked, payload: [:], subId: Subject.issSub(ISSUER, "user-1"), jti: "old")
        // The receiver first sees it sixteen minutes after it was issued, with no failure tracked for it.
        clock.advance(16 * 60)
        _ = try await receiver.start(catchUp: true)
        await receiver.stop()
        let pending = await receiver.pendingRemovalCount
        XCTAssertEqual(pending, 1, "refused and kept locally at its first failure")
        let refused = await op.setErrs["old"]
        XCTAssertNotNil(refused)
        XCTAssertTrue(errors.current.contains("removal_failed"))
        await accounts.close()
    }

    func testARetryPassHasABudgetARotatingCursorAndLogsOnceWhenItRunsOut() async throws {
        let (op, first, _, _, bob) = try await twoManagersWithAliceAndBob()
        try await first.activate(bob.key)
        let receiver = SSFReceiver(SSFReceiverConfiguration(transmitterIssuer: ISSUER, authorization: .oidc(first.client) { try await first.getTokenSet() },
                                                            pollInterval: 3600, removalRedeliveryWindow: 0, removalRetriesPerPoll: 2,
                                                            transport: op, onEventReceived: nil))
        let retried = Locked<[String]>([])
        receiver.onRemoval(CAEP.sessionRevoked) { evt, context in
            if context.retriedAsOf != nil { retried.withLock { $0.append(evt.subject?.string("sub") ?? "") } }
            throw OIDCError(kind: .general, "cannot remove", code: "test_store_down")
        }
        let warnings = Locked<[String]>([])
        let saved = OIDCLog.handler
        OIDCLog.handler = { level, message in if level == .warning, message.contains("retry list") { warnings.withLock { $0.append(message) } } }
        defer { OIDCLog.handler = saved }
        for (jti, sub) in [("a", "u1"), ("b", "u2"), ("c", "u3")] {
            _ = try await op.queueSET(type: CAEP.sessionRevoked, payload: [:], subId: Subject.issSub(ISSUER, sub), jti: jti)
        }
        _ = try await receiver.start(catchUp: true)
        await receiver.stop()
        try await receiver.poll()
        try await receiver.poll()
        let pending = await receiver.pendingRemovalCount
        XCTAssertEqual(pending, 3)
        let order = retried.current
        XCTAssertGreaterThanOrEqual(order.count, 6)
        XCTAssertEqual(order.count % 2, 0, "two a pass")
        for (i, sub) in order.enumerated() { XCTAssertEqual(sub, ["u1", "u2", "u3"][i % 3], "each pass starts where the last stopped") }
        XCTAssertEqual(warnings.current.count, 1, "running out of budget is logged once")
    }

    func testASignOutNeverFailsOnAKeyProblemAndDeletesTheSlotWithoutDecrypting() async throws {
        let op = StubOP()
        let (client, ts) = try await signedIn(op)
        let store = PlainAppStore()
        let writer = TokenManager(client: client, store: store, autoRefresh: false, cache: TokenCacheOptions(keyProvider: try staticProvider()))
        try await writer.set("k", ts)
        let index = try staticProvider().indexKey()
        let broken = CallbackCacheKeyProvider(current: { try staticProvider().current() },
                                              byId: { _ in throw OIDCError(kind: .general, "key service down", code: "cache_key_unavailable") },
                                              indexKey: { index })
        let tokens = TokenManager(client: client, store: store, autoRefresh: false, cache: TokenCacheOptions(keyProvider: broken))
        _ = try await tokens.delete("k")
        let left = await store.values
        XCTAssertTrue(left.isEmpty, "the slot is gone although nothing could be decrypted")

        // And an AccountManager's sign-out of an account whose tokens are under a key it lacks.
        let shared = PlainAppStore()
        let old = try staticProvider()
        let firstManager = try await AccountManager(client: client, options: AccountManagerOptions(store: shared, cache: TokenCacheOptions(keyProvider: old))).restore()
        let alice = try await firstManager.signIn(using: StubBrowser(op: op)).account
        await firstManager.close()
        let rotated = TokenManager(client: client, store: shared, autoRefresh: false,
                                   cache: TokenCacheOptions(keyProvider: try staticProvider(current: "k2", kids: ["k1", "k2"])))
        _ = try await rotated.refresh(alice.key)
        let lagging = try await AccountManager(client: client, options: AccountManagerOptions(store: shared, cache: TokenCacheOptions(keyProvider: old))).restore()
        _ = try await lagging.signOut(alice.key, revoke: false, endSession: false)
        let gone = try await rotated.get(alice.key)
        XCTAssertNil(gone)
        let status = await lagging.get(alice.key)?.status
        XCTAssertEqual(status, .signedOut)
    }

    func testAReceiverEndsAccountsOnlyOnceWired() async throws {
        for wired in [false, true] {
            let (op, first, _, alice, bob) = try await twoManagersWithAliceAndBob()
            try await first.activate(alice.key)
            let receiver = SSFReceiver(SSFReceiverConfiguration(transmitterIssuer: ISSUER, authorization: .oidc(first.client) { try await first.getTokenSet() },
                                                                pollInterval: 3600, transport: op, onEventReceived: nil))
            if wired { receiver.endsAccounts(first) }
            _ = try await op.queueSET(type: CAEP.sessionRevoked, payload: [:], subId: Subject.issSub(ISSUER, "user-1"))
            try await receiver.start(catchUp: true)
            await receiver.stop()
            let aliceTokens = try await first.tokens.get(alice.key)
            let bobTokens = try await first.tokens.get(bob.key)
            XCTAssertEqual(aliceTokens == nil, wired, wired ? "a wired receiver ends the account" : "nothing changes by default")
            XCTAssertNotNil(bobTokens)
            await first.close()
        }
    }

    func testAnAccountListUnderAKeyThisProcessLacksIsNeitherEmptiedNorWrittenOver() async throws {
        let op = StubOP()
        let store = PlainAppStore()
        let client = try await makeClient(op)
        func manager(_ provider: StaticCacheKeyProvider) async throws -> AccountManager {
            AccountManager(client: client, options: AccountManagerOptions(store: store, cache: TokenCacheOptions(keyProvider: provider)))
        }
        // The first process to have the new key (k2) signs alice in.
        let rotated = try await manager(try staticProvider(current: "k2", kids: ["k1", "k2"])).restore()
        let alice = try await rotated.signIn(using: StubBrowser(op: op)).account
        let before = await store.values
        // A process still on k1 alone cannot read the list: restore says so, and nothing in the store changes.
        let lagging = try await manager(try staticProvider())
        do {
            _ = try await lagging.restore()
            XCTFail("an unreadable list was taken for an empty one")
        } catch let e as OIDCError {
            XCTAssertEqual(e.code, "cache_entry_unreadable")
        }
        let after = await store.values
        XCTAssertEqual(after, before, "the lagging process deleted or wrote nothing")
        let tokens = try await rotated.tokens.get(alice.key)
        XCTAssertNotNil(tokens)
        let status = await rotated.get(alice.key)?.status
        XCTAssertEqual(status, .signedIn)
    }

    func testTokensUnderAKeyThisProcessLacksAreNotDeletedOnActivation() async throws {
        let op = StubOP()
        let store = PlainAppStore()
        let client = try await makeClient(op)
        let old = try staticProvider()
        let first = try await AccountManager(client: client, options: AccountManagerOptions(store: store, cache: TokenCacheOptions(keyProvider: old))).restore()
        let alice = try await first.signIn(using: StubBrowser(op: op)).account
        await first.close()
        // Another process, already on k2, refreshes alice's tokens: they are now under k2, the list still under k1.
        let rotated = TokenManager(client: client, store: store, autoRefresh: false,
                                   cache: TokenCacheOptions(keyProvider: try staticProvider(current: "k2", kids: ["k1", "k2"])))
        _ = try await rotated.refresh(alice.key)
        let errors = Locked<[String]>([])
        let lagging = AccountManager(client: client, options: AccountManagerOptions(store: store, cache: TokenCacheOptions(keyProvider: old)))
        let sub = lagging.events.subscribe { if case .activationError(_, let e) = $0 { errors.withLock { $0.append(e.code ?? "") } } }
        defer { sub.cancel() }
        _ = try await lagging.restore()
        XCTAssertEqual(errors.current, ["cache_entry_unreadable"])
        let held = try await rotated.get(alice.key)
        XCTAssertNotNil(held, "the tokens were left for the processes that hold k2")
        let status = await lagging.get(alice.key)?.status
        XCTAssertEqual(status, .signedIn, "not marked tokens-missing")
        let relisted = try await AccountManager(client: client, options: AccountManagerOptions(store: store, cache: TokenCacheOptions(keyProvider: old))).restore()
        let stored = await relisted.get(alice.key)?.status
        XCTAssertNotEqual(stored, .tokensMissing)
    }

    func testAnEventEndsAnAccountAnotherManagerAddedAfterThisOneRestored() async throws {
        let op = StubOP()
        let store = MemoryTokenStore()
        let client = try await makeClient(op)
        let listening = try await AccountManager(client: client, options: AccountManagerOptions(store: store)).restore()
        let other = try await AccountManager(client: client, options: AccountManagerOptions(store: store)).restore()
        let alice = try await other.signIn(using: StubBrowser(op: op)).account
        let ended = try await listening.applySecurityEvent(event(CAEP.sessionRevoked, Subject.issSub(ISSUER, "user-1")))
        XCTAssertEqual(ended.map(\.key), [alice.key])
        let left = try await other.tokens.get(alice.key)
        XCTAssertNil(left)
    }

    #if canImport(Security)
    func testKeychainStoreInstancesShareOneLockPerItem() async throws {
        let one = KeychainItems(service: "svc", accessGroup: nil, useDataProtectionKeychain: false)
        let two = KeychainItems(service: "svc", accessGroup: nil, useDataProtectionKeychain: false)
        XCTAssertTrue(one.itemLock("k") === two.itemLock("k"), "two stores naming one item share its lock")
        XCTAssertFalse(one.itemLock("k") === one.itemLock("other"))
        XCTAssertFalse(one.itemLock("k") === KeychainItems(service: "svc2", accessGroup: nil, useDataProtectionKeychain: false).itemLock("k"))
    }

    func testKeychainCompareAndSetAcrossStoreInstances() async throws {
        let service = "oidc-caep-client.tests.cas-" + Base64URL.encode(secureRandom(6))
        let a = KeychainTokenStore(service: service)
        let b = KeychainTokenStore(service: service)
        let start = Data("start".utf8)
        try await a.set("k", start)
        // A reads, B deletes (a sign-out), A writes back over what it read: refused.
        let read = try await a.get("k")
        XCTAssertEqual(read, start)
        try await b.delete("k")
        let resurrected = try await a.compareAndSet("k", expected: read, Data("refreshed".utf8))
        XCTAssertFalse(resurrected, "a write-back over a deleted item is refused")
        let left = try await b.get("k")
        XCTAssertNil(left)
        let created = try await b.compareAndSet("k", expected: nil, start)
        XCTAssertTrue(created)
        try await a.delete("k")
    }

    #if canImport(CryptoKit)
    func testRequiredSecureEnclaveRefusesAnUnwrappedKeyItem() async throws {
        let service = "oidc-caep-client.tests.cache-key-" + Base64URL.encode(secureRandom(6))
        let unwrapped = KeychainCacheKeyProvider(service: service, secureEnclave: .never)
        _ = try await unwrapped.current()
        let required = KeychainCacheKeyProvider(service: service, secureEnclave: .required)
        do {
            _ = try await required.current()
            XCTFail(".required used an unwrapped key")
        } catch let e as OIDCError {
            XCTAssertEqual(e.code, "cache_key_unavailable")
        }
        try await unwrapped.delete()
    }
    #endif
    #endif

    // MARK: 7: DPoP modes

    func testDPoPModes() async throws {
        let op = StubOP()
        let asBefore = try await makeClient(op, dpop: false)
        XCTAssertNil(asBefore.dpopKey, "the default is unchanged: no DPoP unless configured")
        let auto = try await makeClient(op, dpop: false) { $0.dpopMode = .auto }
        XCTAssertNotNil(auto.dpopKey)
        await op.configure { $0.metadataRemovals = ["dpop_signing_alg_values_supported"] }
        let autoUnadvertised = try await makeClient(op, dpop: false) { $0.dpopMode = .auto }
        XCTAssertNil(autoUnadvertised.dpopKey)
        let always = try await makeClient(op, dpop: false) { $0.dpopMode = .always }
        XCTAssertNotNil(always.dpopKey)
    }

    // MARK: 8: redaction

    func testNothingSecretIsPrinted() async throws {
        let op = StubOP()
        let (client, ts) = try await signedIn(op)
        var dumped = ""
        dump(ts, to: &dumped)
        for text in [ts.description, ts.debugDescription, "\(ts)", String(reflecting: ts), dumped] {
            for secret in [ts.accessToken, ts.refreshToken!, ts.idToken!] { XCTAssertFalse(text.contains(secret), text) }
            XCTAssertTrue(text.contains("redacted"))
        }
        let tx = AuthorizationTransaction(state: "st4te", nonce: "n0nce", codeVerifier: "v3rifier", redirectURI: "x:/cb", maxAge: nil,
                                          acrValues: nil, expectedSub: nil, context: nil, issuer: ISSUER, clientID: "c", createdAt: 0)
        var txDump = ""
        dump(tx, to: &txDump)
        for text in [tx.description, String(reflecting: tx), txDump] {
            for secret in ["st4te", "n0nce", "v3rifier"] { XCTAssertFalse(text.contains(secret)) }
        }
        let key = try XCTUnwrap(client.dpopKey)
        var keyDump = ""
        dump(key, to: &keyDump)
        for text in [key.description, String(reflecting: key), keyDump, String(describing: key.signer)] {
            XCTAssertFalse(text.contains("\"d\""), text)
        }
        let provider = MemoryCacheKeyProvider()
        let cacheKey = provider.current()
        let raw = cacheKey.key.withUnsafeBytes { Base64URL.encode(Data($0)) }
        var providerDump = ""
        dump(provider, to: &providerDump)
        dump(cacheKey, to: &providerDump)
        let callback = CallbackCacheKeyProvider(current: { cacheKey }, byId: { _ in cacheKey }, indexKey: { provider.indexKey() })
        dump(callback, to: &providerDump)
        var texts = [cacheKey.description, String(reflecting: cacheKey), provider.description, callback.description, String(reflecting: callback), providerDump]
        #if canImport(Security) && canImport(CryptoKit)
        let keychain = KeychainCacheKeyProvider(service: "never-written", secureEnclave: .never)
        dump(keychain, to: &providerDump)
        texts += [keychain.description, String(reflecting: keychain), providerDump]
        #endif
        for text in texts {
            XCTAssertFalse(text.contains(raw))
        }
        XCTAssertTrue(callback.description.contains("redacted"))
    }

    // MARK: Review fixes: removals that keep failing, push, sign-out without an index key, refused refresh

    /// A receiver over `op` whose own bearer token is a separate sign-in, so it outlives the accounts it ends.
    private func receiver(_ op: StubOP, clock: TestClock, maxTracked: Int = 10_000, jtiCacheSize: Int = 10_000) async throws -> SSFReceiver {
        let (client, ts) = try await signedIn(op)
        return SSFReceiver(SSFReceiverConfiguration(transmitterIssuer: ISSUER, authorization: .oidc(client) { ts },
                                                    pollInterval: 3600, maxTrackedRemovalFailures: maxTracked, jtiCacheSize: jtiCacheSize,
                                                    transport: op, onEventReceived: nil, now: { clock.now }))
    }

    func testAFailingRemovalIsRetriedLocallyWhenTheTransmitterStopsSendingIt() async throws {
        let store = FailingDeletesStore()
        let (op, accounts, alice, bob) = try await aliceAndBobOver(store)
        try await accounts.activate(bob.key)
        let clock = TestClock()
        let receiver = try await receiver(op, clock: clock)
        receiver.endsAccounts(accounts)
        await store.failDeletes(of: [plainTokenSlot(alice.key)])
        _ = try await op.queueSET(type: CAEP.sessionRevoked, payload: [:], subId: Subject.issSub(ISSUER, "user-1"))
        _ = try await receiver.start(catchUp: true)
        await receiver.stop()
        await op.dropQueued()
        clock.advance(901)
        try await receiver.poll()
        var pending = await receiver.pendingRemovalCount
        XCTAssertEqual(pending, 1, "past its window a tracked failure goes on the retry list with no redelivery")
        await store.failDeletes(of: [])
        try await receiver.poll()
        pending = await receiver.pendingRemovalCount
        XCTAssertEqual(pending, 0)
        let left = try await accounts.tokens.get(alice.key)
        XCTAssertNil(left, "and a later retry removes it")
        await accounts.close()
    }

    func testAPushedSetWhoseRemovalFailsIsAnErrorWithTheSameWindowAndRetryList() async throws {
        let store = FailingDeletesStore()
        let (op, accounts, alice, bob) = try await aliceAndBobOver(store)
        try await accounts.activate(bob.key)
        let clock = TestClock()
        let receiver = try await receiver(op, clock: clock)
        receiver.endsAccounts(accounts)
        _ = try await receiver.start(catchUp: true)
        await receiver.stop()
        await store.failDeletes(of: [plainTokenSlot(alice.key)])
        let token = try await op.makeSET(type: CAEP.sessionRevoked, subId: Subject.issSub(ISSUER, "user-1"), jti: "pushed")
        for advance in [0.0, 600] {
            clock.advance(advance)
            do {
                _ = try await receiver.receiveSet(token)
                XCTFail("a failed removal was answered as received")
            } catch let e as OIDCError {
                XCTAssertEqual(e.code, "removal_failed")
            }
            let pending = await receiver.pendingRemovalCount
            XCTAssertEqual(pending, 0, "within the window it is left for the transmitter to send again")
        }
        clock.advance(301)
        do {
            _ = try await receiver.receiveSet(token)
            XCTFail("a failed removal was answered as received")
        } catch let e as OIDCError {
            XCTAssertEqual(e.code, "removal_failed")
        }
        var pending = await receiver.pendingRemovalCount
        XCTAssertEqual(pending, 1, "past it the removal is kept locally")
        let refused = await op.setErrs["pushed"]
        XCTAssertNil(refused, "a pushed SET has no setErrs")
        await store.failDeletes(of: [])
        // The next push, about nobody here, retries it.
        let other = try await op.makeSET(type: CAEP.sessionRevoked, subId: Subject.issSub(ISSUER, "user-9"))
        let received = try await receiver.receiveSet(other)
        XCTAssertEqual(received.count, 1)
        pending = await receiver.pendingRemovalCount
        XCTAssertEqual(pending, 0)
        let left = try await accounts.tokens.get(alice.key)
        XCTAssertNil(left)
        await accounts.close()
    }

    func testTheCaptureIsKeptWithTheReceiversEntryAndWithoutOnePastTheWindowTheSignInIsKept() async throws {
        // A SET first seen past its window (as after a restart) has no capture: a sign-in under a key this process
        // lacks is kept, and the retry is not a failure.
        var op = StubOP()
        var (lagging, rotated, alice) = try await aliceUnderAKeyTheManagerLacks(op)
        var clock = TestClock()
        var rx = try await receiver(op, clock: clock)
        rx.endsAccounts(lagging)
        _ = try await op.queueSET(type: CAEP.sessionRevoked, payload: [:], subId: Subject.issSub(ISSUER, "user-1"), jti: "old")
        clock.advance(16 * 60)
        _ = try await rx.start(catchUp: true)
        await rx.stop()
        try await rx.poll()
        var pending = await rx.pendingRemovalCount
        XCTAssertEqual(pending, 0)
        let kept = try await rotated.get(alice.key)
        XCTAssertNotNil(kept, "no capture was kept for it, so the sign-in is kept")
        await lagging.close()

        // A capture made at the first failure goes with the SET when it is pushed out of the tracking, and past
        // the window that sign-in is deleted.
        op = StubOP()
        (lagging, rotated, alice) = try await aliceUnderAKeyTheManagerLacks(op)
        clock = TestClock()
        rx = try await receiver(op, clock: clock, maxTracked: 1)
        rx.endsAccounts(lagging)
        _ = try await op.queueSET(type: CAEP.sessionRevoked, payload: [:], subId: Subject.issSub(ISSUER, "user-1"), jti: "first")
        _ = try await rx.start(catchUp: true)
        await rx.stop()
        let held = try await rotated.get(alice.key)
        XCTAssertNotNil(held, "within the window it is left")
        _ = try await op.queueSET(type: CAEP.sessionRevoked, payload: [:], subId: Subject.issSub(ISSUER, "user-1"), jti: "second")
        try await rx.poll()
        let gone = try await rotated.get(alice.key)
        XCTAssertNil(gone, "the evicted SET kept its capture, and its retry deleted that sign-in")
        pending = await rx.pendingRemovalCount
        XCTAssertEqual(pending, 0)
        await lagging.close()

        // The same, with alice signed in again after the first failure: the evicted SET's capture names the old
        // marker, so the new sign-in is kept. A capture made afresh at the retry would have deleted it.
        op = StubOP()
        (lagging, rotated, alice) = try await aliceUnderAKeyTheManagerLacks(op)
        clock = TestClock()
        rx = try await receiver(op, clock: clock, maxTracked: 1)
        rx.endsAccounts(lagging)
        // Sees each local retry of "first" and the capture it carried.
        let retries = Locked<[String?]>([])
        let aliceKey = alice.key
        rx.onRemoval(CAEP.sessionRevoked) { evt, context in
            if context.pastWindow, evt.jti == "first" { retries.withLock { $0.append(context.state.marker(aliceKey)) } }
        }
        _ = try await op.queueSET(type: CAEP.sessionRevoked, payload: [:], subId: Subject.issSub(ISSUER, "user-1"), jti: "first")
        _ = try await rx.start(catchUp: true)
        await rx.stop()
        let again = try await unwrapped(await rotated.get(alice.key))
        try await rotated.set(alice.key, again)
        _ = try await op.queueSET(type: CAEP.sessionRevoked, payload: [:], subId: Subject.issSub(ISSUER, "user-1"), jti: "second")
        try await rx.poll()
        let newer = try await rotated.get(alice.key)
        XCTAssertNotNil(newer, "the sign-in made after the first failure is kept")
        pending = await rx.pendingRemovalCount
        XCTAssertEqual(pending, 0, "and the evicted SET's retry is done, not a failure")
        XCTAssertEqual(retries.current.count, 1, "the evicted SET was retried locally once")
        XCTAssertNotNil(retries.current.first ?? nil, "carrying the marker captured at its first failure")
        await lagging.close()
    }

    func testTwoForgetsTogetherForgetOnceAndASignInDuringTheDeleteIsKept() async throws {
        let op = StubOP()
        let client = try await makeClient(op)
        let store = SlowDeletesStore()
        let accounts = try await AccountManager(client: client, options: AccountManagerOptions(store: store)).restore()
        let alice = try await accounts.signIn(using: StubBrowser(op: op)).account
        _ = try await accounts.signOut(alice.key, revoke: false, endSession: false)
        let forgotten = Locked(0)
        let sub = accounts.events.subscribe { if case .forgotten = $0 { forgotten.withLock { $0 += 1 } } }
        defer { sub.cancel() }
        async let one: Void = accounts.forget(alice.key)
        async let two: Void = accounts.forget(alice.key)
        _ = try await (one, two)
        XCTAssertEqual(forgotten.current, 1)
        let gone = await accounts.get(alice.key)
        XCTAssertNil(gone)

        // A sign-in that finishes while the tokens are being deleted keeps the account.
        let bob = try await accounts.signIn(using: StubBrowser(op: op)).account
        _ = try await accounts.signOut(bob.key, revoke: false, endSession: false)
        await store.afterNextDelete { _ = try? await accounts.signIn(using: StubBrowser(op: op)) }
        do {
            try await accounts.forget(bob.key)
            XCTFail("an account signed in during the forget was forgotten")
        } catch let e as OIDCError {
            XCTAssertEqual(e.code, "account_signed_in")
        }
        let status = await accounts.get(bob.key)?.status
        XCTAssertEqual(status, .signedIn)
        let held = try await accounts.tokens.get(bob.key)
        XCTAssertNotNil(held)
        XCTAssertEqual(forgotten.current, 1)
        await accounts.close()
    }

    func testASignOutOfEveryAccountThatFailsPartWayStillDeactivatesAndAnnounces() async throws {
        let store = FailingDeletesStore()
        let (_, accounts, alice, bob) = try await aliceAndBobOver(store)
        try await accounts.activate(alice.key)
        let changes = Locked(0)
        let sub = accounts.events.subscribe { if case .change = $0 { changes.withLock { $0 += 1 } } }
        defer { sub.cancel() }
        await store.failDeletes(of: [plainTokenSlot(bob.key)])
        do {
            _ = try await accounts.signOutAll(revoke: false, endSession: false)
            XCTFail("a failed delete was taken as a sign-out")
        } catch let e as OIDCError {
            XCTAssertEqual(e.code, "test_store_down")
        }
        let aliceStatus = await accounts.get(alice.key)?.status
        let bobStatus = await accounts.get(bob.key)?.status
        XCTAssertEqual(aliceStatus, .signedOut)
        XCTAssertEqual(bobStatus, .signedIn)
        let active = await accounts.active
        XCTAssertNil(active, "the signed-out active account is deactivated")
        XCTAssertGreaterThan(changes.current, 0)
        await accounts.close()
    }

    func testAPushedSetSentAgainAfterItWasRefusedAddsNoSecondRetryEntry() async throws {
        let store = FailingDeletesStore()
        let (op, accounts, alice, bob) = try await aliceAndBobOver(store)
        try await accounts.activate(bob.key)
        let clock = TestClock()
        // A replay cache of one, so the refused SET's jti is forgotten and it is checked again when it comes back.
        let rx = try await receiver(op, clock: clock, jtiCacheSize: 1)
        rx.endsAccounts(accounts)
        _ = try await rx.start(catchUp: true)
        await rx.stop()
        await store.failDeletes(of: [plainTokenSlot(alice.key)])
        let token = try await op.makeSET(type: CAEP.sessionRevoked, subId: Subject.issSub(ISSUER, "user-1"), jti: "pushed")
        _ = try? await rx.receiveSet(token)
        clock.advance(901)
        _ = try? await rx.receiveSet(token)
        var pending = await rx.pendingRemovalCount
        XCTAssertEqual(pending, 1)
        let other = try await op.makeSET(type: CAEP.sessionRevoked, subId: Subject.issSub(ISSUER, "user-9"))
        _ = try await rx.receiveSet(other)
        do {
            _ = try await rx.receiveSet(token)
            XCTFail("a refused SET sent again was answered as received")
        } catch let e as OIDCError {
            XCTAssertEqual(e.code, "removal_failed")
        }
        pending = await rx.pendingRemovalCount
        XCTAssertEqual(pending, 1, "still one retry entry")
        await accounts.close()
    }

    func testTheRetryLifetimeUsesTheLongestAbsoluteLifetimeNoted() async throws {
        let rx = SSFReceiver(SSFReceiverConfiguration(transmitterIssuer: ISSUER, removalRedeliveryWindow: 100, transport: StubOP(),
                                                      onEventReceived: nil))
        rx.noteRemovalAbsoluteLifetime(1000)
        rx.noteRemovalAbsoluteLifetime(500)
        rx.noteRemovalAbsoluteLifetime(1000)
        var lifetime = await rx.pendingRemovalLifetime
        XCTAssertEqual(lifetime, 100 + 1000 + 60)
        rx.noteRemovalAbsoluteLifetime(0)
        lifetime = await rx.pendingRemovalLifetime
        XCTAssertEqual(lifetime, 100 + 30 * 86_400 + 60, "a cache with the absolute lifetime off counts as 30 days")
    }

    func testOnLeaveRunsOncePerAccountForASetNotAtEachRedelivery() async throws {
        let store = FailingDeletesStore()
        let op = StubOP()
        let client = try await makeClient(op)
        let left = Locked<[String]>([])
        let accounts = try await AccountManager(client: client, options: AccountManagerOptions(
            store: store, onLeave: { a, _ in left.withLock { $0.append(a.key) } })).restore()
        let alice = try await accounts.signIn(using: StubBrowser(op: op)).account
        let clock = TestClock()
        let rx = try await receiver(op, clock: clock)
        rx.endsAccounts(accounts)
        await store.failDeletes(of: [plainTokenSlot(alice.key)])
        _ = try await op.queueSET(type: CAEP.sessionRevoked, payload: [:], subId: Subject.issSub(ISSUER, "user-1"))
        _ = try await rx.start(catchUp: true)
        await rx.stop()
        try await rx.poll()
        try await rx.poll()
        XCTAssertEqual(left.current, [alice.key])
        await store.failDeletes(of: [])
        try await rx.poll()
        let gone = try await accounts.tokens.get(alice.key)
        XCTAssertNil(gone)
        XCTAssertEqual(left.current, [alice.key], "not again when the removal finally succeeds")
        await accounts.close()
    }

    func testWithoutTheIndexKeyASignOutThrowsAndChangesNothing() async throws {
        let op = StubOP()
        let (client, ts) = try await signedIn(op)
        let store = PlainAppStore()
        let good = try staticProvider()
        let broken = Locked(false)
        let provider = CallbackCacheKeyProvider(current: { good.current() }, byId: { good.byId($0) },
                                                indexKey: {
                                                    if broken.current { throw StubError("index key unavailable") }
                                                    return good.indexKey()
                                                })
        let tokens = TokenManager(client: client, store: store, autoRefresh: false, cache: TokenCacheOptions(keyProvider: provider))
        try await tokens.set("k", ts)
        let removed = Locked(0)
        let sub = tokens.events.subscribe { if case .removed = $0 { removed.withLock { $0 += 1 } } }
        defer { sub.cancel() }
        broken.withLock { $0 = true }
        do {
            _ = try await tokens.delete("k")
            XCTFail("a delete that could not find the slot succeeded")
        } catch let e as OIDCError {
            XCTAssertEqual(e.code, "cache_key_unavailable")
        }
        XCTAssertEqual(removed.current, 0, "nothing is announced as removed")
        let kept = await store.values.count
        XCTAssertEqual(kept, 1)

        // An account's sign-out keeps its status.
        broken.withLock { $0 = false }
        let accounts = try await AccountManager(client: client, options: AccountManagerOptions(store: PlainAppStore(), cache: TokenCacheOptions(keyProvider: provider))).restore()
        let alice = try await accounts.signIn(using: StubBrowser(op: op)).account
        broken.withLock { $0 = true }
        do {
            _ = try await accounts.signOut(alice.key, revoke: false, endSession: false)
            XCTFail("a sign-out that could not find the slot succeeded")
        } catch let e as OIDCError {
            XCTAssertEqual(e.code, "cache_key_unavailable")
        }
        let status = await accounts.get(alice.key)?.status
        XCTAssertEqual(status, .signedIn)
        broken.withLock { $0 = false }
        _ = try await accounts.signOut(alice.key, revoke: false, endSession: false)
        let after = await accounts.get(alice.key)?.status
        XCTAssertEqual(after, .signedOut)

        // Forgetting it needs the slot too, and leaves the list as it was when the slot cannot be found.
        broken.withLock { $0 = true }
        do {
            try await accounts.forget(alice.key)
            XCTFail("a forget that could not find the slot succeeded")
        } catch let e as OIDCError {
            XCTAssertEqual(e.code, "cache_key_unavailable")
        }
        let listed = await accounts.get(alice.key)
        XCTAssertNotNil(listed)
        broken.withLock { $0 = false }
        try await accounts.forget(alice.key)
        let forgotten = await accounts.get(alice.key)
        XCTAssertNil(forgotten)
        await accounts.close()
    }

    func testARefusedRefreshTokenIsRemovedAfterLosingToATouchAndCacheBusyWhenItAlwaysLoses() async throws {
        for touches in [1, 8] {
            let op = StubOP()
            let (client, ts) = try await signedIn(op)
            let store = TouchingStore()
            let provider = try staticProvider()
            let tokens = TokenManager(client: client, store: store, autoRefresh: false, cache: TokenCacheOptions(keyProvider: provider))
            try await tokens.set("k", ts)
            let offset = Locked<TimeInterval>(0)
            let toucher = SecureCache(store: store, namespace: "tokens", provider: provider, idleTimeout: 0, absoluteLifetime: 0,
                                      now: { Date().addingTimeInterval(offset.current) })
            await store.beforeDelete(touches) {
                offset.withLock { $0 += 2 * SecureCache.touchInterval }
                _ = try? await toucher.read("k", touch: true)
            }
            _ = try await client.revoke(try unwrapped(ts.refreshToken))
            do {
                _ = try await tokens.refresh("k")
                XCTFail("a refused refresh token was taken")
            } catch let e as OIDCError {
                if touches == 1 {
                    XCTAssertEqual(e.code, "invalid_grant", "the second compare-and-set removes it")
                    let left = await store.values.count
                    XCTAssertEqual(left, 0)
                } else {
                    XCTAssertEqual(e.code, "cache_busy", "every compare-and-set lost")
                    let left = await store.values.count
                    XCTAssertEqual(left, 1)
                }
            }
        }
    }

    // MARK: 9: hardening

    func testCoreDumpsCanBeTurnedOffOnRequest() {
        XCTAssertTrue(ProcessHardening.disableCoreDumps())
    }
}

/// Starts every waiter at once.
actor Gate {
    private var waiters: [CheckedContinuation<Void, Never>] = []
    private var isOpen = false
    func wait() async {
        if isOpen { return }
        await withCheckedContinuation { waiters.append($0) }
    }
    func open() {
        isOpen = true
        for w in waiters { w.resume() }
        waiters = []
    }
}

/// `XCTUnwrap` for a value that needs `await` (its autoclosure cannot hold one).
func unwrapped<T>(_ value: T?, file: StaticString = #filePath, line: UInt = #line) throws -> T {
    try XCTUnwrap(value, file: file, line: line)
}

/// A store that runs `hook` before each of the first `count` conditional deletes, as another process touching
/// the entry just then.
actor TouchingStore: TokenStore {
    var values: [String: Data] = [:]
    private var remaining = 0
    private var hook: (@Sendable () async -> Void)?
    nonisolated var isPersistent: Bool { false }
    nonisolated var defaultCacheKeyProvider: (any CacheKeyProvider)? { nil }

    func beforeDelete(_ count: Int, _ hook: @escaping @Sendable () async -> Void) {
        remaining = count
        self.hook = hook
    }

    func get(_ key: String) -> Data? { values[key] }
    func set(_ key: String, _ value: Data) { values[key] = value }
    func delete(_ key: String) { values[key] = nil }
    func compareAndSet(_ key: String, expected: Data?, _ next: Data?) async -> Bool {
        if next == nil, remaining > 0, let hook {
            remaining -= 1
            await hook()
        }
        guard values[key] == expected else { return false }
        values[key] = next
        return true
    }
}

/// A store whose deletes take a moment, and that runs a hook once right after the next delete.
actor SlowDeletesStore: TokenStore {
    var values: [String: Data] = [:]
    private var hook: (@Sendable () async -> Void)?
    nonisolated var isPersistent: Bool { false }
    nonisolated var defaultCacheKeyProvider: (any CacheKeyProvider)? { nil }

    func afterNextDelete(_ hook: @escaping @Sendable () async -> Void) { self.hook = hook }
    func get(_ key: String) -> Data? { values[key] }
    func set(_ key: String, _ value: Data) { values[key] = value }
    func delete(_ key: String) async {
        try? await Task.sleep(nanoseconds: 50_000_000)
        values[key] = nil
        if let hook {
            self.hook = nil
            await hook()
        }
    }
    func compareAndSet(_ key: String, expected: Data?, _ next: Data?) -> Bool {
        guard values[key] == expected else { return false }
        values[key] = next
        return true
    }
}

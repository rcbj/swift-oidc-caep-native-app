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
        XCTAssertNotNil(record["createdAt"])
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
        let unreadable = try await gone.get("k")
        XCTAssertNil(unreadable, "an entry under a kid this process lacks is no session")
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
        SecurityEvent(type: type, payload: [:], set: ["sub_id": .object(subject), "jti": "j", "iss": .string(ISSUER), "iat": 1], raw: "")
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
        for text in [cacheKey.description, String(reflecting: cacheKey), provider.description, providerDump] {
            XCTAssertFalse(text.contains(raw))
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

---
title: Token cache security
---

# Token cache security

`TokenManager` and `AccountManager` keep each account's tokens (access, refresh and ID token, and the validated claims) and the account list in a `TokenStore`. Nothing is cached less than before. This page lists what protects those entries, every option, and its default.

**Every default works with nothing outside the process.** No Keychain entitlement, no code signature, no key service, no shared store and no Shared Signals transmitter is needed. The parts that need one of those are off until the app turns them on.

## Defaults

| Feature | Default | Option |
|---|---|---|
| Entries of `MemoryTokenStore` encrypted (AES-256-GCM) | **On.** A random 256-bit key made when the store is made, held in memory only, never written, exported or logged | `TokenCacheOptions.keyProvider` replaces it |
| Entries of `KeychainTokenStore` encrypted by this library | **Off.** The Keychain encrypts its items at rest itself | `TokenCacheOptions(keyProvider: KeychainCacheKeyProvider())` (Apple platforms) |
| Entries of an app's own store encrypted | **Off.** Stored unencrypted as before, with one warning per process | `StaticCacheKeyProvider` or `CallbackCacheKeyProvider` |
| Slot names hashed (never the account key) | **On** | — |
| Idle timeout | **On**, 24 hours | `TokenCacheOptions.idleTimeout` (0: off) |
| Absolute lifetime | **On**, 30 days from sign-in | `TokenCacheOptions.absoluteLifetime` (0: off) |
| One refresh at a time per account, write-back by compare-and-set | **On** | `TokenStore.compareAndSet(_:expected:_:)` |
| Accounts ended on Shared Signals events | **Off** until the app wires its receiver | `receiver.endsAccounts(accounts)` |
| DPoP | **Unchanged**: as `OIDCClientOptions.dpop` says (the plist's `DPoP`, default true, for `OIDCAppConfiguration`) | `OIDCClientOptions.dpopMode`: `.asConfigured` (default), `.auto`, `.always` |
| Redacted `description`, `debugDescription` and reflection | **On** | — |
| Key and plaintext buffers zeroed after use | **On**, best effort | — |
| Core dumps off | **Off** (it changes the whole process) | `ProcessHardening.disableCoreDumps()` |

## Encrypted entries

With a key provider, every entry is stored as

```json
{ "v": 1, "kid": "…", "g": "<sign-in marker>", "nonce": "<12 random octets, base64url>", "ct": "<AES-256-GCM ciphertext and tag, base64url>" }
```

AES-GCM is swift-crypto's (CryptoKit on Apple platforms). A fresh random nonce is drawn for every write. The additional authenticated data is the UTF-8 of `iya-token-cache/v1`, the namespace (`tokens` or `accounts`), the slot name, the `kid` and `g`, each preceded by its length as four big-endian octets. So an entry copied into another slot, another namespace or under another key's name does not open.

Inside is a record `{ w, g, createdAt, lastUsedAt, value }`: `w` is a random write id, so that two writes never produce the same bytes. `g` is the sign-in marker: chosen when a sign-in writes the entry and kept by every touch and refresh. It is also outside the ciphertext, bound by the additional data, so a process without the key can still tell one sign-in from a later one. Without a key provider the record itself is stored.

**An entry that does not open** because it was altered, its tag does not verify, it is malformed, or it is unencrypted where a key is configured, is deleted and read as no session: the person signs in again. It is never an error the app has to handle. **An entry under a `kid` the provider does not know** is **kept**. During a rolling rotation, the processes that already hold the new key still read it. `TokenManager.get` throws `cache_entry_unreadable` for it rather than returning nil. `AccountManager` neither deletes such tokens nor marks the account tokens-missing; activating the account fails with that error. An account list under such a key makes `restore()` throw it, and the list is never written over. Call `restore()` again once the process has the key. **A key provider that fails** (the Keychain unavailable, a KMS callback throwing) throws from the read and deletes nothing.

Each write's bytes carry a random write id, so the version a compare-and-set names is never repeated, even for an entry deleted and written again (a sign-out followed by a new sign-in). A refresh that started before the delete cannot write over the new sign-in. No operation decrypts or scans every entry: reads, writes and lifetime checks touch one slot.

## Key providers

`CacheKeyProvider` has three methods: `current()` (the `CacheKey`, `kid` and `SymmetricKey`, new entries are written with), `byId(_:)` (the key an entry names), and `indexKey()` (the HMAC key slot names are made with; keep it across rotations).

- **`MemoryCacheKeyProvider`**: random keys for the life of the process. `MemoryTokenStore` has its own (`defaultCacheKeyProvider`), so every manager over one `MemoryTokenStore` shares it.
- **`StaticCacheKeyProvider(currentKid:keys:indexKey:)`**: 32-octet keys from the app's configuration. **Rotation**: add the new key, make it `currentKid`, and keep the old one until its entries are past the absolute lifetime. New entries are written with the current key, and old ones are read with the key they name.
- **`CallbackCacheKeyProvider(current:byId:indexKey:)`**: the app's own callbacks, for a key management service. The library depends on no KMS SDK.
- **`KeychainCacheKeyProvider` (opt-in, Apple platforms)**: a key in a Keychain generic-password item that is never synchronised.
  - `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` is set only with `useDataProtectionKeychain: true`, which needs a `keychain-access-groups` entitlement. The login keychain, the default, ignores accessibility classes, so there the item can move with the keychain file.
  - With `secureEnclave: .ifAvailable` (the default) the key is stored wrapped by a `SecureEnclave.P256.KeyAgreement` key (P-256 ECDH, HKDF-SHA-256, AES-GCM), so the item is useless off this Mac. **On a Mac without a Secure Enclave, or a build it refuses, `.ifAvailable` stores the key unwrapped, with one warning**, and an unwrapped item already there is used as it is.
  - `.required` neither creates nor accepts an unwrapped item; it fails with `cache_key_unavailable`. `.never` always stores the key unwrapped. **It needs a signed app** (and, for the data protection keychain, a `keychain-access-groups` entitlement), which `swift run` and an unsigned build lack. That is why it is not the default. When it cannot read or create its key, every cache read and write throws `cache_key_unavailable` with the cause.

On **Linux** there is no Keychain: the key is always one the app supplies, or `MemoryTokenStore`'s random in-memory key.

## Hashed slot names

A store never sees an account key. The slot is `c1.` followed by the base64url HMAC-SHA-256 of the namespace, a line feed and the key, under `indexKey()`. Without a key provider, SHA-256 is used instead of HMAC.

**Upgrading.** Without a key provider (the `KeychainTokenStore` default, or an app's store), an entry an earlier version wrote under the bare key is moved to its slot the first time it is read, so nobody has to sign in again. With a key provider, such an entry is deleted instead, because it is plaintext: everyone signs in once more.

## Lifetimes

Each entry carries `createdAt` (the sign-in) and `lastUsedAt`. Both are checked at every read, and no timer is involved:

- `idleTimeout`, default 86,400 seconds (24 hours): the time since the entry was last read;
- `absoluteLifetime`, default 2,592,000 seconds (30 days): the time since sign-in. A refresh does not extend it.

An expired entry is deleted. `TokenManager` emits `.expired`, and `AccountManager` ends the account. `lastUsedAt` is written back at most once a minute, by compare-and-set, so reads stay cheap. The account list holds no token and does not expire.

## Refreshing safely

- **Single flight.** Inside a process, concurrent callers asking for one account's refresh share one token-endpoint request.
- **Compare-and-set.** The new tokens are written only over the entry the refresh read. `TokenStore.compareAndSet(_:expected:_:)` is atomic in `MemoryTokenStore`. In `KeychainTokenStore`, every instance in one process takes a process-wide lock per service, access group and account for its reads, writes and compare-and-set, so a write-back over an item another instance deleted is refused. The Keychain itself has no conditional write. It is only as atomic as the Keychain's own reads: in the file-based login keychain on a CI runner, reads made within milliseconds of an update did not always return it. Two processes sharing one Keychain service are not serialised. Where that matters, use one `KeychainTokenStore` per app, or a store of your own with a real conditional write.
- **A refresh is not a use.** A refresh, whether the timer's or the app's, keeps the entry's `lastUsedAt`, so the idle timeout keeps running for an account that is only refreshed in the background. Only a read the app asks for (`get`, `getTokenSet`, activation) counts as a use. The default for an app's own store reads, compares and writes, which is atomic only if one task at a time uses the store. A store several processes share should implement it with a transaction or a conditional write.
- **Never resurrected.** If the entry was deleted while the request was in flight (signed out, or ended by a security event), the new tokens are revoked and `no_tokens` is thrown.
- **Rotation elsewhere.** If the provider answers `invalid_grant`, the store is read once more. If another process has already rotated the refresh token, its tokens are used. Otherwise the entry is deleted and the account is signed out. If another writer stored other tokens while this refresh ran, theirs are kept.

## Shared Signals

`AccountManager.applySecurityEvent(_:)` ends every account an event is about. The events are CAEP `session-revoked`, `credential-change` and `token-claims-change`, and RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise` and `identifier-changed` (`AccountManager.endingEvents`). Only a CAEP `session-revoked` naming a session ends just the account with that `sid`. Every other ending event is about the person: with a `user` beside the session it ends every account of that user, and with a session alone every account of the people holding that session (or that session's accounts, when no owner is found). Otherwise it ends every account of the subject. Any ending event ends only sessions written at or before the earlier of its `iat` and its arrival, plus 60 seconds, or at an unknown time, so a sign-in after the event is kept. The tokens leave the store, so every manager sharing that store loses them. The stored account list is read first, so an account another manager added after this one restored is found too. Any other event changes nothing.

It is off until the app wires its receiver:

```swift
receiver.endsAccounts(accounts)   // beside any handlers of the app's own
```

Once wired:

- **The library's removals run first.** The app's handlers for the same event run after them. If one of the app's handlers throws, the error goes to `onError` and the SET is still acknowledged.
- **One failure does not keep the others signed in.** When an event names several accounts and one cannot be removed, the others are still removed, each announced with an `ended` event. The pass then fails once.
- **A failed removal is retried.** The SET is left unacknowledged, so the transmitter sends it again, for `removalRedeliveryWindow` (default 15 minutes) from its first failure. A SET whose `iat` is already older than that is past the window at once. That first failure is logged once. A SET received through `receiveSet` (push) is handled the same way, and `receiveSet` throws `removal_failed`, so the push endpoint answers an error and the transmitter sends it again.
- **Then it is refused and kept locally.** After the window the SET is refused through `setErrs` (a pushed one was answered with an error already), and its event type, subject and time go on a local retry list. The time kept is the earlier of the SET's `iat` and its first failed arrival. The list holds at most `maxPendingRemovals` entries (default 10,000); past that the oldest is dropped, with a log line. This happens at the next poll or push once the window has passed, whether or not the transmitter is still sending the SET. Each poll, and each SET received through `receiveSet`, retries entries from a rotating cursor: at most `removalRetriesPerPoll` (default 100) and at most `removalRetryTimeBudget` (default 2 seconds). An entry that fails again goes to the back. Moving to the list is logged once; the retries are not. Running out of budget with entries left is logged once, until a pass reaches every entry again.
- **Tokens this process cannot read are not deleted on sight.** Within the window, an account whose tokens are under a cache key this process lacks makes the removal fail, so the SET comes again and a process holding the key can end them. The entry's sign-in marker is captured at the first failure. Past the window, the retry deletes, by compare-and-set, only an entry still carrying that marker; a newer sign-in is kept. The capture is made the first time the account list is read for the SET, and is kept with the SET's tracking and its retry entry. An entry that capture does not hold is a newer sign-in: it is kept, and is not a failure. A SET past its window with no capture kept for it (after a restart) gets none: such entries are kept. If the account list itself cannot be read, nothing is captured and the removal fails, so the SET stays pending; the first delivery or retry that can read the list makes the capture.
- **`onLeave` runs once per account for a SET**, not again at each redelivery or retry.
- **A local retry has a lifetime.** An entry stays on the local list for `pendingRemovalLifetime` from its first failure; then it is dropped, with one log line. The default is the redelivery window, plus the token cache's absolute lifetime (30 days when it is off), plus 60 seconds. So an entry outlives every session it could still end.
- **Tracking is bounded too.** At most `maxTrackedRemovalFailures` failing SETs (default 10,000) are tracked for the redelivery window. One pushed out of the tracking is treated as past its window: it is refused and kept on the local list at once, never given a fresh window.
- **A retry ends only what the event was about.** A redelivery after a failure, or a local retry, ends only sessions written at or before that time plus 60 seconds (`AccountManager.securityEventGrace`), so a sign-in made after the event is kept. A session whose creation time is unknown counts as covered. An entry adopted from an earlier version has an unknown creation time: it is never stamped with the time it was read.

## Signing out

An app's own sign-out (`TokenManager.delete`, `AccountManager.signOut`, `forget`) never fails on a key problem. The slot's name comes from the index key alone, so the entry is deleted without being decrypted: under a key this process lacks, or with a key provider that cannot open it. Revocation at the provider then needs the tokens, so it is skipped for such an entry.

The one exception is an index key that cannot be had: without it the slot cannot be found, so the sign-out throws `cache_key_unavailable`, announces nothing as removed and leaves the account's status as it was. A store that fails the delete throws too (an item already gone is not a failure). `forget` deletes the tokens before it takes the account off the list, so either failure leaves the list as it was.

## DPoP

The default is unchanged: DPoP is used when `OIDCClientOptions.dpop` is set. `OIDCAppConfiguration` sets it unless the plist's `DPoP` is false. `dpopMode: .auto` turns DPoP on when the provider advertises `dpop_signing_alg_values_supported`. `.always` turns it on regardless. DPoP is not turned on by default because a resource server that does not accept DPoP refuses a DPoP-bound access token. With DPoP, a public client's refresh tokens are bound to the key. The key is held in the Secure Enclave where `preferredDPoPKeyStore()` can create one there.

## Redaction and wiping

`TokenSet`, `AuthorizationTransaction`, `LogoutTransaction`, `DPoPKey`, `SoftwareSigner`, `JWEDecryptionKey`, `CacheKey` and the key providers print `<redacted>` in place of every token, verifier, nonce, state and key. This covers `print`, string interpolation, `String(reflecting:)`, `dump`, and the debugger. The values themselves are unchanged: read them from their properties.

The library zeroes the bytes it owns after use: a serialised token set, a record before and after encryption, the master key it derives keys from, and a deleted `MemoryTokenStore` value. Swift `String`s and copies made by the runtime cannot be reached, so this is best effort. `SymmetricKey` storage is zeroed by swift-crypto.

`ProcessHardening.disableCoreDumps()` sets the core-file limit to zero. It is opt-in, because it changes the whole process. On Linux, `prctl(PR_SET_DUMPABLE, 0)` is a variadic C function that Swift cannot call, so an app that also wants that calls it from C.

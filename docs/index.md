---
title: swift-oidc-caep-native-app
---

# swift-oidc-caep-native-app

An OpenID Connect client library for **native macOS apps**, written in Swift. It runs in the app as a **public client**, with no client secret. It is the Swift port of the JavaScript library [oidc-caep-client](https://rcbj.github.io/oidc-caep-client/), with the browser's parts replaced by their native counterparts. It covers:

- **Signing in:** Authorization Code with PKCE, PAR, DPoP-bound tokens, RFC 9207 mix-up defence, and full ID token validation. The sign-in page opens in the system browser through `ASWebAuthenticationSession` (RFC 8252), never in an embedded web view.
- **Tokens:** caching them in the Keychain and refreshing them before they expire. Where the platform has no secure storage, they are cached in memory.
- **DPoP keys:** generated in the Secure Enclave when the Mac has one, so the private key can never be read out. Otherwise the key is kept in the Keychain.
- **Several accounts:** several people signed in to one app, with one active account.
- **CAEP:** subscribing to the identity provider's Shared Signals stream, with one handler per CAEP event and a hook for your own logic. `CAEPEnabled` defaults to true. Set it to false to turn off CAEP and RISC: the receiver is not started, and `ssf.read` and `ssf.manage` are left out of the authorization request, so the app can sign in at an identity provider that does not implement Shared Signals.

The library product is `OIDCCAEPClient`. It needs macOS 13 or later and Swift 5.9 or later, and its only package dependency is Apple's [swift-crypto](https://github.com/apple/swift-crypto). See [Signature algorithms](#signature-algorithms) for what it verifies. It also runs on Linux desktops (GNOME, KDE): sign-in goes through the default browser and a loopback redirect, and tokens stay in memory. The demo has a GTK version, packaged as an AppImage. See [Linux and macOS](linux.md) for every difference.

## Install

The package is installed with Swift Package Manager.

**In `Package.swift`**, add the package and the product:

```swift
dependencies: [
    .package(url: "https://github.com/rcbj/swift-oidc-caep-native-app.git", from: "0.1.0"),
],
targets: [
    .executableTarget(
        name: "MyApp",
        dependencies: [
            .product(name: "OIDCCAEPClient", package: "swift-oidc-caep-native-app"),
        ]
    ),
]
```

**In Xcode**, choose **File → Add Package Dependencies…**, enter `https://github.com/rcbj/swift-oidc-caep-native-app.git`, and add the `OIDCCAEPClient` library to your app target.

While the repository is private, Xcode and `swift package resolve` need GitHub credentials that can read it: an account added in Xcode's Settings → Accounts, or a git credential helper.

## Where to read

- **[Building a native macOS app](native-app-guide.md)**, the walkthrough:
  - registering the app at the identity provider, with a private-use redirect URI;
  - the `OIDCConfiguration.plist` file;
  - signing in, and where tokens and keys are kept;
  - calling your APIs;
  - receiving CAEP events;
  - signing out, errors, sandboxed apps and troubleshooting.
- **[API reference](reference.md):** the security features, every option and its default, the methods and events, and the CAEP event table.
- **[API reference (DocC)](api/documentation/oidccaepclient/)**, generated from the source for every public type and function.
- **[Running the demo](demo.md):** a complete SwiftUI app built this way, with several accounts, a CAEP event log and an event-type picker, and how to register it on iya-sts.
- **[Development](development.md):** tests, CI, branches and the layout of the repository.

## Quick look

```swift
import OIDCCAEPClient

// OIDCConfiguration.plist in the app bundle: MetadataURL, ClientID, Scopes, RedirectURI, …
let configuration = try OIDCAppConfiguration.load()
let client = try await configuration.makeClient(dpopKeyStore: await preferredDPoPKeyStore())
let accounts = try await AccountManager(client: client).restore()   // tokens in the Keychain

// Sign in in the system browser.
let signedIn = try await accounts.signIn(using: SystemWebAuthenticator())
let key = signedIn.account.key
let identity = signedIn.account.identity

// React to security events about the signed-in person.
let caep = SSFReceiver(SSFReceiverConfiguration(
    transmitterIssuer: client.issuer,
    authorization: .oidc(client) { try await accounts.getTokenSet() },
    // Runs for every event, before the handlers below. The default, logEventReceived, logs the
    // event's name and jti; replace it with your own logic, or pass nil to turn it off.
    onEventReceived: { event in
        try await logEventReceived(event)
        await audit.record(event.name, event.subject)
    }))

// One handler per event type. Register your own to decide what each event does.
caep
    .onSessionRevoked { event in
        guard subjectMatches(event.subject, identity) else { return }
        try await accounts.end(key, reason: "Your session was ended.")
    }
    .onTokenClaimsChange { _ in try await accounts.refresh() }
    .onCredentialChange { event in
        if let change = event.payload["change_type"]?.stringValue, ["revoke", "delete"].contains(change) {
            try await accounts.end(key, reason: "Sign in again.")
        }
    }
    .onAssuranceLevelChange { event in
        if event.payload["change_direction"]?.stringValue == "decrease" { await requireStepUp() }
    }
    .onDeviceComplianceChange { event in
        if event.payload["current_status"]?.stringValue == "not-compliant" {
            try await accounts.end(key, reason: "This device no longer meets policy.")
        }
    }
    .onRiskLevelChange { event in
        if event.payload["current_level"]?.stringValue == "HIGH" {
            try await accounts.end(key, reason: "Unusual activity was detected.")
        }
    }
    .onError { error, context in print("CAEP", context.phase.rawValue, error.code ?? "", error.message) }

try await caep.start(catchUp: true)
```

`audit` and `requireStepUp()` stand for your app's own code. Registering a handler for an event type adds to what runs; `removeHandlers(for: CAEP.sessionRevoked)` removes them again. `onEvent(_:_:)` handles any other type, such as the RISC events in `RISC`. The [guide](native-app-guide.md#9-receive-caep-events) wires a receiver to the active account and suggests a reaction for each event, and the [reference](reference.md#caep-one-handler-per-event) lists every handler and its payload fields.

MIT licensed. © 2026 Iya CyberSecurity Solutions, LLC.

## Signature algorithms

### Verified

The library verifies JWS signatures on **ID Tokens**, **signed UserInfo responses** and **Security Event Tokens** (SETs). The allow-list is `asymmetricJWSAlgorithms` (`supportedIDTokenAlgorithms` is the same list). It is a public client, so it verifies no XML signatures and no HMAC.

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSASSA-PKCS1-v1_5, SHA-256 | ID Tokens, UserInfo, SETs | `RSA` key, 2048 bits or more |
| `RS384` | RSASSA-PKCS1-v1_5, SHA-384 | ID Tokens, UserInfo, SETs | `RSA` key, 2048 bits or more |
| `RS512` | RSASSA-PKCS1-v1_5, SHA-512 | ID Tokens, UserInfo, SETs | `RSA` key, 2048 bits or more |
| `PS256` | RSASSA-PSS, SHA-256 | ID Tokens, UserInfo, SETs | `RSA` key, 2048 bits or more |
| `PS384` | RSASSA-PSS, SHA-384 | ID Tokens, UserInfo, SETs | `RSA` key, 2048 bits or more |
| `PS512` | RSASSA-PSS, SHA-512 | ID Tokens, UserInfo, SETs | `RSA` key, 2048 bits or more |
| `ES256` | ECDSA P-256, SHA-256 | ID Tokens, UserInfo, SETs | `EC` `P-256` |
| `ES384` | ECDSA P-384, SHA-384 | ID Tokens, UserInfo, SETs | `EC` `P-384` |
| `ES512` | ECDSA P-521, SHA-512 | ID Tokens, UserInfo, SETs | `EC` `P-521` |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | ID Tokens, UserInfo, SETs | `EC` `secp256k1`; a high-s signature is accepted |
| `EdDSA` | EdDSA (RFC 8037): Ed25519 and Ed448 | ID Tokens, UserInfo, SETs | `OKP`; the key's `crv` (`Ed25519` or `Ed448`) decides, and the signature must fit that curve |
| `Ed25519` | EdDSA Ed25519 (RFC 9864 name) | ID Tokens, UserInfo, SETs | `OKP` `Ed25519` only |
| `ML-DSA-44` | ML-DSA (FIPS 204, RFC 9964) | ID Tokens, UserInfo, SETs | `AKP`, `alg` `ML-DSA-44`; pure, empty context |
| `ML-DSA-65` | ML-DSA (FIPS 204, RFC 9964) | ID Tokens, UserInfo, SETs | `AKP`, `alg` `ML-DSA-65`; pure, empty context |
| `ML-DSA-87` | ML-DSA (FIPS 204, RFC 9964) | ID Tokens, UserInfo, SETs | `AKP`, `alg` `ML-DSA-87`; pure, empty context |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205) | ID Tokens, UserInfo, SETs | `AKP`, `alg` `SLH-DSA-SHA2-128s`; pure, empty context |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205) | ID Tokens, UserInfo, SETs | `AKP`, `alg` `SLH-DSA-SHAKE-128s`; pure, empty context |
| `ML-DSA-44-ES256` | composite ML-DSA-44 + ECDSA P-256 | ID Tokens, UserInfo, SETs | `AKP`; draft -07 and -03 |
| `ML-DSA-65-ES256` | composite ML-DSA-65 + ECDSA P-256 | ID Tokens, UserInfo, SETs | `AKP`; draft -07 and -03 |
| `ML-DSA-65-ES384` | composite ML-DSA-65 + ECDSA P-384 | ID Tokens, UserInfo, SETs | `AKP`; draft -07 (and the -03 encoding) |
| `ML-DSA-87-ES384` | composite ML-DSA-87 + ECDSA P-384 | ID Tokens, UserInfo, SETs | `AKP`; draft -07 and -03 |
| `ML-DSA-44-Ed25519` | composite ML-DSA-44 + Ed25519 | ID Tokens, UserInfo, SETs | `AKP`; draft -07 and -03 |
| `ML-DSA-65-Ed25519` | composite ML-DSA-65 + Ed25519 | ID Tokens, UserInfo, SETs | `AKP`; draft -03 name |
| `ML-DSA-87-Ed448` | composite ML-DSA-87 + Ed448 | ID Tokens, UserInfo, SETs | `AKP`; draft -03 name |

- **Composites** (draft-ietf-jose-pq-composite-sigs): the -07 and -03 encodings are both accepted. The -07 form is a `0x04 || x || y` key with a DER signature; the -03 form is `x || y` with `r || s`. Both halves must verify: the ML-DSA half over `M' = "CompositeAlgorithmSignatures2025" || Label || 0x00 || PH(M)`, with the Label as its context, and the traditional half over `M'`. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names that -07 dropped. Only `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered names (RFC 9964). The SLH-DSA and composite names are draft names.
- **Keys** are chosen by `kid` and must fit the algorithm: the `EC` curve, the `OKP` `crv`, and the `AKP` `alg` (required, RFC 9964 §3). An RSA key under 2048 bits is refused.
- **Refused**: `none`, and `HS256` / `HS384` / `HS512` (a public client has no secret). Neither is on any list.
- **`at_hash`** is computed with the hash for the ID Token's `alg`:

  | `alg` | Hash |
  |---|---|
  | `RS256`, `PS256`, `ES256`, `ES256K` | SHA-256 |
  | `RS384`, `PS384`, `ES384` | SHA-384 |
  | `RS512`, `PS512`, `ES512` | SHA-512 |
  | `EdDSA` (Ed25519 and Ed448), `Ed25519` | SHA-512 |
  | `ML-DSA-44` | SHA-256 |
  | `ML-DSA-65` | SHA-384 |
  | `ML-DSA-87` | SHA-512 |
  | `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` | SHA-256 |
  | `ML-DSA-44-ES256`, `ML-DSA-65-ES256` | SHA-256 |
  | `ML-DSA-65-ES384`, `ML-DSA-87-ES384` | SHA-384 |
  | `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519` | SHA-512 |
  | `ML-DSA-87-Ed448` | SHAKE256, 114-octet output |
  | any other | SHA-256 |

- **Runtime**: macOS 13 or later, or Linux, with Swift 5.9 or later. Every algorithm works on every supported platform.
  - RSA, P-256/384/521 and Ed25519 use [swift-crypto](https://github.com/apple/swift-crypto) 3.8 up to 6.0 (Apache-2.0), which is CryptoKit on Apple platforms.
  - CryptoKit's ML-DSA needs macOS 26 and has only ML-DSA-65 and ML-DSA-87. It has no SLH-DSA, Ed448 or secp256k1.
  - Those algorithms come from C code vendored in the `COIDCCAEPCrypto` target and compiled with the package:
    - [mldsa-native](https://github.com/pq-code-package/mldsa-native) v2.1.0 (Apache-2.0 OR ISC OR MIT)
    - [slhdsa-c](https://github.com/pq-code-package/slhdsa-c) at commit 4d41884 (Apache-2.0 OR ISC OR MIT)
    - [libsecp256k1](https://github.com/bitcoin-core/secp256k1) v0.8.0 (MIT)
    - OpenSSL 3.5.10's curve448 (Apache-2.0)

  Versions and how each is built are in [`Sources/COIDCCAEPCrypto/VENDORED.txt`](https://github.com/rcbj/swift-oidc-caep-native-app/blob/develop/Sources/COIDCCAEPCrypto/VENDORED.txt). Every global symbol of that C code is renamed with an `oidccaep_` prefix, so an app that also links libsecp256k1, OpenSSL, or another SLH-DSA or SHA-3 library gets no duplicate-symbol link errors.

  **The vendored C target is temporary.** `COIDCCAEPCrypto` (mldsa-native, slhdsa-c, libsecp256k1, OpenSSL's curve448 and this repository's hand-written Ed448 verifier) exists only because CryptoKit / swift-crypto do not yet provide every algorithm this library must verify on the platforms it supports. Today they lack ML-DSA-44, offer ML-DSA-65 and ML-DSA-87 only from macOS 26, and have no SLH-DSA, no Ed448 and no secp256k1. When CryptoKit / swift-crypto cover all of them on every supported macOS version, the library will verify them with the platform libraries and the vendored target will be removed.
- **Interop**: every algorithm is tested against vectors produced by iya-sts's own signer, valid and tampered. The vectors are in [`Tests/OIDCCAEPClientTests/Fixtures/sig-interop-vectors`](https://github.com/rcbj/swift-oidc-caep-native-app/tree/develop/Tests/OIDCCAEPClientTests/Fixtures/sig-interop-vectors), and each one goes through the SET receiver and the signed UserInfo response. `SignatureVectorTests.testEveryAllowListedAlgorithmHasAPassingVector` fails if an allowed algorithm has no vector that verifies.
- **Ed448 conformance**: the hand-written Ed448 verifier (`oidccaep_ed448.c`, PureEdDSA with the empty context, RFC 8032 §5.2.7) is also tested against RFC 8032's own §7.4 test vectors: the eight empty-context vectors must verify (through the C function, its Swift wrapper and the JWK verification step), and each must be refused with one bit flipped in R, in S, in the message or in the public key, with S replaced by S + L (non-canonical), and when one octet short. The §7.4 vector signed with a context is refused, since JOSE's EdDSA has no context. The Ed448ph (pre-hashed) vectors of §7.5 are not used: JOSE does not use Ed448ph. See `Tests/OIDCCAEPClientTests/Ed448RFC8032Tests.swift`.

### Signed by the library

The library signs one thing: **DPoP proofs** (RFC 9449). It is a public client, so it makes no `private_key_jwt` or `client_secret_jwt` client assertions, no signed request objects (JAR), and signs nothing for PAR or the SSF stream.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen |
|---|---|---|---|---|
| DPoP proof JWTs (`typ` `dpop+jwt`, public key in the `jwk` header): one per form POST to the authorization server (token, PAR, revocation) and per request with a DPoP-bound access token (UserInfo, the SSF stream, `resourceHeaders`) | `ES256`, `ES384`, `ES512` (`dpopAlgorithms`), ECDSA, the signature `r` and `s` concatenated at fixed length | The first algorithm the key store can create that the provider lists in `dpop_signing_alg_values_supported` (all of them if it lists none): `ES256` in practice | `EC` P-256, P-384, P-521. Software keys (`MemoryKeyStore`, `KeychainKeyStore`) do all three. `SecureEnclaveKeyStore` does **`ES256` only** (the Secure Enclave holds P-256 keys only), and its private key cannot be read out | `DPoPOptions(keyStore:alg:key:)`; `alg` pins one; the plist's `DPoP` (default true) turns DPoP off. `preferredDPoPKeyStore()` picks the Secure Enclave when it can create a key, else the Keychain |

DPoP is the only use of the `JWSSigner` protocol in the library. An app that hands its own `DPoPKey` (with its own `JWSSigner`) signs with whatever that signer does.

## Encryption algorithms

This library performs no encryption or decryption. It neither sends nor accepts encrypted JWTs (JWE): an encrypted ID Token, UserInfo response or SET is not accepted, and it registers no `*_encrypted_response_alg`. TLS is done by the platform's HTTP stack (URLSession; on Linux, the system `curl` when `TrustedCertificates` or `InsecureSkipTLSVerification` is set). Tokens and DPoP keys kept in the Keychain (`KeychainTokenStore`, `KeychainKeyStore`, the `SecureEnclaveKeyStore` key handle) are protected at rest by the operating system, not by this library.

**Other cryptography**: PKCE with `S256` only (`codeChallengeS256`; a provider whose `code_challenge_methods_supported` omits `S256` is refused); DPoP `ath` (base64url SHA-256 of the access token); JWK thumbprints (RFC 7638, SHA-256) for `dpop_jkt`; `state`, `nonce` and the PKCE code verifier are 256-bit values from the system CSPRNG (`randomToken`, `SystemRandomNumberGenerator`); `state` and the ID Token `nonce` are compared in constant time over SHA-256 digests (`timingSafeEqual`); `at_hash` as in the table above.

# swift-oidc-caep-native-app

An OpenID Connect client for native macOS applications, and a CAEP receiver. The Swift package product is `OIDCCAEPClient`. The client is public: Authorization Code with PKCE in the system browser, PAR, and DPoP. It is the native counterpart of [oidc-caep-client](https://github.com/rcbj/oidc-caep-client). It is related to the Node, JavaScript, and TypeScript client libraries and is not one of them.

macOS 13 or later (`Package.swift` declares `.macOS(.v13)`). Swift tools 6.2 since 0.2 (jwt-kit 5.9's manifest is 6.2, so older toolchains skip the release instead of failing to resolve it), with the sources in the Swift 5 language mode (`swiftLanguageModes: [.v5]`); CI selects Xcode 26 on macOS. The Linux unit suite is `docker build --target test .` (`swift:6.2-noble`). There is no npm package.

Documentation: <https://rcbj.github.io/swift-oidc-caep-native-app/>. The license is the MIT License in `LICENSE`. `Package.swift` carries `SPDX-License-Identifier: MIT`. The Business Source License used by iya-sts does not apply here.

## Layout

| Path | What it is |
|---|---|
| `Package.swift` | This package only. Product `OIDCCAEPClient`. Depends on apple/swift-crypto `4.1.0` ..< `6.0.0`, vapor/jwt-kit `5.9.2` ..< `6.0.0` (it needs the Swift 6.2 toolchain), and the package's own C target `COIDCCAEPCrypto`. |
| `Sources/COIDCCAEPCrypto` | The algorithms CryptoKit lacks on macOS 13 / Linux: ES256K, Ed448, ML-DSA and SLH-DSA (signing and verification), ML-KEM, X448, SHA3-256 and KMAC256 (JWE decryption): vendored mldsa-native, mlkem-native, slhdsa-c, libsecp256k1 and OpenSSL's curve448 under `vendor/` (never edit them; refresh with `scripts/vendor-c-crypto.sh`, pins and licences in `VENDORED.txt`), plus this repository's glue (`oidccaep_*.c`, `include/`, `config/`, `shim/`). Every exported symbol is prefixed `oidccaep_`: SwiftPM compiles `vendor/` only through the generated wrappers in `prefixed/`, which include the generated `config/oidccaep_prefix.h` (`#define name oidccaep_name`) first; mldsa-native and mlkem-native use their own namespace macros. `scripts/gen-c-prefix.sh` regenerates both (`vendor-c-crypto.sh` calls it), and `scripts/check-c-symbols.sh` fails the build if a global symbol lacks the prefix. Never hand-edit `prefixed/` or `oidccaep_prefix.h`. The target is temporary (see below). |
| `Sources/OIDCCAEPClient` | The library. `Core/` (errors, HTTP, JSON, redaction, `ProcessHardening`), `JOSE/` (`Providers.swift`, the one table that names the provider of every algorithm, `standard` (jwt-kit) or `iya` (this library's code); `StandardJOSE.swift`, the jwt-kit adapter and the only file that imports JWTKit; `JWS.swift`, the wrapper (allow-list, `crit`/`b64`, key by `kid`, key checks, claims) above both providers; `PostQuantum.swift` for AKP keys, composites, Ed448 and ES256K; `Signers.swift`, the `SoftwareSigner` that signs DPoP proofs with every algorithm; `JWE.swift`, JWE decryption with every iya-sts alg and HPKE suite; `CryptoSupport.swift`, the Swift side of the C target and DER), `OIDC/` (client, discovery, DPoP, the plist configuration, `WebAuthenticator`), `Tokens/` (`TokenSet`, stores, the cache keys and `SecureCache`, `TokenManager`, `AccountManager`), `CAEP/`, `Platform/` (Keychain, the opt-in `KeychainCacheKeyProvider` and the system browser, compiled where Apple frameworks exist). |
| `Sources/OIDCCAEPClient/OIDCCAEPClient.docc` | The DocC catalog. |
| `Tests/OIDCCAEPClientTests` | XCTest against `StubOP`, an in-memory provider and SSF transmitter. `SignatureVectorTests` runs the iya-sts signature interop vectors in `Fixtures/sig-interop-vectors` (data only) through the SET receiver and signed UserInfo. `JWETests` runs the iya-sts JWE vectors in `Fixtures/outbound-vectors/jwe` (data only); `TestEncryptor.swift` is a test-only JWE encryptor. `DPoPSigningTests` signs with every algorithm and, with `OUTBOUND_ARTIFACTS_DIR` set, writes each proof for iya-sts's DPoP verifier (`sig-interop-vectors/outbound/tools/sts-verify.mjs`). |
| `Demo` | A second package. SwiftUI on macOS, GTK 4 on Linux. `swift run CAEPDemo`. |
| `install` | The Linux AppImage (`install/appimage.sh`, or `install/appimage-docker.sh` without Swift installed). |
| `scripts/register-iya-sts-client.mjs` | Registers the public client on iya-sts. The Node `redirects.mjs` port recipe from the other libraries does not apply here. |
| `scripts/live_iya_sts.py` | The live test's driver: a fresh iya-sts, the registration, and `LiveIyaSTSTests` in the Swift container. |
| `Documentation` | The integration guide and the API reference. |
| `docs` | The GitHub Pages site. |

## Signature algorithms

The "Signature algorithms" section of `docs/algorithms.md` (the docs site publishes it at /algorithms.html; the README, the overview and the reference page link to it) names every JWS algorithm the library verifies, the `at_hash` table and what provides each algorithm. Keep it in step with `asymmetricJWSAlgorithms` (`Sources/OIDCCAEPClient/JOSE/JWS.swift`) and `tokenHashFunctions` (`OIDC/OIDCClient.swift`). `Tests/OIDCCAEPClientTests/SignatureVectorTests.swift` holds it: it runs the iya-sts interop vectors and fails if an allow-listed algorithm has no passing vector. `Tests/OIDCCAEPClientTests/Ed448RFC8032Tests.swift` runs RFC 8032 §7.4's Ed448 vectors (and their negatives) through the hand-written Ed448 verifier. The section has three parts: `### Verified`, `### Signed by the library` (DPoP proofs only: `dpopAlgorithms` = `signingAlgorithms` in `JOSE/Signers.swift`, 23 algorithms, Ed448 refused for DPoP until rcbj/iya-sts#2708; `SecureEnclaveKeyStore` is ES256 only, every other store holds software keys; `DPoPSigningTests.testEveryOfferedSigningAlgorithmIsVerifiable` holds it) and `## Encryption algorithms` (JWE decryption of ID tokens and UserInfo: `jweKeyManagementAlgorithms` and `jweContentEncryptionAlgorithms` in `JOSE/JWE.swift`; `JWETests.testEveryAcceptedAlgAndEncHasAPassingVector` holds it), plus the "Other cryptography" line; keep them in step with the code.

**Providers.** jwt-kit (`StandardJOSE.swift`) parses and verifies RS256/384/512, PS256/384/512, ES256/384/512 and EdDSA with an Ed25519 key. Everything else stays `iya`, this library's own code: ES256K, EdDSA with Ed448, the RFC 9864 `Ed25519` name, ML-DSA (jwt-kit's needs macOS 26 and lacks ML-DSA-44), SLH-DSA, the composites, DPoP signing (signers include the Secure Enclave and an app's own `JWSSigner`), and all of JWE (jwt-kit has none). jwt-kit cannot take an algorithm of ours (`JWTKeyCollection.add(_: JWTSigner)` is internal), so `verifyJWT` dispatches on the row before calling either provider, and one claim check (`validateClaims`) runs after the signature for both, so errors and messages are the same. To move a row, change its `provider` in `Providers.swift` once the release its `pendingOn` names is out and the vectors pass; `ProviderTableTests` holds the table (coverage, a reason on every `iya` row, each `standard` row proven by jwt-kit alone, both providers under concurrent load). Do not use jose-swift (it accepts `alg` `none` in its latest release) or JOSESwift (no Linux).

**The vendored C target `COIDCCAEPCrypto` is temporary.** It exists only because CryptoKit / swift-crypto do not yet provide every required algorithm on the supported platforms: today ML-DSA-44 and ML-KEM-512 are missing, ML-DSA-65/87, ML-KEM-768/1024 and X-Wing exist only from macOS 26, and there is no SLH-DSA, no Ed448, no X448, no secp256k1 and no KMAC. It will be replaced by the platform libraries once they cover all of them on the supported macOS versions, and then removed. **When a new CryptoKit or swift-crypto release comes out, check it against this list** (ML-DSA-44/65/87 signing and verification, SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s signing and verification, Ed448 signing and verification, X448, ECDSA secp256k1 signing and verification, ML-KEM-512/768/1024, SHA3-256 and KMAC256, and the macOS version each needs); when everything is covered on the minimum macOS this package declares, move the code to the platform API and delete the target.

## Usage

In `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/rcbj/swift-oidc-caep-native-app.git", from: "0.2.0"),
],
targets: [
    .target(name: "MyApp", dependencies: [
        .product(name: "OIDCCAEPClient", package: "swift-oidc-caep-native-app"),
    ]),
]
```

```swift
import OIDCCAEPClient

let config = try OIDCAppConfiguration.load()
let client = try await config.makeClient(dpopKeyStore: await preferredDPoPKeyStore())
let accounts = try await AccountManager(client: client).restore()
try await accounts.signIn(using: SystemWebAuthenticator())
let tokens = try await accounts.getTokenSet()
```

Settings live in `OIDCConfiguration.plist`: the provider metadata URL, `client_id`, scopes, and the redirect URI. Swift Package Manager resolves `from: "0.2.0"` against version tags on `main`.

## The token cache

`TokenManager` and `AccountManager` reach their `TokenStore` only through `SecureCache` (`Tokens/SecureCache.swift`): hashed slot names, the AES-256-GCM envelope when there is a cache key, lifetimes checked at the read, and compare-and-set for the refresh write-back. `MemoryTokenStore` carries its own random in-memory key; `KeychainTokenStore` and an app's store have none unless `TokenCacheOptions.keyProvider` is set (`KeychainCacheKeyProvider` is opt-in because it needs a signed app). Every default needs nothing outside the process. DPoP's default is `dpop` alone (`DPoPMode.asConfigured`). `docs/token-cache.md` lists every option and default.

## Tests

On macOS, from the repository root:

```sh
swift test
```

On Linux:

```sh
docker build --target test .
```

There is no container demo, so that stage is the only one and `docker build .` runs the tests as well. The Linux run covers the suite except the Apple-only types (`KeychainTokenStore`, `KeychainKeyStore`, `SecureEnclaveKeyStore`, `SystemWebAuthenticator`), which compile only where Security, CryptoKit, and AuthenticationServices exist. The demo is a separate build: `cd Demo && swift build`.

`.github/workflows/tests.yml` runs `docker build --target test .` on Linux (the suite, then `scripts/check-c-symbols.sh`) and, on macOS, `swift test` and `scripts/check-c-symbols.sh` plus a debug build of the demo app bundle (`CONFIGURATION=debug Demo/scripts/build-app.sh`), with `.build` and `Demo/.build` cached between runs. `appimage.yml` builds the Linux AppImage. The live driver still runs `swift test --filter LiveIyaSTSTests` in `swift:6.2-noble` with the checkout mounted. That is the live script, not the unit suite.

### Live test against iya-sts

```sh
python3 scripts/live_iya_sts.py
IYA_STS_IMAGE=iya-sts-live:main LIVE_STS_PORT=18506 LIVE_DEMO_PORT=18606 python3 scripts/live_iya_sts.py
```

`Tests/OIDCCAEPClientTests/LiveIyaSTSTests.swift` is skipped unless `IYA_STS_LIVE_PLIST` is set. `scripts/live_iya_sts.py` (host `python3`, standard library only) sets it up: it starts a fresh iya-sts (`main`, memory mode, clustering off, no workers; `IYA_STS_URL` uses a running one, `IYA_STS_IMAGE` an image already built, otherwise it clones and builds `main`), writes an `OIDCConfiguration.plist` from the Linux demo's with a loopback redirect on `LIVE_DEMO_PORT`, registers it with `register-iya-sts-client.mjs` in a Node container, and runs `swift test --filter LiveIyaSTSTests` in `swift:6.2-noble` (curl added, since the library's Linux TLS trust uses it) on the host network, with the checkout mounted read-only and copied inside.

The test uses the library end to end: `OIDCAppConfiguration`, `OIDCClient` (PAR, PKCE, DPoP), `AccountManager`, and `LoopbackWebAuthenticator`, whose `openBrowser` is the one thing replaced: `IyaSTSBrowser` walks iya-sts's `/authn` screens over HTTP (the shell for the cookie, the `/authn-api` view for the CSRF token, the password, consent, an optional MFA step skipped) and then requests the loopback redirect, which the library's listener receives. Then the library's `SSFReceiver` polls the account's stream, the test emits credential-change and session-revoked with `POST /admin-api/caep/emit`, and requires the account signed in after the first and ended after the second. Trust is `TrustedCertificates` naming the self-signed root of the chain from `GET /tls/server-certificate`, with `TrustSystemRoots` false; `InsecureSkipTLSVerification` is never set. Ports: 18506 for iya-sts, 18606 for the loopback redirect; 3000, 8081 and 18481–18495 are refused. Containers: `iya-sts-live-swift-oidc-caep-native-app` and `swift-oidc-caep-native-app-live-demo`, removed at the end. Use a fresh iya-sts each run.

`.github/workflows/nightly.yml` runs the unit suite and the live run every day at 06:23 UTC (and on demand).

## Demo

```sh
node scripts/register-iya-sts-client.mjs
cd Demo && swift run CAEPDemo
```

The register script needs `ADMIN_API_CLIENT_SECRET` and runs once. The demo's settings are `Demo/Sources/CAEPDemo/Resources/OIDCConfiguration.plist`. On a Linux desktop, `install/appimage-docker.sh` writes `dist/CAEP_Demo-0.2.0-x86_64.AppImage`.

## Releases

A release is a semantic-version tag on `main` and a GitHub Release. `publish.yml` creates both after the Tests workflow succeeds on `main` for a commit that came from a merged pull request; a direct push does not release. `VERSION` holds M.N, as `install/appimage.sh` and `Demo/scripts/build-app.sh` already assume, and the tag is M.N.P. A release happens when `Sources` or `Package.swift` changed since the last tag: the patch is one above the highest tag. A change to tests, the demo, or the docs releases nothing. A new minor number in `VERSION` starts at M.N.0. The Swift Package Index lists the package from those tags and builds the DocC documentation as `.spi.yml` says. Nothing is uploaded to a registry, and the demo (`Demo/`) is not part of the published product. This repository does not publish to npm. `pages.yml` deploys the site and the DocC archive from `main`. DocC needs macOS so the Apple-only symbols are included.

## Changes

Branch from `develop`. Open a pull request into `develop` and merge it there. The default branch is `main`, so a closing keyword on that pull request does not close the issue. Close the issue in a comment that names the `develop` commit. Then merge `develop` into `main` and fast-forward `develop` to that same commit so both branches name one hash. A release goes through a pull request from `develop` into `main`, merged with a merge commit: `publish.yml` releases only a commit that came from a pull request merged into `main`, so a direct push of `develop` to `main` is never released. A push to `main` also cancels the Tests run of the commit before it, so after a release merge, wait for its `publish` run to finish before pushing to `main` again.

## Notes another agent kept about this repository

On rcbj's workstation the Grok agent records what it learns about this repository outside the repository: topic files under `~/.grok/memory-v2/` (the iya-sts and id-proto-debugger workspaces hold most of the library and iya-pep notes) and the full text of its sessions in `~/.grok/sessions/session_search.sqlite` (table `session_docs`). Before deciding something was never recorded, search them: `grep -ril TERM ~/.grok/memory-v2/workspaces/*/topics ~/.grok/memory-v2/global/topics`. They may be out of date; check what they say against this repository.

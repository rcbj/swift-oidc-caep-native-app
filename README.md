# swift-oidc-caep-native-app

An OpenID Connect client library for **native macOS apps** written in Swift, and a demo app built on it. It is the native counterpart of [oidc-caep-client](https://github.com/rcbj/oidc-caep-client) (the browser library): the same use case and protections, for an app instead of a single-page app. The client runs in the app as a **public client** (Authorization Code + PKCE in the system browser, PAR, DPoP) and receives **CAEP** security events through the Shared Signals Framework.

**Documentation:** <https://rcbj.github.io/swift-oidc-caep-native-app/>

| Path | |
|---|---|
| [`Sources/OIDCCAEPClient`](Sources/OIDCCAEPClient) | The library: the `OIDCCAEPClient` product of this Swift package. |
| [`Sources/COIDCCAEPCrypto`](Sources/COIDCCAEPCrypto) | Vendored C verification for the signature algorithms CryptoKit lacks (ES256K, Ed448, ML-DSA, SLH-DSA); see its `VENDORED.txt`. |
| [`Demo`](Demo) | The demo app, a package of its own that depends on the library as any app would: SwiftUI on macOS, GTK 4 on Linux. |
| [`install`](install) | The Linux AppImage build (`install/appimage.sh`, or `install/appimage-docker.sh` without Swift installed). |
| [`Documentation`](Documentation) | The integration guide and the API reference. |

## Install

In `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/rcbj/swift-oidc-caep-native-app.git", from: "0.1.0"),
],
targets: [
    .target(name: "MyApp", dependencies: [
        .product(name: "OIDCCAEPClient", package: "swift-oidc-caep-native-app"),
    ]),
]
```

Versions are semantic-version tags on `main`, each with a GitHub Release, and the package is listed on the [Swift Package Index](https://swiftpackageindex.com/rcbj/swift-oidc-caep-native-app). The demo app is a separate package (`Demo/`) and is not part of the `OIDCCAEPClient` product.

In Xcode: **File → Add Package Dependencies…**, enter the repository URL, and add `OIDCCAEPClient` to the app target. macOS 13 or later.

Put the app's settings in `OIDCConfiguration.plist` (the provider's metadata URL, the `client_id`, the scopes and the redirect URI), then:

```swift
import OIDCCAEPClient

let config = try OIDCAppConfiguration.load()                       // OIDCConfiguration.plist
let client = try await config.makeClient(dpopKeyStore: await preferredDPoPKeyStore())
let accounts = try await AccountManager(client: client).restore()  // tokens cached in the Keychain
try await accounts.signIn(using: SystemWebAuthenticator())         // the system browser (RFC 8252)
let tokens = try await accounts.getTokenSet()                      // refreshed when due
```

Every JWS algorithm iya-sts signs is verified except HS*; see [Signature algorithms](#signature-algorithms).

See [Building a native macOS app](Documentation/native-app-guide.md) for the walkthrough and the [API reference](Documentation/reference.md) for every option.

## Run the demo

```sh
node scripts/register-iya-sts-client.mjs   # once: register the client on iya-sts (needs ADMIN_API_CLIENT_SECRET)
cd Demo && swift run CAEPDemo               # or: Demo/scripts/build-app.sh && open Demo/build/CAEPDemo.app
```

The demo's settings are in [`Demo/Sources/CAEPDemo/Resources/OIDCConfiguration.plist`](Demo/Sources/CAEPDemo/Resources/OIDCConfiguration.plist). See [Running the demo](docs/demo.md).

On a Linux desktop (GNOME, KDE):

```sh
install/appimage-docker.sh                 # builds dist/CAEP_Demo-0.1.0-x86_64.AppImage in Docker
./dist/CAEP_Demo-0.1.0-x86_64.AppImage
```

[Linux and macOS](docs/linux.md) lists every difference between the two, including TLS trust settings for a provider with a private CA (`TrustedCertificates`, `InsecureSkipTLSVerification`).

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
  - CryptoKit's ML-DSA needs macOS 26 and has only ML-DSA-65 and ML-DSA-87. It has no SLH-DSA, Ed448 or secp256k1. Its ML-KEM-768/1024 and X-Wing also need macOS 26, and it has no ML-KEM-512 and no X448.
  - Those algorithms (for verification, DPoP signing and JWE decryption) come from C code vendored in the `COIDCCAEPCrypto` target and compiled with the package:
    - [mldsa-native](https://github.com/pq-code-package/mldsa-native) v2.1.0 (Apache-2.0 OR ISC OR MIT)
    - [mlkem-native](https://github.com/pq-code-package/mlkem-native) v2.1.0 (Apache-2.0 OR ISC OR MIT)
    - [slhdsa-c](https://github.com/pq-code-package/slhdsa-c) at commit 4d41884 (Apache-2.0 OR ISC OR MIT)
    - [libsecp256k1](https://github.com/bitcoin-core/secp256k1) v0.8.0 (MIT)
    - OpenSSL 3.5.10's curve448 (Apache-2.0)

  Versions and how each is built are in [`Sources/COIDCCAEPCrypto/VENDORED.txt`](https://github.com/rcbj/swift-oidc-caep-native-app/blob/develop/Sources/COIDCCAEPCrypto/VENDORED.txt). Every global symbol of that C code is renamed with an `oidccaep_` prefix, so an app that also links libsecp256k1, OpenSSL, or another SLH-DSA or SHA-3 library gets no duplicate-symbol link errors.

  **The vendored C target is temporary.** `COIDCCAEPCrypto` (mldsa-native, mlkem-native, slhdsa-c, libsecp256k1, OpenSSL's curve448 and this repository's hand-written Ed448 signer and verifier, X448 and KMAC256 glue) exists only because CryptoKit / swift-crypto do not yet provide every algorithm this library must verify, sign or decrypt with on the platforms it supports. Today they lack ML-DSA-44 and ML-KEM-512, offer ML-DSA-65/87, ML-KEM-768/1024 and X-Wing only from macOS 26, and have no SLH-DSA, no Ed448, no X448, no secp256k1 and no KMAC. When CryptoKit / swift-crypto cover all of them on every supported macOS version, the library will use the platform libraries and the vendored target will be removed.
- **Interop**: every algorithm is tested against vectors produced by iya-sts's own signer, valid and tampered. The vectors are in [`Tests/OIDCCAEPClientTests/Fixtures/sig-interop-vectors`](https://github.com/rcbj/swift-oidc-caep-native-app/tree/develop/Tests/OIDCCAEPClientTests/Fixtures/sig-interop-vectors), and each one goes through the SET receiver and the signed UserInfo response. `SignatureVectorTests.testEveryAllowListedAlgorithmHasAPassingVector` fails if an allowed algorithm has no vector that verifies.
- **Ed448 conformance**: the hand-written Ed448 verifier (`oidccaep_ed448.c`, PureEdDSA with the empty context, RFC 8032 §5.2.7) is also tested against RFC 8032's own §7.4 test vectors: the eight empty-context vectors must verify (through the C function, its Swift wrapper and the JWK verification step), and each must be refused with one bit flipped in R, in S, in the message or in the public key, with S replaced by S + L (non-canonical), and when one octet short. The §7.4 vector signed with a context is refused, since JOSE's EdDSA has no context. The Ed448ph (pre-hashed) vectors of §7.5 are not used: JOSE does not use Ed448ph. See `Tests/OIDCCAEPClientTests/Ed448RFC8032Tests.swift`.

### Signed by the library

The library signs one thing: **DPoP proofs** (RFC 9449). It is a public client, so it makes no `private_key_jwt` or `client_secret_jwt` client assertions, no signed request objects (JAR), and signs nothing for PAR or the SSF stream.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen |
|---|---|---|---|---|
| DPoP proof JWTs (`typ` `dpop+jwt`, public key in the `jwk` header): one per form POST to the authorization server (token, PAR, revocation) and per request with a DPoP-bound access token (UserInfo, the SSF stream, `resourceHeaders`) (`DPoPKey.proof`, `OIDC/DPoP.swift`) | `dpopAlgorithms` (= `signingAlgorithms`, `JOSE/Signers.swift`): `ES256`, `ES384`, `ES512`, `EdDSA` (Ed25519), `PS256`, `PS384`, `PS512`, `RS256`, `RS384`, `RS512`, `ES256K`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448`. Signature formats as the Verified table: ECDSA `r` and `s` concatenated at fixed length; ML-DSA and SLH-DSA pure, empty context, hedged; the composites in the -07 encoding (`0x04 \|\| x \|\| y` in `pub`, DER ECDSA half; `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names) | The first algorithm the key store can create that the provider lists in `dpop_signing_alg_values_supported` (all of them if it lists none): `ES256` in practice | `SoftwareSigner` (any offered algorithm): RSA 3072 bits when generated, at least 2048 when loaded; EC P-256/384/521 and secp256k1; Ed25519; ML-DSA, SLH-DSA and the composites as RFC 9964 AKP keys. `MemoryKeyStore` (new every launch), `KeychainKeyStore` (the private JWK in the Keychain) and `SoftwareKeyStore(store:)` (the private JWK in any `TokenStore`) make every offered algorithm. `SecureEnclaveKeyStore` does **`ES256` only** (the Secure Enclave holds P-256 keys only), and its private key cannot be read out. **A post-quantum DPoP key is always a software key**: the Secure Enclave cannot hold ML-DSA, SLH-DSA or composite keys, so the private key lives in the app's memory and in the Keychain item (or the `TokenStore`), where code running as the app can read it; that is the trade-off of a post-quantum proof today. Keys from outside: `SoftwareSigner(jwk:alg:)` (RSA, EC, OKP, AKP `priv`: the ML-DSA seed, SLH-DSA's 64-octet key, a composite's ML-DSA seed followed by its RFC 5915 `ECPrivateKey` (-07) or bare scalar (-03) or RFC 8032 key), wrapped in a `DPoPKey` | `DPoPOptions(keyStore:alg:key:)`; the plist's `DPoP` (default true) turns DPoP off. `preferredDPoPKeyStore()` picks the Secure Enclave when it can create a key, else the Keychain. The algorithm comes from the key: an EC key's `crv` (secp256k1 is `ES256K`; other curves are refused), an OKP key's curve, an AKP key's `alg`; only an RSA key takes its algorithm from the `alg` argument (default `RS256`). `DPoPOptions.alg` must fit `key` and the store, and must be in the provider's `dpop_signing_alg_values_supported` when the provider publishes one; otherwise `dpop_not_supported` (or `invalid_argument` for a key/alg mismatch). **Ed448 is refused for DPoP** (`DPoPKey(signer:)` throws `dpop_not_supported`): iya-sts refuses an Ed448 DPoP key until [rcbj/iya-sts#2708](https://github.com/rcbj/iya-sts/issues/2708) is fixed, so `EdDSA` DPoP keys are Ed25519. X25519/X448 keys and RSA keys under 2048 bits are refused at load |

Every proof `DPoPSigningTests` makes, one per offered algorithm (and an `ath` proof), was run through iya-sts's own DPoP verifier (`sig-interop-vectors/outbound/tools/sts-verify.mjs`): all accepted in development mode; in product mode all but `ES256K`, which iya-sts accepts there only where the realm lists it. `testEveryOfferedSigningAlgorithmIsVerifiable` fails if an offered algorithm has no passing sign-and-verify test, and `testEd448SigningMatchesRFC8032` checks the Ed448 signer (used by the `ML-DSA-87-Ed448` composite) against RFC 8032 section 7.4. An app that hands its own `DPoPKey` (with its own `JWSSigner`) signs with whatever that signer does.

## Encryption algorithms

TLS is done by the platform's HTTP stack (URLSession; on Linux, the system `curl` when `TrustedCertificates` or `InsecureSkipTLSVerification` is set). The library decrypts encrypted ID Tokens and UserInfo responses (JWE, OpenID Connect Core section 10.2). It encrypts nothing it sends.

**Decrypted by the library** (`JOSE/JWE.swift`, `decryptJWE`; set up with `OIDCClientOptions.encryption = JWEDecryptionOptions(keys:…)`):

| What | Key management (`alg`) | Content encryption (`enc`) | Refused | Config |
|---|---|---|---|---|
| ID Tokens (sign-in and refresh, `completeAuthorization`, `refresh`, `validateIDToken`) and UserInfo responses (`userinfo`, `application/jwt`) | `RSA-OAEP-256` (RSA ≥ 2048 bits, OAEP SHA-256 / MGF1-SHA-256, swift-crypto); `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW` (P-256, P-384, P-521; Concat KDF with SHA-256, `apu`/`apv` honoured; AES Key Wrap); `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` (direct) and `ML-KEM-512+A128KW`, `ML-KEM-768+A192KW`, `ML-KEM-1024+A256KW` (draft-ietf-jose-pqc-kem-05 as iya-sts reads it: the `ek` header, KMAC256 over `uint32be(len(AlgorithmID)) \|\| AlgorithmID \|\| uint32be(L*8)`, AlgorithmID the `enc` for direct and the `alg` for key wrap, the 64-octet `d \|\| z` seed as `priv`); HPKE Integrated `HPKE-0` to `HPKE-16` and Key Encryption `HPKE-0-KE` to `HPKE-16-KE` except `HPKE-4-KE` and `HPKE-6-KE` (draft-ietf-jose-hpke-encrypt-22): DHKEM P-256/P-384/P-521/X25519/X448 with HKDF (RFC 9180 base mode, implemented in `JWE.swift` over swift-crypto's ECDH and HMAC and the vendored X448; `HPKE-0` to `HPKE-7`), **X-Wing** (`HPKE-10`, `HPKE-11`), MLKEM768-P256 (`HPKE-8`, `HPKE-9`), MLKEM1024-P384 (`HPKE-12`, `HPKE-13`) and ML-KEM-512/768/1024 (`HPKE-14`, `HPKE-15`, `HPKE-16`) with the one-stage SHAKE256 key schedule of draft-ietf-hpke-hpke and draft-ietf-hpke-pq; AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 | `A128GCM`, `A192GCM`, `A256GCM`; `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` only with `allowCbc: true` (iya-sts's `crypto.allowCbcJwe`); none for Integrated HPKE | `RSA1_5`, `RSA-OAEP` (SHA-1), `dir`, `A*KW`, `A*GCMKW`, `PBES2-*`, every alg or enc not listed, and any alg or enc other than the registered one; `zip` and `crit`; an encrypted response when no encryption is registered, and an unencrypted one when it is; content that is not a signed JWT (sign-then-encrypt is required, and the inner JWT is verified exactly as an unencrypted one); AES-CBC without the opt-in. Every cryptographic failure (wrong key, bad tag, bad key unwrap, malformed `ek`/`epk`) is one error, `decryption operation failed` (`invalid_id_token` / `invalid_userinfo`); a failed key unwrap goes on with a random CEK, so it fails at the tag | `JWEDecryptionOptions(keys:idTokenEncryptedResponseAlg:idTokenEncryptedResponseEnc:userinfoEncryptedResponseAlg:userinfoEncryptedResponseEnc:allowCbc:)`. Without an `enc`, any AES-GCM `enc` is accepted (CBC too with the opt-in). The registered alg must be one the provider lists in `id_token_encryption_alg_values_supported` / `userinfo_encryption_alg_values_supported` (and the enc in the `_enc_` list) when it publishes them (`encryption_not_supported`), and a key must fit it |

Decryption keys are `JWEDecryptionKey`s: `JWEDecryptionKey.generate(alg:)` makes one (RSA 3072 bits; EC P-256 by default for ECDH-ES; an AKP key bound to its ML-KEM or HPKE alg; an EC or OKP key bound to a classical HPKE alg), `JWEDecryptionKey(jwk:)` loads one, and `loadOrCreate(store:alg:)` keeps one in a `TokenStore` (`KeychainTokenStore` on macOS). They are software keys: the Secure Enclave holds none of them. Register `JWEDecryptionOptions.registrationMetadata()` (the `jwks` with each key's public half, `use` `enc` and a `kid`, plus the `*_encrypted_response_alg`/`_enc` members; `OIDCClient.register` sends them), one key per alg: iya-sts uses the first registered key that fits the alg, not the `kid`. On iya-sts the ML-KEM and HPKE algs are offered and accepted at registration only while the realm's `keys.offerKemEncryption` is on (default off).

**HPKE suites not supported:** none of iya-sts's: every suite it can encrypt with (`HPKE-0` to `HPKE-16`, every `-KE` form it has) decrypts. PSK and Auth modes (`psk_id`, which iya-sts never sends) are not supported.

`JWETests` decrypts every vector in `Tests/OIDCCAEPClientTests/Fixtures/outbound-vectors/jwe` (made by iya-sts's own encryption code: 66 valid, each with a `--wrong-key` twin that must fail with the one error), checks the ML-KEM KDF against the vectors' recorded intermediates, verifies the nested ML-DSA-65 ID Token in X-Wing, round-trips keys this library generates for every alg (and every enc), and `testEveryAcceptedAlgAndEncHasAPassingVector` fails if an accepted alg or enc has no passing vector.

Tokens and keys kept in the Keychain (`KeychainTokenStore`, `KeychainKeyStore`, the `SecureEnclaveKeyStore` key handle, and JWE keys kept with `loadOrCreate`) are protected at rest by the operating system, not by this library.

**Other cryptography**: PKCE with `S256` only (`codeChallengeS256`; a provider whose `code_challenge_methods_supported` omits `S256` is refused); DPoP `ath` (base64url SHA-256 of the access token); JWK thumbprints (RFC 7638, SHA-256) for `dpop_jkt`; `state`, `nonce` and the PKCE code verifier are 256-bit values from the system CSPRNG (`randomToken`, `SystemRandomNumberGenerator`); `state` and the ID Token `nonce` are compared in constant time over SHA-256 digests (`timingSafeEqual`); `at_hash` as in the table above.

## Develop

```sh
swift test                                                                    # macOS
docker run --rm -v "$PWD":/pkg -w /pkg swift:6.1-noble swift test             # Linux
python3 scripts/live_iya_sts.py                                               # live, against a fresh iya-sts
```

The live run needs Docker and the host's `python3` only. It starts iya-sts's `main` branch in memory mode, registers a client with it, and runs `LiveIyaSTSTests` in the Swift container: a sign-in through the library (only the browser is replaced, by an HTTP walk of iya-sts's sign-in screens), then a credential-change and a session-revoked signal through the library's SSF receiver. The library trusts iya-sts through `TrustedCertificates`, never by turning verification off. `IYA_STS_IMAGE` starts the container from an image already built; `LIVE_STS_PORT` (default 18506) and `LIVE_DEMO_PORT` (default 18606) choose the ports. The Nightly workflow runs the unit suite and the live run every day at 06:23 UTC.

Branch from `develop`. See [Development](docs/development.md).

## License

MIT © 2026 Iya CyberSecurity Solutions, LLC. See [LICENSE](LICENSE).

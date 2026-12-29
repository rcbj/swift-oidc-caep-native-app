// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// Printing, interpolating, dumping or inspecting in a debugger any of these shows no secret: no token, refresh
// token, code verifier, nonce, state or private key. `print(tokenSet)`, `"\(tokenSet)"`, `dump(tokenSet)` and
// `po tokenSet` go through these. The values themselves are unchanged: read them from their properties.

let redacted = "<redacted>"

private func present(_ value: String?) -> String { value == nil ? "nil" : redacted }

extension TokenSet: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        "TokenSet(tokenType: \(tokenType), accessToken: \(redacted), refreshToken: \(present(refreshToken)), idToken: \(present(idToken)), "
            + "scope: \(scope ?? "nil"), expiresAt: \(expiresAt.map(String.init) ?? "nil"), issuedAt: \(issuedAt.map(String.init) ?? "nil"), "
            + "claims: \(claims == nil ? "nil" : "\(claims!.count) claims"), additional: \(additional.keys.sorted()))"
    }
    public var debugDescription: String { description }
    public var customMirror: Mirror {
        Mirror(self, children: ["tokenType": tokenType, "accessToken": redacted, "refreshToken": present(refreshToken),
                                "idToken": present(idToken), "scope": scope as Any, "expiresAt": expiresAt as Any,
                                "issuedAt": issuedAt as Any, "additional": additional.keys.sorted()], displayStyle: .struct)
    }
}

extension AuthorizationTransaction: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "AuthorizationTransaction(issuer: \(issuer), clientID: \(clientID), redirectURI: \(redirectURI), state: \(redacted), nonce: \(redacted), codeVerifier: \(redacted))" }
    public var debugDescription: String { description }
    public var customMirror: Mirror {
        Mirror(self, children: ["issuer": issuer, "clientID": clientID, "redirectURI": redirectURI, "state": redacted, "nonce": redacted,
                                "codeVerifier": redacted, "createdAt": createdAt], displayStyle: .struct)
    }
}

extension LogoutTransaction: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "LogoutTransaction(state: \(redacted), createdAt: \(createdAt))" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["state": redacted, "createdAt": createdAt], displayStyle: .struct) }
}

extension DPoPKey: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "DPoPKey(alg: \(alg), jkt: \(thumbprint), privateKey: \(redacted))" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["alg": alg, "jkt": thumbprint, "privateKey": redacted], displayStyle: .struct) }
}

extension SoftwareSigner: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "SoftwareSigner(alg: \(alg), privateKey: \(redacted))" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["alg": alg, "privateKey": redacted], displayStyle: .struct) }
}

extension JWEDecryptionKey: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "JWEDecryptionKey(alg: \(alg ?? "nil"), kid: \(kid), privateKey: \(redacted))" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["alg": alg as Any, "kid": kid, "privateKey": redacted], displayStyle: .struct) }
}

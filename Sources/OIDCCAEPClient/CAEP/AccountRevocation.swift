// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

extension SSFReceiver {
    /// Ends the accounts each of ``AccountManager/endingEvents`` is about, through
    /// ``AccountManager/applySecurityEvent(_:)``: their tokens leave the store, so every manager sharing it
    /// loses them. Registered beside whatever handlers the app has for the same events, which still run. A
    /// failure to end an account throws from the handler, so the SET is left for the transmitter to send again.
    ///
    /// Off until the app calls it: a receiver that is never started, or never wired, changes nothing.
    @discardableResult
    public nonisolated func endsAccounts(_ accounts: AccountManager) -> SSFReceiver {
        for type in AccountManager.endingEvents {
            onEvent(type) { [weak accounts] event in
                _ = try await accounts?.applySecurityEvent(event)
            }
        }
        return self
    }
}

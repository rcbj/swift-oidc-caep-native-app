// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

extension SSFReceiver {
    /// Ends the accounts each of ``AccountManager/endingEvents`` is about, through
    /// ``AccountManager/applySecurityEvent(_:)``: their tokens leave the store, so every manager sharing it
    /// loses them.
    ///
    /// These removals run before every handler of the app's for the same events. An app handler that throws
    /// after them is logged and the SET is acknowledged. A removal that fails leaves the SET for the transmitter
    /// to send again for ``SSFReceiverConfiguration/removalRedeliveryWindow`` (15 minutes) from its first failure;
    /// then the SET is refused and its event, subject and the earlier of its `iat` and that first arrival are kept
    /// on a bounded local retry list, retried at each poll. A retry (a redelivery after a failure, or the local
    /// list) ends only sessions written at or before that earlier time plus 60 seconds, or at an unknown time, so
    /// a sign-in made after the event is kept.
    ///
    /// Tokens under a cache key this process lacks are not deleted within the window: the removal fails and the
    /// SET comes again (a process holding the key may end them). Their sign-in markers are captured at the first
    /// failure, and past the window the retry deletes, by compare-and-set, only those still carrying the same
    /// marker; a newer sign-in is kept.
    ///
    /// Off until the app calls it: a receiver that is never started, or never wired, changes nothing.
    @discardableResult
    public nonisolated func endsAccounts(_ accounts: AccountManager) -> SSFReceiver {
        noteRemovalAbsoluteLifetime(accounts.tokens.cache.absoluteLifetime)
        for type in AccountManager.endingEvents {
            onRemoval(type) { [weak accounts] event, retriedAsOf, pastWindow in
                _ = try await accounts?.applySecurityEvent(event, retriedAsOf: retriedAsOf, pastWindow: pastWindow)
            }
        }
        return self
    }
}

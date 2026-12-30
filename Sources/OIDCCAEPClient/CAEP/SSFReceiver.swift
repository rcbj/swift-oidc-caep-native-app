// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

import Foundation

/// What every security event handler receives.
public struct SecurityEvent: Sendable, Equatable {
    /// Event type URI.
    public let type: String
    /// Short name, e.g. `session-revoked`.
    public let name: String
    /// The event-specific object from the SET's `events` claim.
    public let payload: JSONObject
    /// RFC 9493 subject identifier (`sub_id`, or the legacy `subject` inside the event).
    public let subject: JSONObject?
    /// CAEP `event_timestamp` (seconds), falling back to the SET's `toe`, then `iat`.
    public let eventTimestamp: Double?
    /// `admin`, `user`, `policy` or `system`.
    public let initiatingEntity: String?
    public let reasonAdmin: [String: String]?
    public let reasonUser: [String: String]?
    public let jti: String
    public let iss: String
    public let aud: JSONValue?
    public let iat: Double
    public let txn: String?
    /// Every validated SET claim.
    public let set: JSONObject
    /// The SET as received (compact JWS).
    public let raw: String

    init(type: String, payload: JSONObject, set: JSONObject, raw: String) {
        self.type = type
        name = eventName(type)
        self.payload = payload
        subject = set["sub_id"]?.objectValue ?? payload["subject"]?.objectValue
        eventTimestamp = payload["event_timestamp"]?.doubleValue ?? set["toe"]?.doubleValue ?? set["iat"]?.doubleValue
        initiatingEntity = payload.string("initiating_entity")
        func strings(_ v: JSONValue?) -> [String: String]? { v?.objectValue?.compactMapValues(\.stringValue) }
        reasonAdmin = strings(payload["reason_admin"])
        reasonUser = strings(payload["reason_user"])
        jti = set.string("jti") ?? ""
        iss = set.string("iss") ?? ""
        aud = set["aud"]
        iat = set["iat"]?.doubleValue ?? 0
        txn = set.string("txn")
        self.set = set
        self.raw = raw
    }
}

/// A handler for one kind of event. Throwing leaves the SET for the transmitter to send again.
public typealias SecurityEventHandler = @Sendable (SecurityEvent) async throws -> Void

/// Where an error reported to ``SSFReceiver/onError(_:)`` came from.
public struct SSFErrorContext: Sendable {
    public enum Phase: String, Sendable {
        /// Polling, or validating a polled SET.
        case poll
        /// A handler threw.
        case handler
        /// `onEventReceived` threw.
        case hook
        /// Sending the last acknowledgements, or deleting the stream, failed.
        case stop
    }
    public let phase: Phase
    /// The SET concerned, when there is one.
    public var jti: String?
    /// The event whose handler threw.
    public var event: SecurityEvent?
    /// The SET was left for the transmitter to send again.
    public var willRetry: Bool = false
}

public typealias SSFErrorHandler = @Sendable (OIDCError, SSFErrorContext) -> Void

/// One request to the transmitter, for ``SSFAuthorization/headers(_:)``.
public struct SSFRequestInfo: Sendable {
    public let method: String
    public let url: URL
    /// A DPoP nonce the transmitter asked for.
    public let nonce: String?
}

/// How the receiver authorizes its calls to the transmitter (stream management and polling).
public enum SSFAuthorization: Sendable {
    /// A bearer token, fetched for each request.
    case bearer(@Sendable () async throws -> String)
    /// The `authorization` (and `dpop`) headers for one request.
    case headers(@Sendable (SSFRequestInfo) async throws -> [String: String])

    /// The signed-in person's access token, with a DPoP proof when it is bound — the usual choice.
    public static func oidc(_ client: OIDCClient, tokenSet: @escaping @Sendable () async throws -> TokenSet) -> SSFAuthorization {
        .headers { request in
            try client.resourceHeaders(for: try await tokenSet(), method: request.method, url: request.url, nonce: request.nonce)
        }
    }
}

/// The default `onEventReceived` hook: one log line per accepted event, naming the event and its `jti`
/// only. The payload and subject can carry personal data (email, phone, session id, IP address), so they
/// are left out. Call it from your own hook to keep the line.
public let logEventReceived: SecurityEventHandler = { event in
    OIDCLog.log(.info, "CAEP event received: \(event.name) (jti \(event.jti))")
}

public struct SSFReceiverConfiguration: Sendable {
    /// The SSF transmitter's issuer; its metadata is read from `/.well-known/ssf-configuration`.
    /// Delivery is RFC 8936 POLL. (SETs obtained any other way can still be given to ``SSFReceiver/receiveSet(_:)``.)
    public var transmitterIssuer: String
    public var authorization: SSFAuthorization?
    /// Expected SET `aud`. Default: the `aud` in the stream configuration.
    public var audience: [String]?
    /// Default: every CAEP event type.
    public var eventsRequested: [String]
    /// Use an existing stream instead of creating one.
    public var streamID: String?
    public var description: String
    /// Seconds between polls.
    public var pollInterval: TimeInterval
    /// Max SETs per poll.
    public var maxEvents: Int
    public var clockTolerance: TimeInterval
    /// Refuse SETs whose `iat` is older than this (seconds). Default 0: no limit. A polled SET waits at the
    /// transmitter until it is read, so an age limit would throw away the signals a stopped receiver catches
    /// up on. A replay is caught by its `jti` whatever its age.
    public var maxSetAge: TimeInterval
    /// How many times a SET whose handlers throw is left for the transmitter to send again before it is
    /// acknowledged anyway (`onError` gets `handler_failed`).
    public var maxDeliveryAttempts: Int
    /// How long (seconds) a SET is left for the transmitter to send again while this library's own removal of
    /// the accounts it names (``SSFReceiver/endsAccounts(_:)``) keeps failing, counted from its first failure;
    /// a SET whose `iat` is older than this is past it at once.
    /// Then it is refused (`setErrs`) and its event, subject and `iat` go on a local retry list. Default 900.
    public var removalRedeliveryWindow: TimeInterval
    /// The local retry list's bound; past it the oldest entry is dropped, with a log line. Default 10,000.
    public var maxPendingRemovals: Int
    /// The most entries of the local retry list tried at each poll or received SET, from a rotating cursor (an
    /// entry tried and failed goes to the back). Default 100.
    public var removalRetriesPerPoll: Int
    /// The most time (seconds) one retry pass of the local list takes. Default 2.
    public var removalRetryTimeBudget: TimeInterval
    /// How long (seconds) after its first failure an entry stays on the local retry list; then it is dropped,
    /// with one log line. Default nil: the redelivery window plus the token cache's absolute lifetime (of the
    /// accounts ``SSFReceiver/endsAccounts(_:)`` was given; 30 days when that lifetime is off) plus 60 seconds,
    /// so the entry outlives every session it could still end.
    public var pendingRemovalLifetime: TimeInterval?
    /// How many SETs whose removal is failing are tracked for the redelivery window. One pushed out of the
    /// tracking is treated as past the window (refused and kept on the local retry list), never given a fresh
    /// window. Default 10,000.
    public var maxTrackedRemovalFailures: Int
    /// Allow non-TLS SSF URLs other than loopback.
    public var allowInsecureRequests: Bool
    /// Origins besides the transmitter's issuer and configuration_endpoint that the stream's poll
    /// `endpoint_url` may be at. The poll request carries the person's access token, so it is refused anywhere else.
    public var trustedPollOrigins: [String]
    /// Require the `typ: secevent+jwt` header (SSF §4.1.9).
    public var requireTyp: Bool
    /// Replay-protection window size.
    public var jtiCacheSize: Int
    public var httpTimeout: TimeInterval
    public var transport: any HTTPTransport
    /// Your logic for every accepted event: called once per event, before the typed handlers, and awaited.
    /// Default ``logEventReceived``. Nil turns it off. A throw goes to `onError` with phase `hook`, and the
    /// typed handlers still run.
    public var onEventReceived: SecurityEventHandler?
    public var now: @Sendable () -> Date

    public init(transmitterIssuer: String, authorization: SSFAuthorization? = nil, audience: [String]? = nil,
                eventsRequested: [String] = CAEP.all, streamID: String? = nil, description: String = "swift-oidc-caep-native-app receiver",
                pollInterval: TimeInterval = 5, maxEvents: Int = 25, clockTolerance: TimeInterval = 60, maxSetAge: TimeInterval = 0,
                maxDeliveryAttempts: Int = 5, removalRedeliveryWindow: TimeInterval = 900, maxPendingRemovals: Int = 10_000,
                removalRetriesPerPoll: Int = 100, removalRetryTimeBudget: TimeInterval = 2,
                pendingRemovalLifetime: TimeInterval? = nil, maxTrackedRemovalFailures: Int = 10_000,
                allowInsecureRequests: Bool = false, trustedPollOrigins: [String] = [],
                requireTyp: Bool = true, jtiCacheSize: Int = 10_000, httpTimeout: TimeInterval = 10,
                transport: any HTTPTransport = URLSessionTransport(), onEventReceived: SecurityEventHandler? = logEventReceived,
                now: @escaping @Sendable () -> Date = { Date() }) {
        self.transmitterIssuer = transmitterIssuer
        self.authorization = authorization
        self.audience = audience
        self.eventsRequested = eventsRequested
        self.streamID = streamID
        self.description = description
        self.pollInterval = pollInterval
        self.maxEvents = maxEvents
        self.clockTolerance = clockTolerance
        self.maxSetAge = maxSetAge
        self.maxDeliveryAttempts = maxDeliveryAttempts
        self.removalRedeliveryWindow = removalRedeliveryWindow
        self.maxPendingRemovals = maxPendingRemovals
        self.removalRetriesPerPoll = removalRetriesPerPoll
        self.removalRetryTimeBudget = removalRetryTimeBudget
        self.pendingRemovalLifetime = pendingRemovalLifetime
        self.maxTrackedRemovalFailures = maxTrackedRemovalFailures
        self.allowInsecureRequests = allowInsecureRequests
        self.trustedPollOrigins = trustedPollOrigins
        self.requireTyp = requireTyp
        self.jtiCacheSize = jtiCacheSize
        self.httpTimeout = httpTimeout
        self.transport = transport
        self.onEventReceived = onEventReceived
        self.now = now
    }
}

/// One of this library's own removals: the event, and what this try of it knows (``RemovalContext``).
typealias RemovalHandler = @Sendable (SecurityEvent, RemovalContext) async throws -> Void

/// What the earlier tries of one event's removal left behind, kept with the event's tracking and retry entry.
struct RemovalState: Sendable {
    enum Capture: Sendable {
        /// The account list has not been read for this event yet.
        case listNotRead
        /// The sign-in markers of the unreadable tokens the first readable listing found, by account key.
        case captured([String: String])

        func adding(_ key: String, _ generation: String) -> Capture {
            guard case .captured(var markers) = self, markers[key] == nil else { return self }
            markers[key] = generation
            return .captured(markers)
        }
    }

    var capture: Capture = .listNotRead
    /// The accounts whose onLeave already ran for this event.
    var left: Set<String> = []

    func marker(_ key: String) -> String? {
        if case .captured(let markers) = capture { return markers[key] }
        return nil
    }
}

/// One try of an event's removal: for a retry the time it is retried as of (the earlier of its `iat` and its
/// first failed arrival, seconds since 1970), nil on a first delivery; whether it is past the redelivery window;
/// and the state the removal reads and updates.
final class RemovalContext: Sendable {
    let retriedAsOf: Double?
    let pastWindow: Bool
    private let current: Locked<RemovalState>

    init(retriedAsOf: Double?, pastWindow: Bool, state: RemovalState = RemovalState()) {
        self.retriedAsOf = retriedAsOf
        self.pastWindow = pastWindow
        current = Locked(state)
    }

    var state: RemovalState { current.current }

    func update(_ change: (inout RemovalState) -> Void) {
        current.withLock { change(&$0) }
    }
}

/// A SET whose removal failed and is inside its redelivery window.
struct TrackedRemoval: Sendable {
    let first: Date
    /// The SET's `iat`.
    let issued: Double?
    var items: [PendingRemoval]
    /// Received through ``SSFReceiver/receiveSet(_:)`` (push), not polled: no `setErrs`.
    let push: Bool
}

/// A SET whose removal kept failing past ``SSFReceiverConfiguration/removalRedeliveryWindow``: only what
/// retrying the removal needs. `iat` is the earlier of the SET's `iat` and its first failed arrival.
struct PendingRemoval: Sendable {
    let jti: String
    let type: String
    let subject: JSONObject
    let iat: Double
    /// When its removal first failed; past ``SSFReceiverConfiguration/pendingRemovalLifetime`` from it the entry is dropped.
    let firstFailure: Date
    var state = RemovalState()

    var event: SecurityEvent {
        SecurityEvent(type: type, payload: [:], set: ["jti": .string(jti), "iat": .number(iat), "sub_id": .object(subject)], raw: "")
    }
}

/// The handlers registered on a receiver. Registration is synchronous, so handlers can be chained.
private final class HandlerRegistry: @unchecked Sendable {
    struct State {
        var byType: [String: [SecurityEventHandler]] = [:]
        /// This library's own removals (``SSFReceiver/endsAccounts(_:)``), run before any handler of the app's.
        var removals: [String: [RemovalHandler]] = [:]
        /// The longest absolute lifetime of the token caches the removals end sessions in (one that is off counts
        /// as 30 days); nil until one is noted. A running maximum, so wiring the same manager again costs nothing.
        var removalAbsoluteLifetime: TimeInterval?
        var any: [SecurityEventHandler] = []
        var unhandled: [SecurityEventHandler] = []
        var errors: [SSFErrorHandler] = []
    }
    let state = Locked(State())
}

/// SSF transmitter metadata members that are URLs, all of which must use TLS.
private let ssfURLMembers = ["jwks_uri", "configuration_endpoint", "status_endpoint", "add_subject_endpoint", "remove_subject_endpoint", "verification_endpoint"]

/// An OpenID Shared Signals Framework 1.0 receiver with one handler per CAEP event, polling its stream
/// (RFC 8936).
///
/// ```swift
/// let receiver = SSFReceiver(SSFReceiverConfiguration(
///     transmitterIssuer: client.issuer,
///     authorization: .oidc(client) { try await accounts.getTokenSet() }))
/// receiver
///     .onSessionRevoked { event in /* sign the user out */ }
///     .onCredentialChange { event in /* event.payload["change_type"] */ }
/// try await receiver.start()
/// ```
///
/// Any other event type (e.g. RISC) can be handled with ``onEvent(_:_:)``.
public actor SSFReceiver {
    /// Transmitter metadata, once discovered.
    public private(set) var metadata: JSONObject?
    /// The current stream configuration.
    public var stream: JSONObject?

    public nonisolated let configuration: SSFReceiverConfiguration
    private nonisolated let handlers = HandlerRegistry()
    private let http: HTTPClient
    private var jwks: RemoteJWKSet?
    private var seenJtis: [String: Int] = [:]
    private var seenOrder: [String] = []
    private var pendingVerifications: [String: VerificationWaiter] = [:]
    private var loopTask: Task<Void, Never>?
    private var polling = false
    private var pollInFlight: Task<PollResult, Error>?
    private var pollAgain = false
    private var inFlight: Set<String> = []
    private var pendingAcks: [String] = []
    private var pendingErrs: [String: JSONValue] = [:]
    private var attempts: [String: Int] = [:]
    /// When each SET's removal first failed (the redelivery window counts from it), and what retrying it needs.
    private var removalFirstFailure: [String: TrackedRemoval] = [:]
    /// Oldest first, for evicting from `removalFirstFailure`.
    private var removalFailureOrder: [String] = []
    /// Pushed SETs already refused onto the local retry list (bounded like that list, oldest first out). Once a
    /// jti is pushed out of it, a re-push whose removal fails again can add a second entry for it: bounded by
    /// the list's cap, and harmless, since retrying a removal that already ran removes nothing more.
    private var refusedPushes: Set<String> = []
    private var refusedPushOrder: [String] = []
    private var pendingRemovals: [PendingRemoval] = []
    /// The retry budget ran out with entries left; logged once until a pass gets through the list again.
    private var retryBudgetLogged = false
    /// Handlers are running (a poll is dispatching SETs).
    private var dispatchDepth = 0
    /// stop() was called from inside a handler: the poll finishing now sends the last acknowledgements.
    private var flushWhenPollEnds = false

    public struct PollResult: Sendable {
        public let received: Int
        public let moreAvailable: Bool
    }

    public init(_ configuration: SSFReceiverConfiguration) {
        self.configuration = configuration
        http = HTTPClient(transport: configuration.transport, timeout: configuration.httpTimeout)
    }

    private var now: Date { configuration.now() }

    // MARK: Handler registration — one per CAEP event, plus generic hooks

    /// CAEP session-revoked: the session(s) for the subject were revoked; end local sessions.
    @discardableResult public nonisolated func onSessionRevoked(_ h: @escaping SecurityEventHandler) -> SSFReceiver { onEvent(CAEP.sessionRevoked, h) }
    /// CAEP token-claims-change: claims in previously issued tokens changed (`payload["claims"]`).
    @discardableResult public nonisolated func onTokenClaimsChange(_ h: @escaping SecurityEventHandler) -> SSFReceiver { onEvent(CAEP.tokenClaimsChange, h) }
    /// CAEP credential-change: a credential was created, revoked, updated or deleted (`credential_type`, `change_type`).
    @discardableResult public nonisolated func onCredentialChange(_ h: @escaping SecurityEventHandler) -> SSFReceiver { onEvent(CAEP.credentialChange, h) }
    /// CAEP assurance-level-change (`current_level`, `previous_level`, `change_direction`).
    @discardableResult public nonisolated func onAssuranceLevelChange(_ h: @escaping SecurityEventHandler) -> SSFReceiver { onEvent(CAEP.assuranceLevelChange, h) }
    /// CAEP device-compliance-change (`current_status`: `compliant` or `not-compliant`).
    @discardableResult public nonisolated func onDeviceComplianceChange(_ h: @escaping SecurityEventHandler) -> SSFReceiver { onEvent(CAEP.deviceComplianceChange, h) }
    /// CAEP session-established (`acr`, `amr`, `fp_ua`, `ext_id`).
    @discardableResult public nonisolated func onSessionEstablished(_ h: @escaping SecurityEventHandler) -> SSFReceiver { onEvent(CAEP.sessionEstablished, h) }
    /// CAEP session-presented (`fp_ua`, `ext_id`).
    @discardableResult public nonisolated func onSessionPresented(_ h: @escaping SecurityEventHandler) -> SSFReceiver { onEvent(CAEP.sessionPresented, h) }
    /// CAEP risk-level-change (`principal`, `current_level`, `previous_level`, `risk_reason`).
    @discardableResult public nonisolated func onRiskLevelChange(_ h: @escaping SecurityEventHandler) -> SSFReceiver { onEvent(CAEP.riskLevelChange, h) }
    /// SSF verification event (`state`).
    @discardableResult public nonisolated func onVerification(_ h: @escaping SecurityEventHandler) -> SSFReceiver { onEvent(SSF.verification, h) }
    /// SSF stream-updated event (`status`, `reason`).
    @discardableResult public nonisolated func onStreamUpdated(_ h: @escaping SecurityEventHandler) -> SSFReceiver { onEvent(SSF.streamUpdated, h) }

    /// A handler for any event type URI (CAEP, RISC, or your own).
    /// The token cache absolute lifetime of a set of removals, for the local retry list's default lifetime.
    nonisolated func noteRemovalAbsoluteLifetime(_ lifetime: TimeInterval) {
        let effective = lifetime > 0 ? lifetime : 30 * 86_400
        handlers.state.withLock { $0.removalAbsoluteLifetime = max($0.removalAbsoluteLifetime ?? 0, effective) }
    }

    /// The default lifetime of a local retry: the redelivery window, plus the absolute lifetime (30 days when it
    /// is off), plus 60 seconds.
    static func defaultPendingRemovalLifetime(window: TimeInterval, absoluteLifetime: TimeInterval) -> TimeInterval {
        window + (absoluteLifetime > 0 ? absoluteLifetime : 30 * 86_400) + 60
    }

    /// The lifetime in force: the configured one, or the default for the longest absolute lifetime registered
    /// (one that is off counts as 30 days).
    var pendingRemovalLifetime: TimeInterval {
        if let configured = configuration.pendingRemovalLifetime { return configured }
        return Self.defaultPendingRemovalLifetime(window: configuration.removalRedeliveryWindow,
                                                  absoluteLifetime: handlers.state.current.removalAbsoluteLifetime ?? 0)
    }

    /// This library's own removal for an event type, run before every handler of the app's.
    nonisolated func onRemoval(_ eventType: String, _ handler: @escaping RemovalHandler) {
        handlers.state.withLock { $0.removals[eventType, default: []].append(handler) }
    }

    /// How many events are on the local retry list (their removal kept failing past the redelivery window).
    public var pendingRemovalCount: Int { pendingRemovals.count }

    @discardableResult
    public nonisolated func onEvent(_ eventType: String, _ handler: @escaping SecurityEventHandler) -> SSFReceiver {
        handlers.state.withLock { $0.byType[eventType, default: []].append(handler) }
        return self
    }

    /// Called for every accepted event, after its type's handlers.
    @discardableResult
    public nonisolated func onAnyEvent(_ handler: @escaping SecurityEventHandler) -> SSFReceiver {
        handlers.state.withLock { $0.any.append(handler) }
        return self
    }

    /// Called for events no type-specific handler is registered for.
    @discardableResult
    public nonisolated func onUnhandledEvent(_ handler: @escaping SecurityEventHandler) -> SSFReceiver {
        handlers.state.withLock { $0.unhandled.append(handler) }
        return self
    }

    /// Called when a SET is rejected, a handler throws, or polling fails. Without one, errors are logged
    /// (``OIDCLog``), so a lost signal always leaves a trace.
    @discardableResult
    public nonisolated func onError(_ handler: @escaping SSFErrorHandler) -> SSFReceiver {
        handlers.state.withLock { $0.errors.append(handler) }
        return self
    }

    /// Removes every handler registered for `eventType`.
    @discardableResult
    public nonisolated func removeHandlers(for eventType: String) -> SSFReceiver {
        handlers.state.withLock { $0.byType[eventType] = nil }
        return self
    }

    // MARK: Lifecycle

    /// Loads the transmitter's metadata from its well-known SSF configuration endpoint.
    @discardableResult
    public func discover() async throws -> JSONObject {
        let c = configuration
        // TLS for every SSF URL (RFC 9700 §2.6), loopback excepted: they receive the person's access token,
        // and the JWKS is what every SET is trusted by.
        if !c.allowInsecureRequests, !isSecureURL(c.transmitterIssuer) {
            throw OIDCError.ssf("transmitterIssuer must use https: \(c.transmitterIssuer)", code: "insecure_endpoint")
        }
        let m = try await discoverSSFTransmitter(issuer: c.transmitterIssuer, transport: c.transport, timeout: c.httpTimeout)
        if !c.allowInsecureRequests {
            for key in ssfURLMembers {
                if let value = m.string(key), !isSecureURL(value) { throw OIDCError.ssf("SSF metadata \(key) must use https: \(value)", code: "insecure_endpoint") }
            }
        }
        guard let jwksURL = m.string("jwks_uri").flatMap(URL.init(string:)) else { throw OIDCError.ssf("SSF metadata jwks_uri is not a URL") }
        if let supported = m["delivery_methods_supported"]?.stringArrayValue, !supported.contains(Delivery.poll) {
            throw OIDCError.ssf("Transmitter does not support poll delivery (\(Delivery.poll))")
        }
        metadata = m
        jwks = RemoteJWKSet(url: jwksURL, http: http, now: c.now)
        return m
    }

    /// Discovers the transmitter, creates (or reuses) a stream, and starts polling.
    ///
    /// When the create is refused because the person already has streams — HTTP 409, or HTTP 403 when they
    /// hold as many as the transmitter allows (iya-sts: `ssf.maxStreams`, 25) — one of their streams is reused
    /// and re-pointed at this receiver's delivery settings and events: the one whose `description` is this
    /// receiver's, else the first. With none to reuse, the refusal is rethrown. An app that lost its stored
    /// stream id (a reinstall, cleared data, a new device) so keeps working instead of creating streams until
    /// the limit.
    ///
    /// With `catchUp`, the SETs already queued on the stream are polled and dispatched before this returns,
    /// so that a session revoked while the receiver was stopped is acted on before the session is used.
    @discardableResult
    public func start(catchUp: Bool = false) async throws -> JSONObject {
        if metadata == nil { try await discover() }
        if let id = configuration.streamID {
            stream = try await getStream(id)
        } else if metadata?["configuration_endpoint"] != nil {
            do {
                stream = try await createStream()
            } catch let e as OIDCError where e.status == 409 || e.status == 403 {
                let existing = try await listStreams().filter { $0.string("stream_id") != nil }
                guard let reuse = existing.first(where: { $0.string("description") == configuration.description }) ?? existing.first else { throw e }
                stream = reuse
                stream = try await updateStream(["delivery": deliveryRequest, "events_requested": JSONValue(configuration.eventsRequested)])
            }
        } else {
            throw OIDCError.ssf("Transmitter has no configuration_endpoint and no streamID was supplied")
        }
        var more = catchUp
        // A handler may end the account and delete the stream while catching up: then there is nothing to poll.
        while more, stream != nil { more = try await poll().moreAvailable }
        guard stream != nil else { return [:] }
        polling = true
        pollNow()
        return stream ?? [:]
    }

    /// Stops polling, sends the acknowledgements still owed, and optionally deletes the stream at the transmitter.
    public func stop(deleteStream: Bool = false) async {
        polling = false
        loopTask?.cancel()
        loopTask = nil
        // A poll still running may finish handling SETs; their acknowledgements go in the flush below.
        // Called from inside a handler (which runs within a poll), waiting for that poll would never end: the
        // poll sends the last acknowledgements when it finishes instead.
        if dispatchDepth > 0, pollInFlight != nil {
            flushWhenPollEnds = true
            return
        }
        if let running = pollInFlight { _ = try? await running.value }
        await flushAcks()
        if deleteStream, stream?.string("stream_id") != nil {
            do { try await self.deleteStream() } catch { emitError(.wrap(error), SSFErrorContext(phase: .stop)) }
        }
    }

    // MARK: Stream management API (SSF 1.0 §8.1)

    /// Creates a stream with this receiver's delivery settings and requested events.
    @discardableResult
    public func createStream(_ extra: JSONObject = [:]) async throws -> JSONObject {
        var body: JSONObject = ["delivery": deliveryRequest, "events_requested": JSONValue(configuration.eventsRequested),
                                "description": .string(configuration.description)]
        body.merge(extra) { _, b in b }
        stream = try await mgmt("POST", try endpoint("configuration_endpoint"), body)?.objectValue
        return stream ?? [:]
    }

    /// Every stream the transmitter has for this receiver.
    public func listStreams() async throws -> [JSONObject] {
        let result = try await mgmt("GET", try endpoint("configuration_endpoint"))
        if let list = result?.arrayValue { return list.compactMap(\.objectValue) }
        return result?.objectValue.map { [$0] } ?? []
    }

    @discardableResult
    public func getStream(_ streamID: String? = nil) async throws -> JSONObject {
        guard let id = streamID ?? stream?.string("stream_id") else { throw OIDCError.ssf("No stream; call start() or createStream() first") }
        stream = try await mgmt("GET", try endpoint("configuration_endpoint").appendingQuery(FormParameters([("stream_id", id)])))?.objectValue
        return stream ?? [:]
    }

    /// PATCH the stream configuration.
    @discardableResult
    public func updateStream(_ changes: JSONObject) async throws -> JSONObject {
        var body = changes
        body["stream_id"] = .string(try streamID())
        stream = try await mgmt("PATCH", try endpoint("configuration_endpoint"), body)?.objectValue
        return stream ?? [:]
    }

    /// PUT (replace) the stream configuration.
    @discardableResult
    public func replaceStream(_ configuration: JSONObject) async throws -> JSONObject {
        var body = configuration
        body["stream_id"] = .string(try streamID())
        stream = try await mgmt("PUT", try endpoint("configuration_endpoint"), body)?.objectValue
        return stream ?? [:]
    }

    public func deleteStream() async throws {
        let url = try endpoint("configuration_endpoint").appendingQuery(FormParameters([("stream_id", try streamID())]))
        _ = try await mgmt("DELETE", url)
        stream = nil
    }

    /// The stream's status: `{ stream_id, status: enabled|paused|disabled, reason? }`.
    public func getStatus() async throws -> JSONObject {
        let url = try endpoint("status_endpoint").appendingQuery(FormParameters([("stream_id", try streamID())]))
        return try await mgmt("GET", url)?.objectValue ?? [:]
    }

    /// Sets the stream's status (`enabled`, `paused` or `disabled`).
    @discardableResult
    public func updateStatus(_ status: String, reason: String? = nil) async throws -> JSONObject {
        var body: JSONObject = ["stream_id": .string(try streamID()), "status": .string(status)]
        if let reason { body["reason"] = .string(reason) }
        return try await mgmt("POST", try endpoint("status_endpoint"), body)?.objectValue ?? [:]
    }

    /// Asks the transmitter to include events about a subject in this stream (e.g. `Subject.issSub(iss, sub)`).
    public func addSubject(_ subject: JSONObject, verified: Bool? = nil) async throws {
        var body: JSONObject = ["stream_id": .string(try streamID()), "subject": .object(subject)]
        if let verified { body["verified"] = .bool(verified) }
        _ = try await mgmt("POST", try endpoint("add_subject_endpoint"), body)
    }

    public func removeSubject(_ subject: JSONObject) async throws {
        _ = try await mgmt("POST", try endpoint("remove_subject_endpoint"), ["stream_id": .string(try streamID()), "subject": .object(subject)])
    }

    /// Requests a verification event (SSF §8.1.4) and returns it once received.
    @discardableResult
    public func requestVerification(timeout: TimeInterval = 15, state: String = randomToken(bytes: 16)) async throws -> SecurityEvent {
        let waiter = VerificationWaiter()
        pendingVerifications[state] = waiter
        do {
            _ = try await mgmt("POST", try endpoint("verification_endpoint"), ["stream_id": .string(try streamID()), "state": .string(state)])
        } catch {
            pendingVerifications[state] = nil
            throw error
        }
        pollNow()
        defer { pendingVerifications[state] = nil }
        return try await waiter.wait(timeout: timeout)
    }

    // MARK: Delivery

    /// Validates a SET and runs its handlers. Use this for SETs received through your own transport.
    /// Returns the dispatched events (empty for a replayed `jti`).
    ///
    /// When this library's removal of the accounts the SET names fails, this throws (`removal_failed`), so a push
    /// endpoint answers an error and the transmitter sends the SET again. Its redelivery window and local retry
    /// list are the same as polling's.
    @discardableResult
    public func receiveSet(_ token: String) async throws -> [SecurityEvent] {
        let events = try await validateSet(token)
        guard let jti = events.first?.jti else { return events }
        let outcome = await dispatchAll(events, logRemovalFailures: removalFirstFailure[jti] == nil)
        let verdict = outcome.hasRemovals ? receivedWithRemovals(jti, events, outcome, push: true) : .done
        await retryPendingRemovals()
        switch verdict {
        case .done:
            return events
        case .redeliver:
            throw OIDCError.ssf("Removing the accounts SET \(jti) names failed; send it again", code: "removal_failed")
        case .refused:
            throw OIDCError.ssf("Removing the accounts SET \(jti) names kept failing; it is refused and retried locally", code: "removal_failed")
        }
    }

    /// Validates a SET (RFC 8417 / SSF 1.0 §4) without dispatching it. A replayed `jti` returns an empty array.
    public func validateSet(_ token: String) async throws -> [SecurityEvent] {
        if jwks == nil { try await discover() }
        guard let jwks, let metadata else { throw OIDCError.ssf("Receiver not initialised; call discover() or start()") }
        let c = configuration
        guard token.split(separator: ".", omittingEmptySubsequences: false).count == 3 else {
            throw OIDCError.set("Body is not a compact-serialised JWS", code: "invalid_request")
        }
        let header: JSONObject
        do { header = try CompactJWS(token).header } catch { throw OIDCError.set("Malformed JWS header", code: "invalid_request", underlying: error) }
        let alg = header.string("alg") ?? ""
        guard asymmetricJWSAlgorithms.contains(alg) else {
            throw OIDCError.set("SET is signed with \"\(alg)\", which this receiver cannot verify (supported: \(asymmetricJWSAlgorithms.joined(separator: ", ")))", code: "invalid_key")
        }
        if c.requireTyp {
            var typ = header.string("typ")?.lowercased() ?? ""
            if typ.hasPrefix("application/") { typ.removeFirst("application/".count) }
            guard typ == "secevent+jwt" else { throw OIDCError.set("Unexpected typ \"\(header.string("typ") ?? "")\"; expected secevent+jwt", code: "invalid_request") }
        }
        // Fail closed: SSF 1.0 requires the transmitter to supply the stream's `aud`, so a missing one is not
        // a reason to accept SETs addressed to anybody.
        let audience = c.audience ?? stream?["aud"].flatMap { $0.stringValue.map { [$0] } ?? $0.stringArrayValue }
        guard let audience, !audience.isEmpty else {
            throw OIDCError.set("No expected SET audience: the stream configuration has no \"aud\" and no audience option was set", code: "invalid_audience")
        }
        let claims: JSONObject
        do {
            claims = try await verifyJWT(token, keys: jwks, options: JWTVerifyOptions(
                algorithms: asymmetricJWSAlgorithms, issuer: metadata.string("issuer"), audience: audience, clockTolerance: c.clockTolerance,
                maxTokenAge: c.maxSetAge > 0 ? c.maxSetAge : nil, requiredClaims: ["iss", "jti", "iat", "events"], now: now)).claims
        } catch let e as JOSEError {
            throw Self.mapJOSEError(e)
        }
        guard let iat = claims["iat"]?.doubleValue, iat <= now.timeIntervalSince1970 + c.clockTolerance else {
            throw OIDCError.set("SET iat is missing or in the future", code: "invalid_request")
        }
        guard let events = claims["events"]?.objectValue else { throw OIDCError.set("SET \"events\" claim must be an object", code: "invalid_request") }
        // SSF 1.0 §4.1.8: the events claim contains exactly one event.
        guard events.count == 1, let (type, payload) = events.first else {
            throw OIDCError.set("SET \"events\" claim must contain exactly one event, not \(events.count)", code: "invalid_request")
        }
        // A stream event (verification, stream-updated) is about a stream, named by an opaque sub_id. One that
        // names another stream, or something else, is not about this one.
        if type == SSF.verification || type == SSF.streamUpdated, let subId = claims["sub_id"] {
            let ours = stream?.string("stream_id") ?? c.streamID
            if subId["format"]?.stringValue != "opaque" || (ours != nil && subId["id"]?.stringValue != ours) {
                throw OIDCError.set("\(eventName(type)) event is not about this stream", code: "invalid_request")
            }
        }
        guard let jti = claims.string("jti") else { throw OIDCError.set("SET jti must be a string", code: "invalid_request") }
        if seenJtis[jti] != nil { return [] }
        rememberJti(jti)
        return [SecurityEvent(type: type, payload: payload.objectValue ?? [:], set: claims, raw: token)]
    }

    /// Polls now (when polling). During a poll, another follows right after it.
    public func pollNow() {
        guard polling else { return }
        if pollInFlight != nil {
            pollAgain = true
            return
        }
        scheduleLoop(0)
    }

    /// Performs one RFC 8936 poll request, acknowledging the SETs already handled. Polls never overlap: a
    /// call during a poll shares it.
    @discardableResult
    public func poll() async throws -> PollResult {
        if let running = pollInFlight { return try await running.value }
        // The slot is cleared by the task itself, before anyone awaiting it resumes, so a call made right after
        // a poll finishes starts a new poll rather than joining the finished one.
        let task = Task { () throws -> PollResult in
            defer { self.pollInFlight = nil }
            return try await self.pollOnce()
        }
        pollInFlight = task
        return try await task.value
    }

    private func pollOnce() async throws -> PollResult {
        let endpoint = try pollEndpoint()
        let ack = pendingAcks
        pendingAcks = []
        let setErrs = pendingErrs
        pendingErrs = [:]
        var body: JSONObject = ["maxEvents": JSONValue(configuration.maxEvents), "returnImmediately": true, "ack": JSONValue(ack)]
        if !setErrs.isEmpty { body["setErrs"] = .object(setErrs) }
        let result: JSONValue?
        do {
            result = try await mgmt("POST", endpoint, body)
        } catch {
            // Put the acknowledgements back so they're sent with the next poll.
            pendingAcks.insert(contentsOf: ack, at: 0)
            pendingErrs.merge(setErrs) { current, _ in current }
            throw error
        }
        // The `sets` object has no order; SETs are handled oldest first.
        let sets = (result?["sets"]?.objectValue ?? [:]).compactMap { jti, token in token.stringValue.map { (jti, $0) } }
            .sorted { a, b in
                let ia = decodeUnverifiedJWTPayload(a.1)?["iat"]?.doubleValue ?? 0, ib = decodeUnverifiedJWTPayload(b.1)?["iat"]?.doubleValue ?? 0
                return ia == ib ? a.0 < b.0 : ia < ib
            }
        for (jti, token) in sets {
            guard polling || !flushWhenPollEnds else { break }
            await receivePolled(jti, token)
        }
        await retryPendingRemovals()
        if flushWhenPollEnds {
            flushWhenPollEnds = false
            await flushAcks()
        }
        return PollResult(received: sets.count, moreAvailable: result?["moreAvailable"]?.boolValue == true)
    }

    /// One polled SET. RFC 8936 §2.4: an acknowledged SET, and one reported in `setErrs`, are never sent again.
    /// So a SET is acknowledged only once its handlers ran without throwing, and reported only when it is
    /// definitely invalid. One whose handlers threw is left for the transmitter to send again, up to
    /// `maxDeliveryAttempts` times; one that could not be checked for a reason that may pass is left until it can.
    private func receivePolled(_ jti: String, _ token: String) async {
        // Being handled right now: neither acknowledged nor reported, so the transmitter keeps it until done.
        guard !inFlight.contains(jti) else { return }
        inFlight.insert(jti)
        defer { inFlight.remove(jti) }

        let events: [SecurityEvent]
        do {
            events = try await validateSet(token)
        } catch {
            let e = OIDCError.wrap(error)
            if e.retryable {
                emitError(e, SSFErrorContext(phase: .poll, jti: jti, willRetry: true))
                return
            }
            attempts[jti] = nil
            pendingErrs[jti] = ["err": .string(e.kind == .setValidation ? (e.code ?? "invalid_request") : "invalid_request"), "description": .string(e.message)]
            emitError(e, SSFErrorContext(phase: .poll, jti: jti))
            return
        }
        let outcome = await dispatchAll(events, logRemovalFailures: removalFirstFailure[jti] == nil)
        if outcome.hasRemovals {
            _ = receivedWithRemovals(jti, events, outcome, push: false)
            return
        }
        let handled = outcome.handled
        if !handled, attempt(jti) < configuration.maxDeliveryAttempts {
            // Let the redelivery through the replay check: it is the same SET, not handled yet.
            for evt in events { forgetJti(evt.jti) }
            return
        }
        if !handled {
            emitError(OIDCError.ssf("Gave up on SET \(jti) after \(configuration.maxDeliveryAttempts) attempts; its handlers kept throwing", code: "handler_failed"),
                      SSFErrorContext(phase: .handler, jti: jti))
        }
        attempts[jti] = nil
        if !pendingAcks.contains(jti) { pendingAcks.append(jti) }
    }

    enum RemovalVerdict {
        case done
        /// Inside its window: left for the transmitter to send again.
        case redeliver
        /// Past it: refused and kept on the local retry list.
        case refused
    }

    /// A SET this library removes accounts on. Its removals ran first; a handler of the app's that threw after
    /// them was logged and does not hold the SET. A removal that failed leaves it for the transmitter to send
    /// again for ``SSFReceiverConfiguration/removalRedeliveryWindow`` from the first failure (logged once); then
    /// it is refused and its event, subject and `iat` kept on the local retry list (logged once).
    private func receivedWithRemovals(_ jti: String, _ events: [SecurityEvent], _ outcome: DispatchOutcome, push: Bool) -> RemovalVerdict {
        attempts[jti] = nil
        guard !outcome.removed else {
            if removalFirstFailure.removeValue(forKey: jti) != nil { removalFailureOrder.removeAll { $0 == jti } }
            if !push, !pendingAcks.contains(jti) { pendingAcks.append(jti) }
            return .done
        }
        // Already refused and kept locally (the refusal not yet sent, or a pushed SET sent again): never a fresh
        // window, nor a second retry entry.
        guard pendingErrs[jti] == nil, !refusedPushes.contains(jti) else { return .refused }
        let first = removalFirstFailure[jti]?.first ?? now
        let items = events.compactMap { evt in
            evt.subject.map {
                PendingRemoval(jti: jti, type: evt.type, subject: $0, iat: Self.retriedAsOf(evt, first), firstFailure: first,
                               state: outcome.states[evt.type] ?? RemovalState())
            }
        }
        let issued = events.map(\.iat).filter { $0 > 0 }.min()
        if !isPastWindow(first: first, issued: issued) {
            if removalFirstFailure[jti] == nil { removalFailureOrder.append(jti) }
            removalFirstFailure[jti] = TrackedRemoval(first: first, issued: issued, items: items, push: push)
            for evt in events { forgetJti(evt.jti) }
            // One pushed out of the tracking is past its window, never given a fresh one.
            while removalFailureOrder.count > max(configuration.maxTrackedRemovalFailures, 1) {
                let evicted = removalFailureOrder.removeFirst()
                if let tracked = removalFirstFailure.removeValue(forKey: evicted) { refuse(evicted, tracked.items, push: tracked.push) }
            }
            return .redeliver
        }
        if removalFirstFailure.removeValue(forKey: jti) != nil { removalFailureOrder.removeAll { $0 == jti } }
        refuse(jti, items, push: push)
        return .refused
    }

    /// Past the window from the first failure, or the SET itself older than the window: a SET that lost its
    /// tracking (pushed out of it, or a restart) is never given a fresh window.
    private func isPastWindow(first: Date, issued: Double?) -> Bool {
        let window = configuration.removalRedeliveryWindow
        if let issued, now.timeIntervalSince1970 - issued > window { return true }
        return now.timeIntervalSince(first) >= window
    }

    /// Refuses a SET whose removal is past its window and keeps its removals on the local retry list (logged once).
    /// A polled SET is refused through `setErrs`; a pushed one was answered with an error already.
    private func refuse(_ jti: String, _ items: [PendingRemoval], push: Bool) {
        // A redelivery before the transmitter has the refusal is a replay: never a fresh window.
        if seenJtis[jti] == nil { rememberJti(jti) }
        for item in items { queuePendingRemoval(item) }
        if push {
            if refusedPushes.insert(jti).inserted { refusedPushOrder.append(jti) }
            while refusedPushOrder.count > max(configuration.maxPendingRemovals, 1) {
                refusedPushes.remove(refusedPushOrder.removeFirst())
            }
        } else {
            pendingErrs[jti] = ["err": "invalid_request", "description": "The receiver could not apply this event; it retries it locally"]
        }
        emitError(OIDCError.ssf("Removing the accounts SET \(jti) names kept failing; it is refused and retried locally at each poll",
                                code: "removal_failed"),
                  SSFErrorContext(phase: .handler, jti: jti))
    }

    /// The earlier of the SET's `iat` and its first failed arrival.
    static func retriedAsOf(_ evt: SecurityEvent, _ firstFailure: Date) -> Double {
        let arrival = firstFailure.timeIntervalSince1970
        return evt.iat > 0 ? min(evt.iat, arrival) : arrival
    }

    private func queuePendingRemoval(_ item: PendingRemoval) {
        pendingRemovals.append(item)
        if pendingRemovals.count > max(configuration.maxPendingRemovals, 1) {
            let dropped = pendingRemovals.removeFirst()
            OIDCLog.log(.error, "The local retry list of security events is full (\(configuration.maxPendingRemovals)); dropped the oldest, SET \(dropped.jti)")
        }
    }

    /// Tries entries of the local retry list from the front, at most ``SSFReceiverConfiguration/removalRetriesPerPoll``
    /// of them and for at most ``SSFReceiverConfiguration/removalRetryTimeBudget``; one that fails again goes to
    /// the back (a rotating cursor), without another log line. Running out of budget with entries left untried
    /// is logged once, until a pass reaches every entry again.
    private func retryPendingRemovals() async {
        // A tracked failure whose window has passed is refused onto the list even if the transmitter has stopped
        // sending it, so its removal is still retried.
        for jti in removalFailureOrder {
            guard let tracked = removalFirstFailure[jti], isPastWindow(first: tracked.first, issued: tracked.issued) else { continue }
            removalFirstFailure[jti] = nil
            removalFailureOrder.removeAll { $0 == jti }
            refuse(jti, tracked.items, push: tracked.push)
        }
        guard !pendingRemovals.isEmpty else { return }
        let started = ProcessInfo.processInfo.systemUptime
        var untried = pendingRemovals.count
        var tried = 0
        while untried > 0, !pendingRemovals.isEmpty, tried < configuration.removalRetriesPerPoll,
              ProcessInfo.processInfo.systemUptime - started < configuration.removalRetryTimeBudget {
            untried -= 1
            tried += 1
            var item = pendingRemovals.removeFirst()
            let lifetime = pendingRemovalLifetime
            if now.timeIntervalSince(item.firstFailure) > lifetime {
                OIDCLog.log(.error, "Dropped SET \(item.jti) from the local retry list of security events: its removal kept failing for \(Int(lifetime)) s")
                continue
            }
            var ok = true
            let context = RemovalContext(retriedAsOf: item.iat, pastWindow: true, state: item.state)
            for removal in handlers.state.current.removals[item.type] ?? [] {
                do { try await removal(item.event, context) } catch { ok = false }
            }
            item.state = context.state
            if !ok { queuePendingRemoval(item) }
        }
        if untried > 0, !pendingRemovals.isEmpty {
            if !retryBudgetLogged {
                retryBudgetLogged = true
                OIDCLog.log(.warning, "The local retry list of security events has \(pendingRemovals.count) entries; this pass tried \(tried) within its budget and the rest wait for later passes")
            }
        } else {
            retryBudgetLogged = false
        }
    }

    private func attempt(_ jti: String) -> Int {
        let n = (attempts[jti] ?? 0) + 1
        attempts[jti] = n
        if attempts.count > configuration.jtiCacheSize, let k = attempts.keys.first(where: { $0 != jti }) { attempts[k] = nil }
        return n
    }

    /// The poll endpoint, which receives the person's access token on every request. It comes from the
    /// stream configuration, not the transmitter's metadata, so it must use TLS and share an origin with the
    /// transmitter's own endpoints: a stream re-pointed elsewhere must not be handed the token.
    private func pollEndpoint() throws -> URL {
        guard let s = stream?["delivery"]?["endpoint_url"]?.stringValue, let endpoint = URL(string: s) else {
            throw OIDCError.ssf("Stream has no poll endpoint_url")
        }
        if !configuration.allowInsecureRequests, !isSecureURL(s) {
            throw OIDCError.ssf("Poll endpoint_url must use https: \(s)", code: "insecure_endpoint")
        }
        let trusted = ([metadata?.string("issuer"), metadata?.string("configuration_endpoint")].compactMap { $0 } + configuration.trustedPollOrigins).compactMap(originOf)
        guard let origin = originOf(endpoint), trusted.contains(origin) else {
            throw OIDCError.ssf("Poll endpoint_url \(s) is not at the transmitter's origin (\(trusted.joined(separator: ", "))); not sending the access token there",
                                code: "untrusted_endpoint")
        }
        return endpoint
    }

    /// Sends the acknowledgements and errors still owed, so a stopped receiver is not sent them again.
    private func flushAcks() async {
        guard !pendingAcks.isEmpty || !pendingErrs.isEmpty, stream?["delivery"]?["endpoint_url"] != nil, metadata != nil else { return }
        let ack = pendingAcks
        pendingAcks = []
        let setErrs = pendingErrs
        pendingErrs = [:]
        do {
            var body: JSONObject = ["maxEvents": 0, "returnImmediately": true, "ack": JSONValue(ack)]
            if !setErrs.isEmpty { body["setErrs"] = .object(setErrs) }
            _ = try await mgmt("POST", try pollEndpoint(), body)
        } catch {
            pendingAcks.insert(contentsOf: ack, at: 0)
            pendingErrs.merge(setErrs) { current, _ in current }
            emitError(.wrap(error), SSFErrorContext(phase: .stop))
        }
    }

    // MARK: Internals

    private var deliveryRequest: JSONValue { ["method": .string(Delivery.poll)] }

    private func scheduleLoop(_ delay: TimeInterval) {
        loopTask?.cancel()
        loopTask = Task { [weak self] in
            if delay > 0 { try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000)) }
            if Task.isCancelled { return }
            await self?.pollLoop()
        }
    }

    private func pollLoop() async {
        guard polling else { return }
        loopTask = nil
        pollAgain = false
        var delay = configuration.pollInterval
        do {
            if try await poll().moreAvailable { delay = 0 }
        } catch {
            emitError(.wrap(error), SSFErrorContext(phase: .poll))
        }
        if pollAgain { delay = 0 }
        if polling, loopTask == nil { scheduleLoop(delay) }
    }

    /// False when a handler threw.
    struct DispatchOutcome {
        /// This library removes accounts on the event.
        var hasRemovals = false
        /// Every removal succeeded.
        var removed = true
        /// Every handler of the app's ran without throwing.
        var handled = true
        /// What each event type's removal left behind.
        var states: [String: RemovalState] = [:]
    }

    private func dispatchAll(_ events: [SecurityEvent], logRemovalFailures: Bool) async -> DispatchOutcome {
        dispatchDepth += 1
        defer { dispatchDepth -= 1 }
        var outcome = DispatchOutcome()
        for evt in events {
            let one = await dispatch(evt, logRemovalFailures: logRemovalFailures)
            outcome.hasRemovals = outcome.hasRemovals || one.hasRemovals
            outcome.removed = outcome.removed && one.removed
            outcome.handled = outcome.handled && one.handled
            outcome.states.merge(one.states) { _, b in b }
        }
        return outcome
    }

    private func dispatch(_ evt: SecurityEvent, logRemovalFailures: Bool) async -> DispatchOutcome {
        if evt.type == SSF.verification, let state = evt.payload.string("state") {
            pendingVerifications.removeValue(forKey: state)?.resolve(evt)
        }
        // validateSet() refused a stream event that names another stream; one with no sub_id is the stream's.
        if evt.type == SSF.streamUpdated, stream != nil, let status = evt.payload["status"] { stream?["status"] = status }
        var outcome = DispatchOutcome()
        // This library's own removals first, so a handler of the app's that throws cannot keep an account signed in.
        let removals = handlers.state.current.removals[evt.type] ?? []
        outcome.hasRemovals = !removals.isEmpty
        // A redelivery of a SET whose removal failed is a retry.
        let tracked = removalFirstFailure[evt.jti]
        let retriedAsOf = tracked.map { Self.retriedAsOf(evt, $0.first) }
        var state = tracked?.items.first { $0.type == evt.type }?.state ?? RemovalState()
        if tracked == nil, !removals.isEmpty, isPastWindow(first: now, issued: evt.iat > 0 ? evt.iat : nil) {
            // Past its window with no capture kept for it (lost to a restart): none is made now, so sign-ins under
            // a key this process lacks are kept.
            state.capture = .captured([:])
        }
        let context = RemovalContext(retriedAsOf: retriedAsOf, pastWindow: false, state: state)
        for removal in removals {
            do { try await removal(evt, context) } catch {
                outcome.removed = false
                if logRemovalFailures { emitError(.wrap(error), SSFErrorContext(phase: .handler, event: evt, willRetry: true)) }
            }
        }
        if !removals.isEmpty { outcome.states[evt.type] = context.state }
        if let hook = configuration.onEventReceived {
            do { try await hook(evt) } catch { emitError(.wrap(error), SSFErrorContext(phase: .hook, event: evt)) }
        }
        let registered = handlers.state.current
        let specific = registered.byType[evt.type] ?? []
        // An event with a removal of this library's is not unhandled.
        let appHandlers = specific.isEmpty && removals.isEmpty ? registered.unhandled : specific
        for h in appHandlers + registered.any {
            do { try await h(evt) } catch {
                outcome.handled = false
                emitError(.wrap(error), SSFErrorContext(phase: .handler, event: evt))
            }
        }
        return outcome
    }

    private func emitError(_ error: OIDCError, _ context: SSFErrorContext) {
        let registered = handlers.state.current.errors
        // Never silent: a security event that could not be handled must leave a trace.
        guard !registered.isEmpty else {
            OIDCLog.log(.error, "\(context.phase.rawValue): \(error.message)")
            return
        }
        for h in registered { h(error, context) }
    }

    private func rememberJti(_ jti: String) {
        seenJtis[jti] = 1
        seenOrder.append(jti)
        while seenOrder.count > configuration.jtiCacheSize {
            seenJtis[seenOrder.removeFirst()] = nil
        }
    }

    private func forgetJti(_ jti: String) {
        seenJtis[jti] = nil
        seenOrder.removeAll { $0 == jti }
    }

    private func endpoint(_ name: String) throws -> URL {
        guard let metadata else { throw OIDCError.ssf("Receiver not initialised; call discover() or start()") }
        guard let s = metadata.string(name), let url = URL(string: s) else { throw OIDCError.ssf("Transmitter does not advertise \(name)") }
        return url
    }

    private func streamID() throws -> String {
        guard let id = stream?.string("stream_id") ?? configuration.streamID else { throw OIDCError.ssf("No stream; call start() or createStream() first") }
        return id
    }

    private func mgmt(_ method: String, _ url: URL, _ body: JSONObject? = nil) async throws -> JSONValue? {
        let data = try body.map { try JSONValue.object($0).jsonData() }
        func send(_ nonce: String?) async throws -> HTTPResponse {
            var headers = ["accept": "application/json"]
            switch configuration.authorization {
            case .headers(let make):
                for (k, v) in try await make(SSFRequestInfo(method: method, url: url, nonce: nonce)) { headers[k.lowercased()] = v }
            case .bearer(let token):
                headers["authorization"] = "Bearer \(try await token())"
            case nil:
                break
            }
            if data != nil { headers["content-type"] = "application/json" }
            return try await http.send(HTTPRequest(url: url, method: method, headers: headers, body: data))
        }
        var res = try await send(nil)
        // A resource server may demand a DPoP nonce (RFC 9449 §9): retry once with it.
        if case .headers = configuration.authorization, wantsDPoPNonce(res) {
            res = try await send(res.header("dpop-nonce"))
        }
        do {
            return try readJSON(res, errorKind: .ssf)
        } catch var e as OIDCError where e.kind == .oauth {
            e.kind = .ssf
            throw e
        }
    }

    /// A JOSE failure as a SET error: a bad token (reported to the transmitter), or a check that may pass later.
    private static func mapJOSEError(_ e: JOSEError) -> OIDCError {
        switch e {
        case .noMatchingKey:
            var err = OIDCError.set(e.description, code: "invalid_key")
            err.retryable = true
            return err
        case .jwksUnavailable:
            var err = OIDCError.set(e.description, code: "invalid_request")
            err.retryable = true
            return err
        case .expired(claim: "iat", _):
            return OIDCError.set("SET is too old: \(e.description)", code: "invalid_request")
        case .claimFailed(claim: "iat", _):
            return OIDCError.set("SET iat is not acceptable: \(e.description)", code: "invalid_request")
        case .claimFailed(claim: "iss", _):
            return OIDCError.set(e.description, code: "invalid_issuer")
        case .claimFailed(claim: "aud", _):
            return OIDCError.set(e.description, code: "invalid_audience")
        case .signatureFailed, .algNotAllowed:
            return OIDCError.set(e.description, code: "invalid_key")
        default:
            return OIDCError.set(e.description, code: "invalid_request")
        }
    }
}

/// Waits for one verification event, or a timeout.
private final class VerificationWaiter: @unchecked Sendable {
    private enum State { case waiting(CheckedContinuation<SecurityEvent, Error>?), done(Result<SecurityEvent, OIDCError>) }
    private let state = Locked<State>(.waiting(nil))

    func resolve(_ event: SecurityEvent) { finish(.success(event)) }

    func wait(timeout: TimeInterval) async throws -> SecurityEvent {
        let timer = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(timeout * 1_000_000_000))
            if !Task.isCancelled {
                self?.finish(.failure(OIDCError.ssf("Verification event not received within \(Int(timeout * 1000))ms", code: "verification_timeout")))
            }
        }
        defer { timer.cancel() }
        return try await withCheckedThrowingContinuation { continuation in
            let ready: Result<SecurityEvent, OIDCError>? = state.withLock { s in
                if case .done(let r) = s { return r }
                s = .waiting(continuation)
                return nil
            }
            if let ready { continuation.resume(with: ready) }
        }
    }

    private func finish(_ result: Result<SecurityEvent, OIDCError>) {
        let waiting: CheckedContinuation<SecurityEvent, Error>?? = state.withLock { s in
            guard case .waiting(let c) = s else { return .none }
            s = .done(result)
            return .some(c)
        }
        if case .some(.some(let c)) = waiting { c.resume(with: result.mapError { $0 as Error }) }
    }
}

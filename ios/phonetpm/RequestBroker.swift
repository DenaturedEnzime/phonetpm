import Foundation
import LocalAuthentication

/// A request from a host that needs the user's decision on screen.
final class PendingRequest: ObservableObject, Identifiable, @unchecked Sendable {
    /// The library's id for the request.
    let id: UInt64
    let peerId: String
    /// Sanitized paired host name, or the sanitized name the peer claims while pairing.
    let hostName: String
    let request: Request
    let keyId: String?
    /// Sanitized label of the requested key; nil for pairing.
    let keyLabel: String?
    /// The host as shown to the user: name plus short peer id.
    let host: String
    let action: String
    /// Sanitized free text the requester attached, if any.
    let description: String?

    /// Why the last attempt to approve it failed, while it is still waiting.
    /// Main thread.
    @Published var problem: String?
    /// The connection was lost and the host has not asked again yet, so it
    /// cannot be approved right now. Main-thread copy for the UI.
    @Published private(set) var disconnected = false

    private let lock = NSLock()
    private var result: Response?
    private var failure: String?
    private var connected = true
    /// How often the host asked again.
    private var resumed = 0
    private var deadline: DispatchTime
    /// The context of the biometric prompt running for this request, if any.
    private var context: LAContext?
    private let done = DispatchSemaphore(value: 0)

    /// Nil for requests that never need the user (ListKeys, PushEndpoint, Unwrap).
    init?(id: UInt64, peerId: String, hostName: String, request: Request, keyLabel: String?) {
        self.id = id
        self.peerId = peerId
        self.hostName = hostName
        self.request = request
        self.keyLabel = keyLabel
        host = hostLabel(hostName, peerId)
        var timeout = RequestBroker.timeout
        let raw: String?
        switch request {
        case .pair:
            timeout = RequestBroker.pairTimeout
            action = "Pairing"
            keyId = nil
            raw = nil
        case let .sign(keyId, _, description):
            action = "SSH signature"
            self.keyId = keyId
            raw = description
        case let .ecdh(keyId, _, description):
            action = "age decrypt"
            self.keyId = keyId
            raw = description
        case .listKeys, .pushEndpoint, .unwrap:
            return nil
        }
        deadline = .now() + timeout
        let clean = raw.map { sanitizeText($0, maxChars: maxDescriptionChars) }
        description = (clean?.isEmpty ?? true) ? nil : clean
    }

    var isPair: Bool {
        if case .pair = request { return true }
        return false
    }

    /// True once answered (by the user, a timeout, a host removal or the node stopping).
    var decided: Bool { lock.withLock { result != nil } }

    var response: Response? { lock.withLock { result } }

    /// Identifies the connection to approve for; see `isWaiting`.
    var connection: Int { lock.withLock { resumed } }

    /// Whether the host still waits on the same connection. If it has asked
    /// again since, that may be for another command, which the user has not
    /// approved yet: decrypting a file twice makes the same request twice.
    func isWaiting(on connection: Int) -> Bool {
        lock.withLock { result == nil && connected && resumed == connection }
    }

    /// Why the request failed, if there is more to say than its outcome.
    var reason: String? { lock.withLock { failure } }

    /// Keeps `reason` unless the request was already answered; false then.
    fileprivate func explain(_ reason: String) -> Bool {
        lock.withLock {
            guard result == nil else { return false }
            failure = reason
            return true
        }
    }

    /// False if already answered.
    fileprivate func setConnected(_ now: Bool) -> Bool {
        let open: Bool = lock.withLock {
            guard result == nil else { return false }
            connected = now
            if now {
                resumed += 1
                // The host has just asked again, so its time starts anew.
                deadline = .now() + RequestBroker.timeout
            }
            return true
        }
        if open { DispatchQueue.main.async { self.disconnected = !now } }
        return open
    }

    /// Ends the request without an answer. False if it already had one.
    @discardableResult
    fileprivate func end(_ reason: String) -> Bool {
        // Nobody gets to see this response.
        explain(reason) && complete(.error(message: "the request is over"))
    }

    /// The first answer wins; later ones are ignored and return false. An
    /// answer from elsewhere (timeout, host removed, node stopped) also
    /// cancels a biometric prompt still up for this request, as Android does.
    @discardableResult
    func complete(_ response: Response) -> Bool {
        complete(response, failure: response) {}
    }

    /// Like `complete`, but only if `isWaiting(on: connection)` still holds.
    func complete(_ response: Response, on connection: Int) -> Bool {
        complete(response, failure: response, on: connection) {}
    }

    /// Like `complete`, but first runs `commit`, with nothing else able to
    /// answer in between. If `commit` throws, answers with `failure` instead.
    @discardableResult
    func complete(
        _ response: Response, failure: Response, on connection: Int? = nil, after commit: () throws -> Void
    ) -> Bool {
        let (first, ctx): (Bool, LAContext?) = lock.withLock {
            guard result == nil else { return (false, nil) }
            if let connection, !connected || resumed != connection { return (false, nil) }
            do {
                try commit()
                result = response
            } catch {
                result = failure
            }
            defer { context = nil }
            return (true, context)
        }
        ctx?.invalidate()
        if first { done.signal() }
        return first
    }

    /// Ties the context of a biometric prompt to this request, so that
    /// `complete` can cancel it. Returns false (and cancels the context) if
    /// the request was already answered or has a prompt up, as after a double
    /// tap. To be followed by `detach`.
    func attach(_ ctx: LAContext) -> Bool {
        let free: Bool = lock.withLock {
            guard result == nil, context == nil else { return false }
            context = ctx
            return true
        }
        if !free { ctx.invalidate() }
        return free
    }

    func detach(_ ctx: LAContext) {
        lock.withLock {
            if context === ctx { context = nil }
        }
    }

    /// Blocks until answered; false on timeout.
    fileprivate func wait() -> Bool {
        while true {
            let until = lock.withLock { deadline }
            if done.wait(timeout: until) == .success { return true }
            if lock.withLock({ deadline }) <= until { return false }
        }
    }
}

/// Bridges the Rust handler threads (which must block until the user decides)
/// and the approval sheet (which shows `queue` head-first). A request that is
/// not decided in time resolves to `.denied`.
final class RequestBroker: ObservableObject, @unchecked Sendable {
    static let pairTimeout: Double = 60
    /// Longer than hosts wait, so that they decide when a request is over.
    static let timeout: Double = 120

    private let keys: KeyStore
    private let history: RequestHistory
    private let window: PairingWindow
    private let notifier: Notifier

    /// Guards admission to `items` against `denyWhere` sweeps.
    private let lock = NSLock()
    private var items: [PendingRequest] = []
    /// Main-thread copy for the UI.
    @Published private(set) var queue: [PendingRequest] = []
    struct Notice {
        let text: String
        /// Gives way to the next request instead of holding it up.
        let brief: Bool
    }

    /// Why the last request ended without the user denying it, until the user
    /// has seen it. Main thread.
    @Published var notice: Notice?

    init(keys: KeyStore, history: RequestHistory, window: PairingWindow, notifier: Notifier) {
        self.keys = keys
        self.history = history
        self.window = window
        self.notifier = notifier
    }

    /// Blocks the calling (Rust worker) thread until the user answers or the
    /// request times out. A Pair is denied at once, without any UI, unless the
    /// pairing window is open, no other Pair is waiting and this peer was not
    /// refused in the window before.
    func submit(id: UInt64, peerId: String, hostName: String, request: Request) -> Response {
        let keyLabel: String?
        switch request {
        case let .sign(keyId, _, _), let .ecdh(keyId, _, _):
            keyLabel = sanitizeText(keys.find(keyId)?.label ?? keyId, maxChars: maxNameChars)
        default:
            keyLabel = nil
        }
        let admitted: (PendingRequest, Double?)? = lock.withLock {
            guard let pending = PendingRequest(
                id: id, peerId: peerId, hostName: hostName, request: request, keyLabel: keyLabel
            ) else { return nil }
            var w: Double?
            if pending.isPair {
                guard let open = window.admit(peerId), !items.contains(where: { $0.isPair }) else {
                    return nil
                }
                w = open
            }
            items.append(pending)
            return (pending, w)
        }
        guard let entry = admitted else { return .denied }
        let (pending, pairWindow) = entry
        publish()
        DispatchQueue.main.async {
            if self.notice?.brief == true { self.notice = nil }
        }
        notifier.requestArrived(isPair: pending.isPair)

        var timedOut = false
        if !pending.wait() {
            timedOut = pending.complete(.denied)
            if timedOut { tell("The request timed out before you approved it.", brief: true) }
        }
        let response = pending.response ?? .denied
        let empty: Bool = lock.withLock {
            items.removeAll { $0 === pending }
            return items.isEmpty
        }
        publish()
        if empty { notifier.clear() }

        // A peer the user refused (or let time out) may not take the pairing
        // slot again in this window. One that took its request back, or a node
        // that stopped, does not count.
        if let w = pairWindow, case .denied = response {
            window.refuse(peerId, window: w)
        }
        record(pending, timedOut ? .timedOut : Self.outcome(of: response))
        return response
    }

    private static func outcome(of response: Response) -> Outcome {
        switch response {
        case .paired, .signature, .sharedSecret: return .approved
        case .denied: return .denied
        default: return .failed
        }
    }

    private func record(_ p: PendingRequest, _ outcome: Outcome) {
        history.record(HistoryEntry(
            at: Date(), hostName: p.hostName, peerId: p.peerId, action: p.action,
            keyLabel: p.keyLabel ?? "", description: p.description, outcome: outcome,
            reason: outcome == .approved ? nil : p.reason
        ))
    }

    /// Tells the user why approving `p` failed, on screen and in the history;
    /// the host is not told. Call before answering `p`.
    func explain(_ p: PendingRequest, _ reason: String?) {
        guard let reason, p.explain(reason) else { return }
        tell(reason, brief: false)
    }

    private func tell(_ text: String, brief: Bool) {
        DispatchQueue.main.async { self.notice = Notice(text: text, brief: brief) }
    }

    /// What became of a request while `submit` runs for it. False if it is not
    /// queued (yet), or already answered.
    func changed(id: UInt64, event: RequestEvent) -> Bool {
        guard let p = lock.withLock({ items.first { $0.id == id } }) else { return false }
        // Outside `lock`: ending it may cancel a biometric prompt.
        switch event {
        case .disconnected: return p.setConnected(false)
        case .resumed: return p.setConnected(true)
        case .cancelled: end(p, "The host stopped waiting for an answer.")
        case .hostLost: end(p, "The connection to the host was lost, and it did not ask again.")
        // The app is in the background, and the host may still be waiting.
        case .stopped: p.end("phonetpm was closed before you answered. A host that is still waiting asks again when you open it.")
        }
        return true
    }

    private func end(_ p: PendingRequest, _ reason: String) {
        if p.end(reason) { tell(reason, brief: true) }
    }

    /// Denies every queued or in-flight request from `peerId`, e.g. after the host was removed.
    func denyFrom(_ peerId: String) { denyWhere { $0.peerId == peerId } }

    /// Denies a pairing request still waiting for the user.
    func denyPairing() { denyWhere { $0.isPair } }

    private func denyWhere(_ predicate: (PendingRequest) -> Bool) {
        let matching = lock.withLock { items.filter(predicate) }
        // Outside `lock`: completing may cancel a biometric prompt.
        for p in matching { p.complete(.denied) }
    }

    /// Updates the UI's copy. The main thread reads `items` itself, so a
    /// late update never overwrites a newer one with an older snapshot.
    private func publish() {
        DispatchQueue.main.async {
            let current = self.lock.withLock { self.items }
            if current.map(\.id) != self.queue.map(\.id) { self.queue = current }
        }
    }
}

import CryptoTokenKit
import Foundation
import LocalAuthentication

/// Everything the app keeps, shared by the UI and the Rust handler threads.
final class AppModel: @unchecked Sendable {
    static let shared = AppModel()

    /// Set if a fresh install could not be prepared; the app then does nothing
    /// else, as it might trust old hosts or lose new keys at the next launch.
    let setupError: String?
    let identity: Identity?
    let identityError: String?
    let keys: KeyStore
    let hosts: PairedHosts
    let history = RequestHistory()
    let window = PairingWindow()
    let push: PushSettings
    let notifier = Notifier()
    let activity = Activity()
    let waitNotice = WaitNotice()
    /// Biometric prompts this app has up; the privacy cover stays off for them.
    let authenticating = Activity()
    let broker: RequestBroker
    /// Created lazily on the main thread (they use UIKit).
    private(set) lazy var node = NodeController(app: self)
    private(set) lazy var approvals = ApprovalWindow(app: self)

    private init() {
        // Before anything reads the Keychain.
        let setup = Result { try Self.forgetPreviousInstall() }
        keys = KeyStore()
        hosts = PairedHosts()
        push = PushSettings()
        if case let .failure(error) = setup { setupError = "\(error)" } else { setupError = nil }
        do {
            // Without an identity the node does not start.
            try setup.get()
            identity = try Identity()
            identityError = nil
        } catch {
            identity = nil
            identityError = "\(error)"
        }
        broker = RequestBroker(keys: keys, history: history, window: window, notifier: notifier)
        window.onClose = { [broker] in broker.denyPairing() }
    }

    /// iOS keeps Keychain items when an app is deleted, so a reinstall would
    /// still trust the old hosts. The app's files go with it: no marker file
    /// means a fresh install, and the old items are wiped, as on Android.
    /// Not UserDefaults: iOS may prewarm the app after a reboot, before the
    /// first unlock, when UserDefaults reads as empty and every key would be
    /// lost. Whether a file exists can be told even then.
    /// The marker is only written once everything is wiped, so a failure here
    /// is tried again at the next launch.
    private static func forgetPreviousInstall() throws {
        let files = FileManager.default
        let dir = try files.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true
        )
        let marker = dir.appendingPathComponent("installed")
        guard !files.fileExists(atPath: marker.path) else { return }
        for account in [Identity.account, PairedHosts.account, KeyStore.account, PushSettings.account] {
            try Keychain.delete(account)
        }
        try Data().write(to: marker, options: .noFileProtection)
    }

    /// Approves a pairing after the device owner authenticates (Face ID,
    /// Touch ID or passcode). A cancelled prompt leaves the request up.
    func approvePair(_ p: PendingRequest) async {
        guard p.isPair, !p.decided else { return }
        let ctx = LAContext()
        guard p.attach(ctx) else { return }
        do {
            let ok = try await authenticating.runAsync {
                try await ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Pair new host \(p.host)")
            }
            guard ok else { return }
        } catch {
            broker.explain(p, KeyStore.explain(error))
            return
        }
        // The window ran out while the sheet was up: that pairing is over.
        guard window.isOpen else {
            p.complete(.denied)
            return
        }
        // Saved only if this answer wins (not a timeout or the window closing
        // meanwhile), so the allow-list never holds a host that was refused.
        var saveFailed = false
        p.complete(
            .paired(pushEndpoint: push.endpoint),
            failure: .error(message: "the phone could not save the pairing")
        ) {
            saveFailed = true
            try hosts.add(peerId: p.peerId, hostName: p.hostName)
            saveFailed = false
        }
        if !saveFailed { window.close() }
    }

    /// Runs a signature or ECDH the user just approved with a tap. Face ID /
    /// Touch ID is then asked for this one operation, so a passive face match
    /// alone never approves anything. Blocks while the prompt is up: call off
    /// the main thread.
    func approveCrypto(_ p: PendingRequest) {
        guard !p.decided, let response = performCrypto(p) else { return }
        p.complete(response)
    }

    /// Nil if the request is over, or its connection was lost meanwhile.
    private func performCrypto(_ p: PendingRequest) -> Response? {
        let connection = p.connection
        // Removed while the sheet was up.
        guard hosts.isPaired(p.peerId) else { return .denied }
        guard let keyId = p.keyId, let meta = keys.find(keyId) else { return .unknownKey }
        let kind: KeyMeta.Kind
        switch p.request {
        case .sign: kind = .ssh
        case .ecdh: kind = .age
        default: return .denied
        }
        // Checked before the sheet too (`NodeHandler.gated`); the key may have
        // been replaced since.
        guard meta.kind == kind else { return .error(message: "key is not of the requested kind") }

        let ctx = KeyStore.context()
        // The prompt is cancelled if the request is answered elsewhere.
        guard p.attach(ctx) else { return .denied }
        let reason = "\(p.action) with \(p.keyLabel ?? keyId) for \(p.host)"
        // Asked here rather than inside CryptoKit, whose errors for a
        // cancelled prompt are not reliably LocalAuthentication ones. The host
        // only learns that it was denied, whatever the reason.
        do {
            try authenticating.run { try KeyStore.authorize(ctx, kind: kind, reason: reason) }
        } catch {
            broker.explain(p, KeyStore.explain(error))
            return .denied
        }
        // The request stays up, so that the user can approve it again if the
        // host is back.
        let stillWaiting = {
            if p.isWaiting(on: connection) { return true }
            DispatchQueue.main.async {
                self.broker.notice = "The connection to the host was lost while you approved. Approve again if the request is still there."
            }
            return false
        }
        guard stillWaiting() else { return nil }
        do {
            let response: Response
            switch p.request {
            case let .sign(_, data, _):
                response = .signature(der: try keys.sign(meta, data: data, context: ctx))
            case let .ecdh(_, peer, _):
                response = .sharedSecret(secret: try keys.ecdh(meta, peerSpki: peer, context: ctx))
            default:
                return .denied
            }
            return stillWaiting() ? response : nil
        } catch let e as KeyStore.Failure {
            return .error(message: e.description)
        } catch {
            // Face ID just passed, so most likely the key itself is refused.
            broker.explain(p, "The Secure Enclave refused the key. Keys stop working when Face ID or Touch ID is set up again; then you need a new one. (\((error as NSError).domain) \((error as NSError).code))")
            if Self.isRefusal(error) { return .denied }
            // Details stay on the phone; the host only learns that it failed.
            return .error(message: "the Secure Enclave operation failed")
        }
    }

    /// A cancelled or failed authentication, as LocalAuthentication or
    /// CryptoTokenKit report it (directly or wrapped by CryptoKit).
    private static func isRefusal(_ error: Error) -> Bool {
        var next: NSError? = error as NSError
        while let ns = next {
            if ns.domain == LAErrorDomain { return true }
            if ns.domain == TKError.errorDomain,
               [TKError.Code.canceledByUser.rawValue, TKError.Code.authenticationFailed.rawValue].contains(ns.code)
            {
                return true
            }
            next = ns.userInfo[NSUnderlyingErrorKey] as? NSError
        }
        return false
    }

    /// Removing a host also denies whatever it is still waiting for.
    func removeHost(_ peerId: String) throws {
        try hosts.remove(peerId: peerId)
        broker.denyFrom(peerId)
    }
}

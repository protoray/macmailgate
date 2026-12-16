import AppKit
import Foundation
import MacMailGateCore
import Observation
import UserNotifications

@MainActor
@Observable
public final class AppViewModel {
    public var daemonStatus: DaemonStatus?
    public var isDaemonConnected: Bool = false
    public var isSocketPresent: Bool = false
    public var isBusy: Bool = false
    public var isScanningActive: Bool = false
    public var activeActionLabel: String?
    public var lastError: String?
    public var statusMessage: String?

    public var accounts: [AccountConfig] = []
    public var scanLogs: [ScanLogRecord] = []
    public var incompleteScans: [IncompleteScanRecord] = []
    public var allowBlockEntries: [AllowBlockEntry] = []
    public var scannerConfig: ScannerConfig = ScannerConfig()
    public var engines: [EngineHealth] = []
    public var recentEvents: [IpcEvent] = []

    public let client: IPCClient
    public let daemonManager: DaemonManager

    @ObservationIgnored private var pollingTask: Task<Void, Never>?
    @ObservationIgnored private var eventTask: Task<Void, Never>?
    @ObservationIgnored private var hasRequestedNotificationAuth = false

    public init(
        client: IPCClient = IPCClient(),
        daemonManager: DaemonManager = DaemonManager()
    ) {
        self.client = client
        self.daemonManager = daemonManager
    }

    public var menuBarIconName: String {
        if isScanningActive {
            return "bolt.shield.fill"
        }
        guard isDaemonConnected, let status = daemonStatus, status.running else {
            return "exclamationmark.shield.fill"
        }
        let hasEngineWarning = status.engines.contains { $0.state == .unavailable || $0.state == .degraded }
        if status.incompleteScanCount > 0 || hasEngineWarning {
            return "exclamationmark.shield.fill"
        }
        return "checkmark.shield.fill"
    }

    public var menuBarStatusTitle: String {
        if isScanningActive {
            return "Scanning"
        }
        guard isDaemonConnected, let status = daemonStatus, status.running else {
            return "Daemon Offline"
        }
        if status.incompleteScanCount > 0 {
            return "\(status.incompleteScanCount) Incomplete"
        }
        return "Protected"
    }

    public func start() {
        guard pollingTask == nil && eventTask == nil else { return }
        requestNotificationAuthorizationIfBundled()

        pollingTask = Task { [weak self] in
            guard let self else { return }
            await self.refreshAll()
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(5))
                if Task.isCancelled { break }
                await self.refreshStatusAndListsLight()
            }
        }

        eventTask = Task { [weak self] in
            guard let self else { return }
            while !Task.isCancelled {
                if !self.daemonManager.isSocketAvailable() {
                    try? await Task.sleep(for: .seconds(2))
                    continue
                }
                do {
                    let stream = self.client.subscribeEvents()
                    for try await event in stream {
                        if Task.isCancelled { break }
                        self.handleIncomingEvent(event)
                    }
                } catch {
                    if Task.isCancelled { break }
                }
                try? await Task.sleep(for: .seconds(3))
            }
        }
    }

    public func stop() {
        pollingTask?.cancel()
        pollingTask = nil
        eventTask?.cancel()
        eventTask = nil
    }

    public func clearBannerMessages() {
        lastError = nil
        statusMessage = nil
    }

    // MARK: - Polling & Event Handling

    public func refreshStatusAndListsLight() async {
        isSocketPresent = daemonManager.isSocketAvailable()
        guard isSocketPresent else {
            isDaemonConnected = false
            daemonStatus = nil
            return
        }

        do {
            let status = try await client.getStatus()
            daemonStatus = status
            engines = status.engines
            isDaemonConnected = true
        } catch {
            isDaemonConnected = false
        }
    }

    public func refreshAll() async {
        isSocketPresent = daemonManager.isSocketAvailable()
        guard isSocketPresent else {
            isDaemonConnected = false
            daemonStatus = nil
            return
        }

        do {
            async let statusReq = client.getStatus()
            async let accountsReq = client.listAccounts()
            async let logsReq = client.listScanLogs(verdictFilter: nil, limit: 200)
            async let incompleteReq = client.listIncompleteScans(includeResolved: false)
            async let allowBlockReq = client.listAllowBlock()
            async let scannerReq = client.getScannerConfig()

            let (status, fetchedAccounts, fetchedLogs, fetchedIncomplete, fetchedLists, fetchedScanner) = try await (
                statusReq,
                accountsReq,
                logsReq,
                incompleteReq,
                allowBlockReq,
                scannerReq
            )

            daemonStatus = status
            engines = status.engines
            accounts = fetchedAccounts
            scanLogs = fetchedLogs
            incompleteScans = fetchedIncomplete
            allowBlockEntries = fetchedLists
            scannerConfig = fetchedScanner
            isDaemonConnected = true
            lastError = nil
        } catch {
            isDaemonConnected = false
            lastError = error.localizedDescription
        }
    }

    private func handleIncomingEvent(_ event: IpcEvent) {
        recentEvents.insert(event, at: 0)
        if recentEvents.count > 50 {
            recentEvents.removeLast(recentEvents.count - 50)
        }

        switch event {
        case .threatDetected(let accountId, let folder, let verdict, let fromAddr, let subjectSummary, let routedTo, let totalScore):
            postNotification(
                identifier: "threat-\(UUID().uuidString)",
                title: "macmailgate: \(verdict.label) Detected",
                body: "From: \(fromAddr)\nSubject: \(subjectSummary)\nRouted to \(routedTo) (score \(String(format: "%.1f", totalScore)), \(accountId)/\(folder))"
            )
            Task { await refreshAll() }

        case .scanIncomplete(let accountId, let folder, let uid, let fromAddr, let subjectSummary, let skippedEngines, let errorReason):
            let enginesText = skippedEngines.isEmpty ? "scanner engine" : skippedEngines.joined(separator: ", ")
            postNotification(
                identifier: "incomplete-\(accountId)-\(uid)",
                title: "macmailgate: Scan Incomplete",
                body: "Skipped \(enginesText) for \(fromAddr) (\(subjectSummary)) in \(folder): \(errorReason)"
            )
            Task { await refreshAll() }

        case .rescanResolved:
            Task { await refreshAll() }

        case .engineHealthChanged(let updatedEngines):
            engines = updatedEngines
            if var status = daemonStatus {
                status.engines = updatedEngines
                daemonStatus = status
            }
        }
    }

    // MARK: - Daemon Lifecycle Actions

    public func startOrRestartDaemon() async {
        await runBusyAction("Starting macmailgated...") {
            try await self.daemonManager.startOrRestartDaemon()
            try? await Task.sleep(for: .milliseconds(500))
            await self.refreshAll()
            self.statusMessage = "macmailgated started."
        }
    }

    public func stopDaemon() async {
        await runBusyAction("Stopping macmailgated...") {
            try await self.daemonManager.stopDaemon()
            self.isDaemonConnected = false
            self.daemonStatus = nil
            self.isSocketPresent = self.daemonManager.isSocketAvailable()
            self.statusMessage = "macmailgated stopped."
        }
    }

    // MARK: - Accounts & Onboarding

    public func saveAccount(
        _ account: AccountConfig,
        localPassword: String?,
        upstreamPassword: String?
    ) async -> Bool {
        var saved = false
        await runBusyAction("Saving account...") {
            _ = try await self.client.upsertAccount(
                account,
                localPassword: localPassword?.isEmpty == true ? nil : localPassword,
                upstreamPassword: upstreamPassword?.isEmpty == true ? nil : upstreamPassword
            )
            self.accounts = try await self.client.listAccounts()
            await self.refreshStatusAndListsLight()
            self.statusMessage = "Saved account \(account.displayName.isEmpty ? account.id : account.displayName)."
            saved = true
        }
        return saved
    }

    public func deleteAccount(id: String) async {
        await runBusyAction("Removing account...") {
            _ = try await self.client.deleteAccount(id: id)
            self.accounts = try await self.client.listAccounts()
            await self.refreshStatusAndListsLight()
            self.statusMessage = "Removed account."
        }
    }

    public func startOAuthFlow(accountId: String, authKind: AuthKind, clientIdOverride: String?) async {
        await runBusyAction("Completing OAuth2 sign-in...") {
            let expires = try await self.client.startOAuthFlow(
                accountId: accountId,
                authKind: authKind,
                clientIdOverride: clientIdOverride?.isEmpty == true ? nil : clientIdOverride
            )
            if let expires {
                self.statusMessage = "OAuth2 authorized (expires \(expires.formatted(date: .abbreviated, time: .shortened)))."
            } else {
                self.statusMessage = "OAuth2 authorized."
            }
        }
    }

    public func fetchMobileConfig(accountId: String) async -> (filename: String, xmlContent: String)? {
        var result: (String, String)?
        await runBusyAction("Generating .mobileconfig...") {
            result = try await self.client.generateMobileConfig(accountId: accountId)
        }
        return result
    }

    public func trustLocalCa() async {
        await runBusyAction("Trusting local CA in Keychain...") {
            let trusted = try await self.client.trustLocalCa()
            await self.refreshStatusAndListsLight()
            self.statusMessage = trusted
                ? "Local CA trusted in Keychain."
                : "Local CA trust was not completed."
        }
    }

    public func exportCaCert() async -> (pemContent: String, path: String)? {
        var result: (String, String)?
        await runBusyAction("Exporting CA certificate...") {
            result = try await self.client.exportCaCert()
        }
        return result
    }

    // MARK: - Scans & Quarantine

    public func loadScanLogs(verdictFilter: Verdict?, limit: Int? = 200) async {
        do {
            scanLogs = try await client.listScanLogs(verdictFilter: verdictFilter, limit: limit)
            lastError = nil
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func loadIncompleteScans(includeResolved: Bool = false) async {
        do {
            incompleteScans = try await client.listIncompleteScans(includeResolved: includeResolved)
            lastError = nil
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func rescanIncomplete(id: Int64? = nil) async {
        isScanningActive = true
        defer { isScanningActive = false }
        await runBusyAction(id == nil ? "Rescanning all incomplete messages..." : "Rescanning message...") {
            let summary = try await self.client.rescanIncomplete(id: id)
            await self.refreshAll()
            self.statusMessage = "Rescan finished: \(summary.attempted) attempted, \(summary.resolved) resolved, \(summary.movedCount) moved."
        }
    }

    public func triggerRetroScan(accountId: String, folder: String = "INBOX", limit: Int? = 50) async {
        isScanningActive = true
        defer { isScanningActive = false }
        await runBusyAction("Running retro-scan on \(folder)...") {
            let summary = try await self.client.triggerRetroScan(accountId: accountId, folder: folder, limit: limit)
            await self.refreshAll()
            self.statusMessage = "Retro-scan complete: \(summary.scanned) scanned, \(summary.movedCount) moved, \(summary.incompleteCount) incomplete."
        }
    }

    public func releaseQuarantinedMessage(
        accountId: String,
        quarantineUid: UInt32,
        uidvalidity: UInt32? = nil
    ) async {
        await runBusyAction("Releasing message to INBOX...") {
            _ = try await self.client.releaseQuarantinedMessage(
                accountId: accountId,
                quarantineUid: quarantineUid,
                uidvalidity: uidvalidity
            )
            await self.refreshAll()
            self.statusMessage = "Released message UID \(quarantineUid) back to INBOX."
        }
    }

    // MARK: - Rules, Allow/Block Lists, Scanner Config

    public func addAllowBlock(entryKind: ListEntryKind, scope: ListScope, value: String) async {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        await runBusyAction("Adding \(entryKind.rawValue)list rule...") {
            _ = try await self.client.addAllowBlock(entryKind: entryKind, scope: scope, value: trimmed)
            self.allowBlockEntries = try await self.client.listAllowBlock()
            self.statusMessage = "Added \(trimmed) to \(entryKind.rawValue)list."
        }
    }

    public func removeAllowBlock(id: Int64) async {
        await runBusyAction("Removing rule...") {
            _ = try await self.client.removeAllowBlock(id: id)
            self.allowBlockEntries = try await self.client.listAllowBlock()
            self.statusMessage = "Removed list entry."
        }
    }

    public func reloadYaraRules() async {
        await runBusyAction("Reloading YARA rules...") {
            let count = try await self.client.reloadYaraRules()
            await self.refreshStatusAndListsLight()
            self.statusMessage = "Reloaded \(count) YARA rule(s)."
        }
    }

    public func updateScannerConfig(
        _ config: ScannerConfig,
        virustotalApiKey: String?,
        safeBrowsingApiKey: String?
    ) async {
        await runBusyAction("Saving scanner configuration...") {
            let updated = try await self.client.updateScannerConfig(
                config,
                virustotalApiKey: virustotalApiKey?.isEmpty == true ? nil : virustotalApiKey,
                safeBrowsingApiKey: safeBrowsingApiKey?.isEmpty == true ? nil : safeBrowsingApiKey
            )
            self.scannerConfig = updated
            await self.refreshStatusAndListsLight()
            self.statusMessage = "Scanner settings saved."
        }
    }

    // MARK: - Helpers

    private func runBusyAction(_ label: String, _ work: () async throws -> Void) async {
        isBusy = true
        activeActionLabel = label
        lastError = nil
        defer {
            isBusy = false
            activeActionLabel = nil
        }
        do {
            try await work()
        } catch {
            lastError = error.localizedDescription
        }
    }

    private func requestNotificationAuthorizationIfBundled() {
        guard !hasRequestedNotificationAuth, Bundle.main.bundleIdentifier != nil else {
            return
        }
        hasRequestedNotificationAuth = true
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) { _, _ in }
    }

    private func postNotification(identifier: String, title: String, body: String) {
        guard Bundle.main.bundleIdentifier != nil else { return }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default

        let request = UNNotificationRequest(identifier: identifier, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request) { _ in }
    }
}

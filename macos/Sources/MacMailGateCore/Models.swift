import Foundation

// MARK: - JSON Coding Helpers

public enum IpcJSON {
    private static let lock = NSLock()

    private static func makeFractionalFormatter() -> ISO8601DateFormatter {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter
    }

    private static func makeStandardFormatter() -> ISO8601DateFormatter {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return formatter
    }

    /// Parses RFC 3339 / ISO-8601 timestamps produced by `chrono::DateTime<Utc>`,
    /// including nanosecond fractional seconds (truncated safely to milliseconds for Foundation).
    public static func parseISO8601Date(_ string: String) -> Date? {
        lock.lock()
        defer { lock.unlock() }

        let fractional = makeFractionalFormatter()
        if let date = fractional.date(from: string) {
            return date
        }

        // Normalize >3 fractional digits (e.g. chrono nanoseconds `.123456789Z`) to 3 digits.
        if let dotIndex = string.firstIndex(of: ".") {
            let afterDot = string.index(after: dotIndex)
            if let tzIndex = string[afterDot...].firstIndex(where: { $0 == "Z" || $0 == "z" || $0 == "+" || $0 == "-" }) {
                let fracPart = string[afterDot..<tzIndex]
                if fracPart.count > 3 {
                    let prefix = string[..<afterDot]
                    let threeDigits = fracPart.prefix(3)
                    let suffix = string[tzIndex...]
                    let normalized = "\(prefix)\(threeDigits)\(suffix)"
                    if let date = fractional.date(from: normalized) {
                        return date
                    }
                }
            }
        }

        let standard = makeStandardFormatter()
        return standard.date(from: string)
    }

    public static func formatISO8601Date(_ date: Date) -> String {
        lock.lock()
        defer { lock.unlock() }
        return makeFractionalFormatter().string(from: date)
    }

    public static func makeEncoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .custom { date, encoder in
            var container = encoder.singleValueContainer()
            try container.encode(formatISO8601Date(date))
        }
        return encoder
    }

    public static func makeDecoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            let str = try container.decode(String.self)
            guard let date = parseISO8601Date(str) else {
                throw DecodingError.dataCorruptedError(
                    in: container,
                    debugDescription: "Invalid ISO-8601 date string: \(str)"
                )
            }
            return date
        }
        return decoder
    }
}

// MARK: - Core Scanner & Account Models (macmailgate-core)

public enum Verdict: String, Codable, CaseIterable, Hashable, Sendable {
    case clean
    case spam
    case phishing
    case malware

    public var label: String {
        rawValue.uppercased()
    }
}

public enum ScanStatus: String, Codable, CaseIterable, Hashable, Sendable {
    case complete
    case incomplete
}

public enum FindingCategory: String, Codable, CaseIterable, Hashable, Sendable {
    case auth
    case phishing
    case spam
    case bayesian
    case attachment
    case archive
    case yara
    case clamAv = "clam_av"
    case threatIntel = "threat_intel"
    case policy
}

public struct Finding: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String { "\(engine):\(ruleId):\(attachmentName ?? ""):\(description)" }

    public var engine: String
    public var ruleId: String
    public var category: FindingCategory
    public var score: Double
    public var description: String
    public var attachmentName: String?

    public init(
        engine: String,
        ruleId: String,
        category: FindingCategory,
        score: Double,
        description: String,
        attachmentName: String? = nil
    ) {
        self.engine = engine
        self.ruleId = ruleId
        self.category = category
        self.score = score
        self.description = description
        self.attachmentName = attachmentName
    }

    enum CodingKeys: String, CodingKey {
        case engine
        case ruleId = "rule_id"
        case category
        case score
        case description
        case attachmentName = "attachment_name"
    }
}

public struct AttachmentMeta: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String { "\(filename):\(sha256)" }

    public var filename: String
    public var contentType: String
    public var sizeBytes: UInt64
    public var sha256: String
    public var extensionMismatch: Bool
    public var hasMacros: Bool
    public var archiveEntries: Int?

    public init(
        filename: String,
        contentType: String,
        sizeBytes: UInt64,
        sha256: String,
        extensionMismatch: Bool,
        hasMacros: Bool,
        archiveEntries: Int? = nil
    ) {
        self.filename = filename
        self.contentType = contentType
        self.sizeBytes = sizeBytes
        self.sha256 = sha256
        self.extensionMismatch = extensionMismatch
        self.hasMacros = hasMacros
        self.archiveEntries = archiveEntries
    }

    enum CodingKeys: String, CodingKey {
        case filename
        case contentType = "content_type"
        case sizeBytes = "size_bytes"
        case sha256
        case extensionMismatch = "extension_mismatch"
        case hasMacros = "has_macros"
        case archiveEntries = "archive_entries"
    }
}

public struct ScanReport: Codable, Equatable, Sendable {
    public var messageId: String?
    public var contentSha256: String
    public var fromAddr: String
    public var subjectSummary: String
    public var verdict: Verdict
    public var status: ScanStatus
    public var totalScore: Double
    public var findings: [Finding]
    public var attachments: [AttachmentMeta]
    public var skippedEngines: [String]
    public var errorReason: String?
    public var scannedAt: Date

    public init(
        messageId: String?,
        contentSha256: String,
        fromAddr: String,
        subjectSummary: String,
        verdict: Verdict,
        status: ScanStatus,
        totalScore: Double,
        findings: [Finding],
        attachments: [AttachmentMeta],
        skippedEngines: [String],
        errorReason: String?,
        scannedAt: Date
    ) {
        self.messageId = messageId
        self.contentSha256 = contentSha256
        self.fromAddr = fromAddr
        self.subjectSummary = subjectSummary
        self.verdict = verdict
        self.status = status
        self.totalScore = totalScore
        self.findings = findings
        self.attachments = attachments
        self.skippedEngines = skippedEngines
        self.errorReason = errorReason
        self.scannedAt = scannedAt
    }

    enum CodingKeys: String, CodingKey {
        case messageId = "message_id"
        case contentSha256 = "content_sha256"
        case fromAddr = "from_addr"
        case subjectSummary = "subject_summary"
        case verdict
        case status
        case totalScore = "total_score"
        case findings
        case attachments
        case skippedEngines = "skipped_engines"
        case errorReason = "error_reason"
        case scannedAt = "scanned_at"
    }
}

public struct ScanLogRecord: Codable, Equatable, Sendable, Identifiable {
    public var id: Int64
    public var accountId: String
    public var folder: String
    public var uid: UInt32
    public var uidvalidity: UInt32
    public var messageId: String?
    public var contentSha256: String
    public var fromAddr: String
    public var subjectSummary: String
    public var verdict: Verdict
    public var status: ScanStatus
    public var totalScore: Double
    public var findings: [Finding]
    public var attachments: [AttachmentMeta]
    public var routedTo: String?
    public var createdAt: Date

    public init(
        id: Int64,
        accountId: String,
        folder: String,
        uid: UInt32,
        uidvalidity: UInt32,
        messageId: String?,
        contentSha256: String,
        fromAddr: String,
        subjectSummary: String,
        verdict: Verdict,
        status: ScanStatus,
        totalScore: Double,
        findings: [Finding],
        attachments: [AttachmentMeta],
        routedTo: String?,
        createdAt: Date
    ) {
        self.id = id
        self.accountId = accountId
        self.folder = folder
        self.uid = uid
        self.uidvalidity = uidvalidity
        self.messageId = messageId
        self.contentSha256 = contentSha256
        self.fromAddr = fromAddr
        self.subjectSummary = subjectSummary
        self.verdict = verdict
        self.status = status
        self.totalScore = totalScore
        self.findings = findings
        self.attachments = attachments
        self.routedTo = routedTo
        self.createdAt = createdAt
    }

    enum CodingKeys: String, CodingKey {
        case id
        case accountId = "account_id"
        case folder
        case uid
        case uidvalidity
        case messageId = "message_id"
        case contentSha256 = "content_sha256"
        case fromAddr = "from_addr"
        case subjectSummary = "subject_summary"
        case verdict
        case status
        case totalScore = "total_score"
        case findings
        case attachments
        case routedTo = "routed_to"
        case createdAt = "created_at"
    }
}

public struct IncompleteScanRecord: Codable, Equatable, Sendable, Identifiable {
    public var id: Int64
    public var accountId: String
    public var folder: String
    public var uid: UInt32
    public var uidvalidity: UInt32
    public var messageId: String?
    public var skippedEngines: [String]
    public var errorReason: String
    public var retryCount: UInt32
    public var lastAttemptAt: Date
    public var resolved: Bool

    public init(
        id: Int64,
        accountId: String,
        folder: String,
        uid: UInt32,
        uidvalidity: UInt32,
        messageId: String?,
        skippedEngines: [String],
        errorReason: String,
        retryCount: UInt32,
        lastAttemptAt: Date,
        resolved: Bool
    ) {
        self.id = id
        self.accountId = accountId
        self.folder = folder
        self.uid = uid
        self.uidvalidity = uidvalidity
        self.messageId = messageId
        self.skippedEngines = skippedEngines
        self.errorReason = errorReason
        self.retryCount = retryCount
        self.lastAttemptAt = lastAttemptAt
        self.resolved = resolved
    }

    enum CodingKeys: String, CodingKey {
        case id
        case accountId = "account_id"
        case folder
        case uid
        case uidvalidity
        case messageId = "message_id"
        case skippedEngines = "skipped_engines"
        case errorReason = "error_reason"
        case retryCount = "retry_count"
        case lastAttemptAt = "last_attempt_at"
        case resolved
    }
}

public enum ListEntryKind: String, Codable, CaseIterable, Hashable, Sendable {
    case allow
    case block
}

public enum ListScope: String, Codable, CaseIterable, Hashable, Sendable {
    case sender
    case domain
}

public struct AllowBlockEntry: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: Int64
    public var entryKind: ListEntryKind
    public var scope: ListScope
    public var value: String
    public var createdAt: Date

    public init(
        id: Int64,
        entryKind: ListEntryKind,
        scope: ListScope,
        value: String,
        createdAt: Date
    ) {
        self.id = id
        self.entryKind = entryKind
        self.scope = scope
        self.value = value
        self.createdAt = createdAt
    }

    enum CodingKeys: String, CodingKey {
        case id
        case entryKind = "entry_kind"
        case scope
        case value
        case createdAt = "created_at"
    }
}

public struct FolderWatermark: Codable, Equatable, Sendable {
    public var accountId: String
    public var folder: String
    public var uidvalidity: UInt32
    public var lastScannedUid: UInt32
    public var initializedAt: Date

    public init(
        accountId: String,
        folder: String,
        uidvalidity: UInt32,
        lastScannedUid: UInt32,
        initializedAt: Date
    ) {
        self.accountId = accountId
        self.folder = folder
        self.uidvalidity = uidvalidity
        self.lastScannedUid = lastScannedUid
        self.initializedAt = initializedAt
    }

    enum CodingKeys: String, CodingKey {
        case accountId = "account_id"
        case folder
        case uidvalidity
        case lastScannedUid = "last_scanned_uid"
        case initializedAt = "initialized_at"
    }
}

public enum EngineState: String, Codable, CaseIterable, Hashable, Sendable {
    case ready
    case disabled
    case unavailable
    case degraded
}

public struct EngineHealth: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String { name }

    public var name: String
    public var state: EngineState
    public var detail: String

    public init(name: String, state: EngineState, detail: String) {
        self.name = name
        self.state = state
        self.detail = detail
    }
}

public struct DaemonStatus: Codable, Equatable, Sendable {
    public var running: Bool
    public var version: String
    public var imapsBind: String
    public var starttlsBind: String?
    public var accountCount: Int
    public var incompleteScanCount: Int
    public var totalScanned: UInt64
    public var totalQuarantined: UInt64
    public var totalSpam: UInt64
    public var caTrusted: Bool
    public var engines: [EngineHealth]

    public init(
        running: Bool,
        version: String,
        imapsBind: String,
        starttlsBind: String?,
        accountCount: Int,
        incompleteScanCount: Int,
        totalScanned: UInt64,
        totalQuarantined: UInt64,
        totalSpam: UInt64,
        caTrusted: Bool,
        engines: [EngineHealth]
    ) {
        self.running = running
        self.version = version
        self.imapsBind = imapsBind
        self.starttlsBind = starttlsBind
        self.accountCount = accountCount
        self.incompleteScanCount = incompleteScanCount
        self.totalScanned = totalScanned
        self.totalQuarantined = totalQuarantined
        self.totalSpam = totalSpam
        self.caTrusted = caTrusted
        self.engines = engines
    }

    enum CodingKeys: String, CodingKey {
        case running
        case version
        case imapsBind = "imaps_bind"
        case starttlsBind = "starttls_bind"
        case accountCount = "account_count"
        case incompleteScanCount = "incomplete_scan_count"
        case totalScanned = "total_scanned"
        case totalQuarantined = "total_quarantined"
        case totalSpam = "total_spam"
        case caTrusted = "ca_trusted"
        case engines
    }
}

// MARK: - Configuration Models (macmailgate-core/config.rs)

/// Matches serde `#[serde(rename_all = "snake_case")]` on Rust `AuthKind`.
public enum AuthKind: String, Codable, CaseIterable, Hashable, Sendable {
    case password
    case oauth2Gmail = "o_auth2_gmail"
    case oauth2Microsoft365 = "o_auth2_microsoft365"

    public var displayName: String {
        switch self {
        case .password:
            return "Password / App Password"
        case .oauth2Gmail:
            return "OAuth2 (Gmail)"
        case .oauth2Microsoft365:
            return "OAuth2 (Microsoft 365)"
        }
    }
}

public enum SensitivityPreset: String, Codable, CaseIterable, Hashable, Sendable {
    case relaxed
    case balanced
    case strict

    public var defaultThresholds: (spam: Double, phish: Double, malware: Double) {
        switch self {
        case .relaxed:
            return (7.5, 9.0, 10.0)
        case .balanced:
            return (5.0, 7.0, 9.0)
        case .strict:
            return (3.5, 5.5, 8.0)
        }
    }

    public var displayName: String {
        rawValue.capitalized
    }
}

public struct AccountConfig: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String
    public var displayName: String
    public var localUsername: String
    public var upstreamHost: String
    public var upstreamPort: UInt16
    public var upstreamUsername: String
    public var authKind: AuthKind
    public var oauthClientIdOverride: String?
    public var monitoredFolders: [String]
    public var junkFolder: String
    public var quarantineFolder: String
    public var enabled: Bool

    public init(
        id: String = UUID().uuidString.lowercased(),
        displayName: String = "",
        localUsername: String = "",
        upstreamHost: String = "",
        upstreamPort: UInt16 = 993,
        upstreamUsername: String = "",
        authKind: AuthKind = .password,
        oauthClientIdOverride: String? = nil,
        monitoredFolders: [String] = ["INBOX"],
        junkFolder: String = "Junk",
        quarantineFolder: String = "Quarantine",
        enabled: Bool = true
    ) {
        self.id = id
        self.displayName = displayName
        self.localUsername = localUsername
        self.upstreamHost = upstreamHost
        self.upstreamPort = upstreamPort
        self.upstreamUsername = upstreamUsername
        self.authKind = authKind
        self.oauthClientIdOverride = oauthClientIdOverride
        self.monitoredFolders = monitoredFolders
        self.junkFolder = junkFolder
        self.quarantineFolder = quarantineFolder
        self.enabled = enabled
    }

    enum CodingKeys: String, CodingKey {
        case id
        case displayName = "display_name"
        case localUsername = "local_username"
        case upstreamHost = "upstream_host"
        case upstreamPort = "upstream_port"
        case upstreamUsername = "upstream_username"
        case authKind = "auth_kind"
        case oauthClientIdOverride = "oauth_client_id_override"
        case monitoredFolders = "monitored_folders"
        case junkFolder = "junk_folder"
        case quarantineFolder = "quarantine_folder"
        case enabled
    }
}

public struct ThreatIntelConfig: Codable, Equatable, Hashable, Sendable {
    public var enabled: Bool
    public var dnsblEnabled: Bool
    public var urlhausEnabled: Bool
    public var malwarebazaarEnabled: Bool
    public var openphishEnabled: Bool
    public var virustotalEnabled: Bool
    public var safeBrowsingEnabled: Bool

    public init(
        enabled: Bool = false,
        dnsblEnabled: Bool = false,
        urlhausEnabled: Bool = false,
        malwarebazaarEnabled: Bool = false,
        openphishEnabled: Bool = false,
        virustotalEnabled: Bool = false,
        safeBrowsingEnabled: Bool = false
    ) {
        self.enabled = enabled
        self.dnsblEnabled = dnsblEnabled
        self.urlhausEnabled = urlhausEnabled
        self.malwarebazaarEnabled = malwarebazaarEnabled
        self.openphishEnabled = openphishEnabled
        self.virustotalEnabled = virustotalEnabled
        self.safeBrowsingEnabled = safeBrowsingEnabled
    }

    enum CodingKeys: String, CodingKey {
        case enabled
        case dnsblEnabled = "dnsbl_enabled"
        case urlhausEnabled = "urlhaus_enabled"
        case malwarebazaarEnabled = "malwarebazaar_enabled"
        case openphishEnabled = "openphish_enabled"
        case virustotalEnabled = "virustotal_enabled"
        case safeBrowsingEnabled = "safe_browsing_enabled"
    }
}

public struct ScannerConfig: Codable, Equatable, Hashable, Sendable {
    public var sensitivity: SensitivityPreset
    public var spamThreshold: Double
    public var phishThreshold: Double
    public var malwareThreshold: Double
    public var yaraCustomDir: String?
    public var clamdEnabled: Bool
    public var clamdSocketOverride: String?
    public var threatIntel: ThreatIntelConfig

    public init(
        sensitivity: SensitivityPreset = .balanced,
        spamThreshold: Double = 5.0,
        phishThreshold: Double = 7.0,
        malwareThreshold: Double = 9.0,
        yaraCustomDir: String? = nil,
        clamdEnabled: Bool = true,
        clamdSocketOverride: String? = nil,
        threatIntel: ThreatIntelConfig = ThreatIntelConfig()
    ) {
        self.sensitivity = sensitivity
        self.spamThreshold = spamThreshold
        self.phishThreshold = phishThreshold
        self.malwareThreshold = malwareThreshold
        self.yaraCustomDir = yaraCustomDir
        self.clamdEnabled = clamdEnabled
        self.clamdSocketOverride = clamdSocketOverride
        self.threatIntel = threatIntel
    }

    enum CodingKeys: String, CodingKey {
        case sensitivity
        case spamThreshold = "spam_threshold"
        case phishThreshold = "phish_threshold"
        case malwareThreshold = "malware_threshold"
        case yaraCustomDir = "yara_custom_dir"
        case clamdEnabled = "clamd_enabled"
        case clamdSocketOverride = "clamd_socket_override"
        case threatIntel = "threat_intel"
    }
}

// MARK: - IPC Protocol Models (macmailgate-ipc/protocol.rs)

public struct IpcEnvelope: Codable, Equatable, Sendable {
    public var id: String
    public var request: IpcRequest

    public init(id: String = UUID().uuidString.lowercased(), request: IpcRequest) {
        self.id = id
        self.request = request
    }
}

public struct IpcReply: Codable, Equatable, Sendable {
    public var id: String
    public var ok: Bool
    public var response: IpcResponse?
    public var error: String?

    public init(id: String, ok: Bool, response: IpcResponse? = nil, error: String? = nil) {
        self.id = id
        self.ok = ok
        self.response = response
        self.error = error
    }
}

public enum IpcRequest: Codable, Equatable, Sendable {
    case getStatus
    case listAccounts
    case upsertAccount(account: AccountConfig, localPassword: String?, upstreamPassword: String?)
    case deleteAccount(accountId: String)
    case startOAuthFlow(accountId: String, authKind: AuthKind, clientIdOverride: String?)
    case generateMobileConfig(accountId: String)
    case exportCaCert
    case trustLocalCa
    case listScanLogs(verdictFilter: Verdict?, limit: Int?)
    case listIncompleteScans(includeResolved: Bool)
    case rescanIncomplete(incompleteId: Int64?)
    case triggerRetroScan(accountId: String, folder: String, limit: Int?)
    case releaseQuarantinedMessage(accountId: String, quarantineUid: UInt32, uidvalidity: UInt32?)
    case listAllowBlock
    case addAllowBlock(entryKind: ListEntryKind, scope: ListScope, value: String)
    case removeAllowBlock(id: Int64)
    case getEngineHealth
    case reloadYaraRules
    case getScannerConfig
    case updateScannerConfig(scanner: ScannerConfig, virustotalApiKey: String?, safeBrowsingApiKey: String?)
    case trainMessage(rawBase64: String, isSpam: Bool)
    case subscribeEvents

    private enum EnvelopeKeys: String, CodingKey {
        case type
        case payload
    }

    private enum Tag: String, Codable {
        case getStatus = "get_status"
        case listAccounts = "list_accounts"
        case upsertAccount = "upsert_account"
        case deleteAccount = "delete_account"
        case startOAuthFlow = "start_o_auth_flow"
        case generateMobileConfig = "generate_mobile_config"
        case exportCaCert = "export_ca_cert"
        case trustLocalCa = "trust_local_ca"
        case listScanLogs = "list_scan_logs"
        case listIncompleteScans = "list_incomplete_scans"
        case rescanIncomplete = "rescan_incomplete"
        case triggerRetroScan = "trigger_retro_scan"
        case releaseQuarantinedMessage = "release_quarantined_message"
        case listAllowBlock = "list_allow_block"
        case addAllowBlock = "add_allow_block"
        case removeAllowBlock = "remove_allow_block"
        case getEngineHealth = "get_engine_health"
        case reloadYaraRules = "reload_yara_rules"
        case getScannerConfig = "get_scanner_config"
        case updateScannerConfig = "update_scanner_config"
        case trainMessage = "train_message"
        case subscribeEvents = "subscribe_events"
    }

    private struct UpsertAccountPayload: Codable {
        var account: AccountConfig
        var localPassword: String?
        var upstreamPassword: String?

        enum CodingKeys: String, CodingKey {
            case account
            case localPassword = "local_password"
            case upstreamPassword = "upstream_password"
        }
    }

    private struct AccountIdPayload: Codable {
        var accountId: String

        enum CodingKeys: String, CodingKey {
            case accountId = "account_id"
        }
    }

    private struct StartOAuthPayload: Codable {
        var accountId: String
        var authKind: AuthKind
        var clientIdOverride: String?

        enum CodingKeys: String, CodingKey {
            case accountId = "account_id"
            case authKind = "auth_kind"
            case clientIdOverride = "client_id_override"
        }
    }

    private struct ListScanLogsPayload: Codable {
        var verdictFilter: Verdict?
        var limit: Int?

        enum CodingKeys: String, CodingKey {
            case verdictFilter = "verdict_filter"
            case limit
        }
    }

    private struct ListIncompletePayload: Codable {
        var includeResolved: Bool

        enum CodingKeys: String, CodingKey {
            case includeResolved = "include_resolved"
        }
    }

    private struct RescanIncompletePayload: Codable {
        var incompleteId: Int64?

        enum CodingKeys: String, CodingKey {
            case incompleteId = "incomplete_id"
        }
    }

    private struct TriggerRetroScanPayload: Codable {
        var accountId: String
        var folder: String
        var limit: Int?

        enum CodingKeys: String, CodingKey {
            case accountId = "account_id"
            case folder
            case limit
        }
    }

    private struct ReleaseQuarantinedPayload: Codable {
        var accountId: String
        var quarantineUid: UInt32
        var uidvalidity: UInt32?

        enum CodingKeys: String, CodingKey {
            case accountId = "account_id"
            case quarantineUid = "quarantine_uid"
            case uidvalidity
        }
    }

    private struct AddAllowBlockPayload: Codable {
        var entryKind: ListEntryKind
        var scope: ListScope
        var value: String

        enum CodingKeys: String, CodingKey {
            case entryKind = "entry_kind"
            case scope
            case value
        }
    }

    private struct IdPayload: Codable {
        var id: Int64
    }

    private struct UpdateScannerConfigPayload: Codable {
        var scanner: ScannerConfig
        var virustotalApiKey: String?
        var safeBrowsingApiKey: String?

        enum CodingKeys: String, CodingKey {
            case scanner
            case virustotalApiKey = "virustotal_api_key"
            case safeBrowsingApiKey = "safe_browsing_api_key"
        }
    }

    private struct TrainMessagePayload: Codable {
        var rawBase64: String
        var isSpam: Bool

        enum CodingKeys: String, CodingKey {
            case rawBase64 = "raw_base64"
            case isSpam = "is_spam"
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: EnvelopeKeys.self)
        let tag = try container.decode(Tag.self, forKey: .type)
        switch tag {
        case .getStatus:
            self = .getStatus
        case .listAccounts:
            self = .listAccounts
        case .upsertAccount:
            let p = try container.decode(UpsertAccountPayload.self, forKey: .payload)
            self = .upsertAccount(account: p.account, localPassword: p.localPassword, upstreamPassword: p.upstreamPassword)
        case .deleteAccount:
            let p = try container.decode(AccountIdPayload.self, forKey: .payload)
            self = .deleteAccount(accountId: p.accountId)
        case .startOAuthFlow:
            let p = try container.decode(StartOAuthPayload.self, forKey: .payload)
            self = .startOAuthFlow(accountId: p.accountId, authKind: p.authKind, clientIdOverride: p.clientIdOverride)
        case .generateMobileConfig:
            let p = try container.decode(AccountIdPayload.self, forKey: .payload)
            self = .generateMobileConfig(accountId: p.accountId)
        case .exportCaCert:
            self = .exportCaCert
        case .trustLocalCa:
            self = .trustLocalCa
        case .listScanLogs:
            let p = try container.decode(ListScanLogsPayload.self, forKey: .payload)
            self = .listScanLogs(verdictFilter: p.verdictFilter, limit: p.limit)
        case .listIncompleteScans:
            let p = try container.decode(ListIncompletePayload.self, forKey: .payload)
            self = .listIncompleteScans(includeResolved: p.includeResolved)
        case .rescanIncomplete:
            let p = try container.decode(RescanIncompletePayload.self, forKey: .payload)
            self = .rescanIncomplete(incompleteId: p.incompleteId)
        case .triggerRetroScan:
            let p = try container.decode(TriggerRetroScanPayload.self, forKey: .payload)
            self = .triggerRetroScan(accountId: p.accountId, folder: p.folder, limit: p.limit)
        case .releaseQuarantinedMessage:
            let p = try container.decode(ReleaseQuarantinedPayload.self, forKey: .payload)
            self = .releaseQuarantinedMessage(accountId: p.accountId, quarantineUid: p.quarantineUid, uidvalidity: p.uidvalidity)
        case .listAllowBlock:
            self = .listAllowBlock
        case .addAllowBlock:
            let p = try container.decode(AddAllowBlockPayload.self, forKey: .payload)
            self = .addAllowBlock(entryKind: p.entryKind, scope: p.scope, value: p.value)
        case .removeAllowBlock:
            let p = try container.decode(IdPayload.self, forKey: .payload)
            self = .removeAllowBlock(id: p.id)
        case .getEngineHealth:
            self = .getEngineHealth
        case .reloadYaraRules:
            self = .reloadYaraRules
        case .getScannerConfig:
            self = .getScannerConfig
        case .updateScannerConfig:
            let p = try container.decode(UpdateScannerConfigPayload.self, forKey: .payload)
            self = .updateScannerConfig(scanner: p.scanner, virustotalApiKey: p.virustotalApiKey, safeBrowsingApiKey: p.safeBrowsingApiKey)
        case .trainMessage:
            let p = try container.decode(TrainMessagePayload.self, forKey: .payload)
            self = .trainMessage(rawBase64: p.rawBase64, isSpam: p.isSpam)
        case .subscribeEvents:
            self = .subscribeEvents
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: EnvelopeKeys.self)
        switch self {
        case .getStatus:
            try container.encode(Tag.getStatus, forKey: .type)
        case .listAccounts:
            try container.encode(Tag.listAccounts, forKey: .type)
        case .upsertAccount(let account, let localPassword, let upstreamPassword):
            try container.encode(Tag.upsertAccount, forKey: .type)
            try container.encode(
                UpsertAccountPayload(account: account, localPassword: localPassword, upstreamPassword: upstreamPassword),
                forKey: .payload
            )
        case .deleteAccount(let accountId):
            try container.encode(Tag.deleteAccount, forKey: .type)
            try container.encode(AccountIdPayload(accountId: accountId), forKey: .payload)
        case .startOAuthFlow(let accountId, let authKind, let clientIdOverride):
            try container.encode(Tag.startOAuthFlow, forKey: .type)
            try container.encode(
                StartOAuthPayload(accountId: accountId, authKind: authKind, clientIdOverride: clientIdOverride),
                forKey: .payload
            )
        case .generateMobileConfig(let accountId):
            try container.encode(Tag.generateMobileConfig, forKey: .type)
            try container.encode(AccountIdPayload(accountId: accountId), forKey: .payload)
        case .exportCaCert:
            try container.encode(Tag.exportCaCert, forKey: .type)
        case .trustLocalCa:
            try container.encode(Tag.trustLocalCa, forKey: .type)
        case .listScanLogs(let verdictFilter, let limit):
            try container.encode(Tag.listScanLogs, forKey: .type)
            try container.encode(ListScanLogsPayload(verdictFilter: verdictFilter, limit: limit), forKey: .payload)
        case .listIncompleteScans(let includeResolved):
            try container.encode(Tag.listIncompleteScans, forKey: .type)
            try container.encode(ListIncompletePayload(includeResolved: includeResolved), forKey: .payload)
        case .rescanIncomplete(let incompleteId):
            try container.encode(Tag.rescanIncomplete, forKey: .type)
            try container.encode(RescanIncompletePayload(incompleteId: incompleteId), forKey: .payload)
        case .triggerRetroScan(let accountId, let folder, let limit):
            try container.encode(Tag.triggerRetroScan, forKey: .type)
            try container.encode(
                TriggerRetroScanPayload(accountId: accountId, folder: folder, limit: limit),
                forKey: .payload
            )
        case .releaseQuarantinedMessage(let accountId, let quarantineUid, let uidvalidity):
            try container.encode(Tag.releaseQuarantinedMessage, forKey: .type)
            try container.encode(
                ReleaseQuarantinedPayload(accountId: accountId, quarantineUid: quarantineUid, uidvalidity: uidvalidity),
                forKey: .payload
            )
        case .listAllowBlock:
            try container.encode(Tag.listAllowBlock, forKey: .type)
        case .addAllowBlock(let entryKind, let scope, let value):
            try container.encode(Tag.addAllowBlock, forKey: .type)
            try container.encode(AddAllowBlockPayload(entryKind: entryKind, scope: scope, value: value), forKey: .payload)
        case .removeAllowBlock(let id):
            try container.encode(Tag.removeAllowBlock, forKey: .type)
            try container.encode(IdPayload(id: id), forKey: .payload)
        case .getEngineHealth:
            try container.encode(Tag.getEngineHealth, forKey: .type)
        case .reloadYaraRules:
            try container.encode(Tag.reloadYaraRules, forKey: .type)
        case .getScannerConfig:
            try container.encode(Tag.getScannerConfig, forKey: .type)
        case .updateScannerConfig(let scanner, let virustotalApiKey, let safeBrowsingApiKey):
            try container.encode(Tag.updateScannerConfig, forKey: .type)
            try container.encode(
                UpdateScannerConfigPayload(
                    scanner: scanner,
                    virustotalApiKey: virustotalApiKey,
                    safeBrowsingApiKey: safeBrowsingApiKey
                ),
                forKey: .payload
            )
        case .trainMessage(let rawBase64, let isSpam):
            try container.encode(Tag.trainMessage, forKey: .type)
            try container.encode(TrainMessagePayload(rawBase64: rawBase64, isSpam: isSpam), forKey: .payload)
        case .subscribeEvents:
            try container.encode(Tag.subscribeEvents, forKey: .type)
        }
    }
}

public enum IpcResponse: Codable, Equatable, Sendable {
    case status(DaemonStatus)
    case accounts([AccountConfig])
    case accountSaved(accountId: String)
    case accountDeleted(accountId: String)
    case oAuthCompleted(accountId: String, expiresAt: Date?)
    case mobileConfig(filename: String, xmlContent: String)
    case caCert(pemContent: String, path: String)
    case caTrusted(trusted: Bool)
    case scanLogs([ScanLogRecord])
    case incompleteScans([IncompleteScanRecord])
    case rescanSummary(attempted: Int, resolved: Int, movedCount: Int)
    case retroScanSummary(scanned: Int, movedCount: Int, incompleteCount: Int)
    case messageReleased(accountId: String, quarantineUid: UInt32)
    case allowBlockList([AllowBlockEntry])
    case allowBlockAdded(AllowBlockEntry)
    case allowBlockRemoved(id: Int64)
    case engineHealth([EngineHealth])
    case yaraReloaded(ruleCount: Int)
    case scannerConfig(ScannerConfig)
    case trained(isSpam: Bool, tokens: Int)
    case subscribed

    private enum EnvelopeKeys: String, CodingKey {
        case type
        case payload
    }

    private enum Tag: String, Codable {
        case status
        case accounts
        case accountSaved = "account_saved"
        case accountDeleted = "account_deleted"
        case oAuthCompleted = "o_auth_completed"
        case mobileConfig = "mobile_config"
        case caCert = "ca_cert"
        case caTrusted = "ca_trusted"
        case scanLogs = "scan_logs"
        case incompleteScans = "incomplete_scans"
        case rescanSummary = "rescan_summary"
        case retroScanSummary = "retro_scan_summary"
        case messageReleased = "message_released"
        case allowBlockList = "allow_block_list"
        case allowBlockAdded = "allow_block_added"
        case allowBlockRemoved = "allow_block_removed"
        case engineHealth = "engine_health"
        case yaraReloaded = "yara_reloaded"
        case scannerConfig = "scanner_config"
        case trained
        case subscribed
    }

    private struct AccountIdPayload: Codable {
        var accountId: String
        enum CodingKeys: String, CodingKey {
            case accountId = "account_id"
        }
    }

    private struct OAuthCompletedPayload: Codable {
        var accountId: String
        var expiresAt: Date?
        enum CodingKeys: String, CodingKey {
            case accountId = "account_id"
            case expiresAt = "expires_at"
        }
    }

    private struct MobileConfigPayload: Codable {
        var filename: String
        var xmlContent: String
        enum CodingKeys: String, CodingKey {
            case filename
            case xmlContent = "xml_content"
        }
    }

    private struct CaCertPayload: Codable {
        var pemContent: String
        var path: String
        enum CodingKeys: String, CodingKey {
            case pemContent = "pem_content"
            case path
        }
    }

    private struct CaTrustedPayload: Codable {
        var trusted: Bool
    }

    private struct RescanSummaryPayload: Codable {
        var attempted: Int
        var resolved: Int
        var movedCount: Int
        enum CodingKeys: String, CodingKey {
            case attempted
            case resolved
            case movedCount = "moved_count"
        }
    }

    private struct RetroScanSummaryPayload: Codable {
        var scanned: Int
        var movedCount: Int
        var incompleteCount: Int
        enum CodingKeys: String, CodingKey {
            case scanned
            case movedCount = "moved_count"
            case incompleteCount = "incomplete_count"
        }
    }

    private struct MessageReleasedPayload: Codable {
        var accountId: String
        var quarantineUid: UInt32
        enum CodingKeys: String, CodingKey {
            case accountId = "account_id"
            case quarantineUid = "quarantine_uid"
        }
    }

    private struct IdPayload: Codable {
        var id: Int64
    }

    private struct YaraReloadedPayload: Codable {
        var ruleCount: Int
        enum CodingKeys: String, CodingKey {
            case ruleCount = "rule_count"
        }
    }

    private struct TrainedPayload: Codable {
        var isSpam: Bool
        var tokens: Int
        enum CodingKeys: String, CodingKey {
            case isSpam = "is_spam"
            case tokens
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: EnvelopeKeys.self)
        let tag = try container.decode(Tag.self, forKey: .type)
        switch tag {
        case .status:
            self = .status(try container.decode(DaemonStatus.self, forKey: .payload))
        case .accounts:
            self = .accounts(try container.decode([AccountConfig].self, forKey: .payload))
        case .accountSaved:
            let p = try container.decode(AccountIdPayload.self, forKey: .payload)
            self = .accountSaved(accountId: p.accountId)
        case .accountDeleted:
            let p = try container.decode(AccountIdPayload.self, forKey: .payload)
            self = .accountDeleted(accountId: p.accountId)
        case .oAuthCompleted:
            let p = try container.decode(OAuthCompletedPayload.self, forKey: .payload)
            self = .oAuthCompleted(accountId: p.accountId, expiresAt: p.expiresAt)
        case .mobileConfig:
            let p = try container.decode(MobileConfigPayload.self, forKey: .payload)
            self = .mobileConfig(filename: p.filename, xmlContent: p.xmlContent)
        case .caCert:
            let p = try container.decode(CaCertPayload.self, forKey: .payload)
            self = .caCert(pemContent: p.pemContent, path: p.path)
        case .caTrusted:
            let p = try container.decode(CaTrustedPayload.self, forKey: .payload)
            self = .caTrusted(trusted: p.trusted)
        case .scanLogs:
            self = .scanLogs(try container.decode([ScanLogRecord].self, forKey: .payload))
        case .incompleteScans:
            self = .incompleteScans(try container.decode([IncompleteScanRecord].self, forKey: .payload))
        case .rescanSummary:
            let p = try container.decode(RescanSummaryPayload.self, forKey: .payload)
            self = .rescanSummary(attempted: p.attempted, resolved: p.resolved, movedCount: p.movedCount)
        case .retroScanSummary:
            let p = try container.decode(RetroScanSummaryPayload.self, forKey: .payload)
            self = .retroScanSummary(scanned: p.scanned, movedCount: p.movedCount, incompleteCount: p.incompleteCount)
        case .messageReleased:
            let p = try container.decode(MessageReleasedPayload.self, forKey: .payload)
            self = .messageReleased(accountId: p.accountId, quarantineUid: p.quarantineUid)
        case .allowBlockList:
            self = .allowBlockList(try container.decode([AllowBlockEntry].self, forKey: .payload))
        case .allowBlockAdded:
            self = .allowBlockAdded(try container.decode(AllowBlockEntry.self, forKey: .payload))
        case .allowBlockRemoved:
            let p = try container.decode(IdPayload.self, forKey: .payload)
            self = .allowBlockRemoved(id: p.id)
        case .engineHealth:
            self = .engineHealth(try container.decode([EngineHealth].self, forKey: .payload))
        case .yaraReloaded:
            let p = try container.decode(YaraReloadedPayload.self, forKey: .payload)
            self = .yaraReloaded(ruleCount: p.ruleCount)
        case .scannerConfig:
            self = .scannerConfig(try container.decode(ScannerConfig.self, forKey: .payload))
        case .trained:
            let p = try container.decode(TrainedPayload.self, forKey: .payload)
            self = .trained(isSpam: p.isSpam, tokens: p.tokens)
        case .subscribed:
            self = .subscribed
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: EnvelopeKeys.self)
        switch self {
        case .status(let status):
            try container.encode(Tag.status, forKey: .type)
            try container.encode(status, forKey: .payload)
        case .accounts(let accounts):
            try container.encode(Tag.accounts, forKey: .type)
            try container.encode(accounts, forKey: .payload)
        case .accountSaved(let accountId):
            try container.encode(Tag.accountSaved, forKey: .type)
            try container.encode(AccountIdPayload(accountId: accountId), forKey: .payload)
        case .accountDeleted(let accountId):
            try container.encode(Tag.accountDeleted, forKey: .type)
            try container.encode(AccountIdPayload(accountId: accountId), forKey: .payload)
        case .oAuthCompleted(let accountId, let expiresAt):
            try container.encode(Tag.oAuthCompleted, forKey: .type)
            try container.encode(OAuthCompletedPayload(accountId: accountId, expiresAt: expiresAt), forKey: .payload)
        case .mobileConfig(let filename, let xmlContent):
            try container.encode(Tag.mobileConfig, forKey: .type)
            try container.encode(MobileConfigPayload(filename: filename, xmlContent: xmlContent), forKey: .payload)
        case .caCert(let pemContent, let path):
            try container.encode(Tag.caCert, forKey: .type)
            try container.encode(CaCertPayload(pemContent: pemContent, path: path), forKey: .payload)
        case .caTrusted(let trusted):
            try container.encode(Tag.caTrusted, forKey: .type)
            try container.encode(CaTrustedPayload(trusted: trusted), forKey: .payload)
        case .scanLogs(let logs):
            try container.encode(Tag.scanLogs, forKey: .type)
            try container.encode(logs, forKey: .payload)
        case .incompleteScans(let records):
            try container.encode(Tag.incompleteScans, forKey: .type)
            try container.encode(records, forKey: .payload)
        case .rescanSummary(let attempted, let resolved, let movedCount):
            try container.encode(Tag.rescanSummary, forKey: .type)
            try container.encode(
                RescanSummaryPayload(attempted: attempted, resolved: resolved, movedCount: movedCount),
                forKey: .payload
            )
        case .retroScanSummary(let scanned, let movedCount, let incompleteCount):
            try container.encode(Tag.retroScanSummary, forKey: .type)
            try container.encode(
                RetroScanSummaryPayload(scanned: scanned, movedCount: movedCount, incompleteCount: incompleteCount),
                forKey: .payload
            )
        case .messageReleased(let accountId, let quarantineUid):
            try container.encode(Tag.messageReleased, forKey: .type)
            try container.encode(
                MessageReleasedPayload(accountId: accountId, quarantineUid: quarantineUid),
                forKey: .payload
            )
        case .allowBlockList(let entries):
            try container.encode(Tag.allowBlockList, forKey: .type)
            try container.encode(entries, forKey: .payload)
        case .allowBlockAdded(let entry):
            try container.encode(Tag.allowBlockAdded, forKey: .type)
            try container.encode(entry, forKey: .payload)
        case .allowBlockRemoved(let id):
            try container.encode(Tag.allowBlockRemoved, forKey: .type)
            try container.encode(IdPayload(id: id), forKey: .payload)
        case .engineHealth(let engines):
            try container.encode(Tag.engineHealth, forKey: .type)
            try container.encode(engines, forKey: .payload)
        case .yaraReloaded(let ruleCount):
            try container.encode(Tag.yaraReloaded, forKey: .type)
            try container.encode(YaraReloadedPayload(ruleCount: ruleCount), forKey: .payload)
        case .scannerConfig(let config):
            try container.encode(Tag.scannerConfig, forKey: .type)
            try container.encode(config, forKey: .payload)
        case .trained(let isSpam, let tokens):
            try container.encode(Tag.trained, forKey: .type)
            try container.encode(TrainedPayload(isSpam: isSpam, tokens: tokens), forKey: .payload)
        case .subscribed:
            try container.encode(Tag.subscribed, forKey: .type)
        }
    }
}

public enum IpcEvent: Codable, Equatable, Sendable {
    case threatDetected(
        accountId: String,
        folder: String,
        verdict: Verdict,
        fromAddr: String,
        subjectSummary: String,
        routedTo: String,
        totalScore: Double
    )
    case scanIncomplete(
        accountId: String,
        folder: String,
        uid: UInt32,
        fromAddr: String,
        subjectSummary: String,
        skippedEngines: [String],
        errorReason: String
    )
    case rescanResolved(
        incompleteId: Int64,
        verdict: Verdict,
        routedTo: String?
    )
    case engineHealthChanged(engines: [EngineHealth])

    private enum EnvelopeKeys: String, CodingKey {
        case type
        case payload
    }

    private enum Tag: String, Codable {
        case threatDetected = "threat_detected"
        case scanIncomplete = "scan_incomplete"
        case rescanResolved = "rescan_resolved"
        case engineHealthChanged = "engine_health_changed"
    }

    private struct ThreatDetectedPayload: Codable {
        var accountId: String
        var folder: String
        var verdict: Verdict
        var fromAddr: String
        var subjectSummary: String
        var routedTo: String
        var totalScore: Double

        enum CodingKeys: String, CodingKey {
            case accountId = "account_id"
            case folder
            case verdict
            case fromAddr = "from_addr"
            case subjectSummary = "subject_summary"
            case routedTo = "routed_to"
            case totalScore = "total_score"
        }
    }

    private struct ScanIncompletePayload: Codable {
        var accountId: String
        var folder: String
        var uid: UInt32
        var fromAddr: String
        var subjectSummary: String
        var skippedEngines: [String]
        var errorReason: String

        enum CodingKeys: String, CodingKey {
            case accountId = "account_id"
            case folder
            case uid
            case fromAddr = "from_addr"
            case subjectSummary = "subject_summary"
            case skippedEngines = "skipped_engines"
            case errorReason = "error_reason"
        }
    }

    private struct RescanResolvedPayload: Codable {
        var incompleteId: Int64
        var verdict: Verdict
        var routedTo: String?

        enum CodingKeys: String, CodingKey {
            case incompleteId = "incomplete_id"
            case verdict
            case routedTo = "routed_to"
        }
    }

    private struct EngineHealthChangedPayload: Codable {
        var engines: [EngineHealth]
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: EnvelopeKeys.self)
        let tag = try container.decode(Tag.self, forKey: .type)
        switch tag {
        case .threatDetected:
            let p = try container.decode(ThreatDetectedPayload.self, forKey: .payload)
            self = .threatDetected(
                accountId: p.accountId,
                folder: p.folder,
                verdict: p.verdict,
                fromAddr: p.fromAddr,
                subjectSummary: p.subjectSummary,
                routedTo: p.routedTo,
                totalScore: p.totalScore
            )
        case .scanIncomplete:
            let p = try container.decode(ScanIncompletePayload.self, forKey: .payload)
            self = .scanIncomplete(
                accountId: p.accountId,
                folder: p.folder,
                uid: p.uid,
                fromAddr: p.fromAddr,
                subjectSummary: p.subjectSummary,
                skippedEngines: p.skippedEngines,
                errorReason: p.errorReason
            )
        case .rescanResolved:
            let p = try container.decode(RescanResolvedPayload.self, forKey: .payload)
            self = .rescanResolved(incompleteId: p.incompleteId, verdict: p.verdict, routedTo: p.routedTo)
        case .engineHealthChanged:
            let p = try container.decode(EngineHealthChangedPayload.self, forKey: .payload)
            self = .engineHealthChanged(engines: p.engines)
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: EnvelopeKeys.self)
        switch self {
        case .threatDetected(let accountId, let folder, let verdict, let fromAddr, let subjectSummary, let routedTo, let totalScore):
            try container.encode(Tag.threatDetected, forKey: .type)
            try container.encode(
                ThreatDetectedPayload(
                    accountId: accountId,
                    folder: folder,
                    verdict: verdict,
                    fromAddr: fromAddr,
                    subjectSummary: subjectSummary,
                    routedTo: routedTo,
                    totalScore: totalScore
                ),
                forKey: .payload
            )
        case .scanIncomplete(let accountId, let folder, let uid, let fromAddr, let subjectSummary, let skippedEngines, let errorReason):
            try container.encode(Tag.scanIncomplete, forKey: .type)
            try container.encode(
                ScanIncompletePayload(
                    accountId: accountId,
                    folder: folder,
                    uid: uid,
                    fromAddr: fromAddr,
                    subjectSummary: subjectSummary,
                    skippedEngines: skippedEngines,
                    errorReason: errorReason
                ),
                forKey: .payload
            )
        case .rescanResolved(let incompleteId, let verdict, let routedTo):
            try container.encode(Tag.rescanResolved, forKey: .type)
            try container.encode(
                RescanResolvedPayload(incompleteId: incompleteId, verdict: verdict, routedTo: routedTo),
                forKey: .payload
            )
        case .engineHealthChanged(let engines):
            try container.encode(Tag.engineHealthChanged, forKey: .type)
            try container.encode(EngineHealthChangedPayload(engines: engines), forKey: .payload)
        }
    }
}

import Darwin
import Foundation

public enum DaemonManagerError: Error, LocalizedError, Equatable, Sendable {
    case daemonBinaryNotFound([String])
    case launchctlFailed(command: String, exitCode: Int32, stderr: String)
    case plistSerializationFailed(String)

    public var errorDescription: String? {
        switch self {
        case .daemonBinaryNotFound(let searched):
            return "Could not locate macmailgated binary. Searched: \(searched.joined(separator: ", "))"
        case .launchctlFailed(let command, let exitCode, let stderr):
            let detail = stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            return "launchctl \(command) failed (exit \(exitCode))\(detail.isEmpty ? "" : ": \(detail)")"
        case .plistSerializationFailed(let detail):
            return "Failed to serialize LaunchAgent plist: \(detail)"
        }
    }
}

public protocol ProcessExecuting: Sendable {
    func run(executableURL: URL, arguments: [String]) async throws -> (exitCode: Int32, stdout: String, stderr: String)
}

public struct SystemProcessExecutor: ProcessExecuting {
    public init() {}

    public func run(
        executableURL: URL,
        arguments: [String]
    ) async throws -> (exitCode: Int32, stdout: String, stderr: String) {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let process = Process()
                process.executableURL = executableURL
                process.arguments = arguments

                let outPipe = Pipe()
                let errPipe = Pipe()
                process.standardOutput = outPipe
                process.standardError = errPipe

                do {
                    try process.run()
                    process.waitUntilExit()
                    let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
                    let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                    let stdout = String(data: outData, encoding: .utf8) ?? ""
                    let stderr = String(data: errData, encoding: .utf8) ?? ""
                    continuation.resume(returning: (process.terminationStatus, stdout, stderr))
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }
}

public final class DaemonManager: Sendable {
    public static let launchAgentLabel = "com.macmailgate.daemon"

    public static var defaultLaunchAgentPlistURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/LaunchAgents/\(launchAgentLabel).plist")
    }

    public static var defaultLogDirectoryURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Logs/macmailgate")
    }

    public let plistURL: URL
    public let logDirectoryURL: URL
    public let socketURL: URL
    public let daemonBinaryPathOverride: String?
    private let executor: any ProcessExecuting

    public init(
        plistURL: URL = DaemonManager.defaultLaunchAgentPlistURL,
        logDirectoryURL: URL = DaemonManager.defaultLogDirectoryURL,
        socketURL: URL = UnixSocketIPCTransport.defaultSocketURL,
        daemonBinaryPathOverride: String? = nil,
        executor: any ProcessExecuting = SystemProcessExecutor()
    ) {
        self.plistURL = plistURL
        self.logDirectoryURL = logDirectoryURL
        self.socketURL = socketURL
        self.daemonBinaryPathOverride = daemonBinaryPathOverride
        self.executor = executor
    }

    public static func guiDomainTarget(uid: uid_t = getuid()) -> String {
        "gui/\(uid)"
    }

    public static func serviceTarget(uid: uid_t = getuid()) -> String {
        "\(guiDomainTarget(uid: uid))/\(launchAgentLabel)"
    }

    public func candidateDaemonPaths() -> [String] {
        var candidates: [String] = []
        if let daemonBinaryPathOverride {
            candidates.append(daemonBinaryPathOverride)
        }
        let bundleURL = Bundle.main.bundleURL
        candidates.append(bundleURL.appendingPathComponent("Contents/MacOS/macmailgated").path)
        candidates.append(bundleURL.appendingPathComponent("Contents/Resources/macmailgated").path)
        if let execDir = Bundle.main.executableURL?.deletingLastPathComponent() {
            candidates.append(execDir.appendingPathComponent("macmailgated").path)
        }
        candidates.append("/opt/homebrew/bin/macmailgated")
        candidates.append("/usr/local/bin/macmailgated")
        return candidates
    }

    public func resolveDaemonBinaryPath() throws -> String {
        let fm = FileManager.default
        let candidates = candidateDaemonPaths()
        for path in candidates where fm.isExecutableFile(atPath: path) {
            return path
        }
        throw DaemonManagerError.daemonBinaryNotFound(candidates)
    }

    public func generateLaunchAgentPlist(
        daemonPath: String,
        environment: [String: String] = ["RUST_LOG": "info"]
    ) throws -> Data {
        let stdoutPath = logDirectoryURL.appendingPathComponent("macmailgated.stdout.log").path
        let stderrPath = logDirectoryURL.appendingPathComponent("macmailgated.stderr.log").path

        var dict: [String: Any] = [
            "Label": Self.launchAgentLabel,
            "ProgramArguments": [daemonPath],
            "RunAtLoad": true,
            "KeepAlive": ["SuccessfulExit": false],
            "ProcessType": "Background",
            "StandardOutPath": stdoutPath,
            "StandardErrorPath": stderrPath
        ]
        if !environment.isEmpty {
            dict["EnvironmentVariables"] = environment
        }

        do {
            return try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
        } catch {
            throw DaemonManagerError.plistSerializationFailed(error.localizedDescription)
        }
    }

    public func installLaunchAgent(
        daemonPath: String? = nil,
        environment: [String: String] = ["RUST_LOG": "info"]
    ) throws {
        let resolvedBinary = try daemonPath ?? resolveDaemonBinaryPath()
        let fm = FileManager.default
        try fm.createDirectory(at: plistURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try fm.createDirectory(at: logDirectoryURL, withIntermediateDirectories: true)

        let plistData = try generateLaunchAgentPlist(daemonPath: resolvedBinary, environment: environment)
        try plistData.write(to: plistURL, options: .atomic)
        try fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: plistURL.path)
    }

    public func bootstrap() async throws {
        let args = ["bootstrap", Self.guiDomainTarget(), plistURL.path]
        let result = try await executor.run(executableURL: URL(fileURLWithPath: "/bin/launchctl"), arguments: args)
        guard result.exitCode == 0 else {
            throw DaemonManagerError.launchctlFailed(command: "bootstrap", exitCode: result.exitCode, stderr: result.stderr)
        }
    }

    public func bootout(ignoreIfNotLoaded: Bool = true) async throws {
        let args = ["bootout", Self.serviceTarget()]
        let result = try await executor.run(executableURL: URL(fileURLWithPath: "/bin/launchctl"), arguments: args)
        if result.exitCode != 0 && !ignoreIfNotLoaded {
            throw DaemonManagerError.launchctlFailed(command: "bootout", exitCode: result.exitCode, stderr: result.stderr)
        }
    }

    public func kickstart(killExisting: Bool = true) async throws {
        var args = ["kickstart"]
        if killExisting {
            args.append("-k")
        }
        args.append(Self.serviceTarget())
        let result = try await executor.run(executableURL: URL(fileURLWithPath: "/bin/launchctl"), arguments: args)
        guard result.exitCode == 0 else {
            throw DaemonManagerError.launchctlFailed(command: "kickstart", exitCode: result.exitCode, stderr: result.stderr)
        }
    }

    /// Installs or refreshes the LaunchAgent plist, bootstraps if needed, and kickstarts `macmailgated`.
    public func startOrRestartDaemon(daemonPath: String? = nil) async throws {
        try installLaunchAgent(daemonPath: daemonPath)
        do {
            try await kickstart(killExisting: true)
        } catch {
            // If not yet bootstrapped in launchd, bootout any stale state and bootstrap fresh.
            try? await bootout(ignoreIfNotLoaded: true)
            try await bootstrap()
            try? await kickstart(killExisting: false)
        }
    }

    public func stopDaemon() async throws {
        try await bootout(ignoreIfNotLoaded: true)
    }

    /// Checks whether the Unix domain socket exists and is a socket file.
    public func isSocketAvailable() -> Bool {
        let target = UnixSocketIPCTransport.resolveSocketURL(preferred: socketURL)
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: target.path),
              let fileType = attrs[.type] as? FileAttributeType else {
            return false
        }
        return fileType == .typeSocket
    }
}

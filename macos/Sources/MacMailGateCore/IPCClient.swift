import Darwin
import Foundation

// MARK: - Errors

public enum IPCClientError: Error, LocalizedError, Equatable, Sendable {
    case socketPathTooLong(String)
    case connectionFailed(String)
    case ioError(String)
    case unexpectedEOF
    case daemonError(String)
    case unexpectedResponse(expected: String, actual: String)
    case encodingFailed(String)
    case decodingFailed(String)

    public var errorDescription: String? {
        switch self {
        case .socketPathTooLong(let path):
            return "Unix socket path exceeds sun_path limit: \(path)"
        case .connectionFailed(let detail):
            return "Failed to connect to macmailgated socket: \(detail)"
        case .ioError(let detail):
            return "IPC socket I/O error: \(detail)"
        case .unexpectedEOF:
            return "macmailgated closed the IPC connection unexpectedly"
        case .daemonError(let message):
            return message
        case .unexpectedResponse(let expected, let actual):
            return "Unexpected IPC response (expected \(expected), got \(actual))"
        case .encodingFailed(let detail):
            return "Failed to encode IPC payload: \(detail)"
        case .decodingFailed(let detail):
            return "Failed to decode IPC payload: \(detail)"
        }
    }
}

// MARK: - Transport Protocol & Mock

public protocol IPCTransport: Sendable {
    func send(_ envelope: IpcEnvelope) async throws -> IpcReply
    func subscribeEvents(envelope: IpcEnvelope) -> AsyncThrowingStream<IpcEvent, Error>
}

public final class MockIPCTransport: IPCTransport, @unchecked Sendable {
    public typealias ReplyHandler = @Sendable (IpcEnvelope) throws -> IpcReply
    public typealias EventStreamHandler = @Sendable (IpcEnvelope) -> AsyncThrowingStream<IpcEvent, Error>

    private let lock = NSLock()
    private var _sentEnvelopes: [IpcEnvelope] = []
    private var _replyHandler: ReplyHandler?
    private var _eventStreamHandler: EventStreamHandler?
    private var _queuedEvents: [IpcEvent] = []

    public init(
        replyHandler: ReplyHandler? = nil,
        eventStreamHandler: EventStreamHandler? = nil
    ) {
        self._replyHandler = replyHandler
        self._eventStreamHandler = eventStreamHandler
    }

    public var sentEnvelopes: [IpcEnvelope] {
        lock.lock()
        defer { lock.unlock() }
        return _sentEnvelopes
    }

    public func setReplyHandler(_ handler: @escaping ReplyHandler) {
        lock.lock()
        defer { lock.unlock() }
        _replyHandler = handler
    }

    public func setQueuedEvents(_ events: [IpcEvent]) {
        lock.lock()
        defer { lock.unlock() }
        _queuedEvents = events
    }

    public func send(_ envelope: IpcEnvelope) async throws -> IpcReply {
        let handler = recordEnvelopeAndGetHandler(envelope)
        if let handler {
            return try handler(envelope)
        }
        return IpcReply(id: envelope.id, ok: false, response: nil, error: "No mock reply handler configured")
    }

    private func recordEnvelopeAndGetHandler(_ envelope: IpcEnvelope) -> ReplyHandler? {
        lock.lock()
        defer { lock.unlock() }
        _sentEnvelopes.append(envelope)
        return _replyHandler
    }

    public func subscribeEvents(envelope: IpcEnvelope) -> AsyncThrowingStream<IpcEvent, Error> {
        let handler: EventStreamHandler?
        let events: [IpcEvent]
        lock.lock()
        _sentEnvelopes.append(envelope)
        handler = _eventStreamHandler
        events = _queuedEvents
        lock.unlock()

        if let handler {
            return handler(envelope)
        }

        return AsyncThrowingStream { continuation in
            for event in events {
                continuation.yield(event)
            }
            continuation.finish()
        }
    }
}

// MARK: - Unix Domain Socket Transport

public final class UnixSocketIPCTransport: IPCTransport, @unchecked Sendable {
    public static var defaultSocketURL: URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
        return appSupport.appendingPathComponent("macmailgate/macmailgated.sock")
    }

    public static var fallbackProjectDirsSocketURL: URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
        return appSupport.appendingPathComponent("com.macmailgate.macmailgate/macmailgated.sock")
    }

    /// Returns the preferred socket URL, falling back to `ProjectDirs` path if the primary path does not exist.
    public static func resolveSocketURL(preferred: URL = defaultSocketURL) -> URL {
        let fm = FileManager.default
        if fm.fileExists(atPath: preferred.path) {
            return preferred
        }
        let fallback = fallbackProjectDirsSocketURL
        if fm.fileExists(atPath: fallback.path) {
            return fallback
        }
        return preferred
    }

    public let socketURL: URL
    public let requestTimeoutSeconds: TimeInterval
    private let ioQueue = DispatchQueue(label: "com.macmailgate.ipc.socket", attributes: .concurrent)

    public init(socketURL: URL = UnixSocketIPCTransport.defaultSocketURL, requestTimeoutSeconds: TimeInterval = 30) {
        self.socketURL = socketURL
        self.requestTimeoutSeconds = requestTimeoutSeconds
    }

    public func send(_ envelope: IpcEnvelope) async throws -> IpcReply {
        let targetURL = Self.resolveSocketURL(preferred: socketURL)
        let encoder = IpcJSON.makeEncoder()
        let lineData: Data
        do {
            var encoded = try encoder.encode(envelope)
            encoded.append(0x0A)
            lineData = encoded
        } catch {
            throw IPCClientError.encodingFailed(error.localizedDescription)
        }

        let timeout = requestTimeoutSeconds
        return try await withCheckedThrowingContinuation { continuation in
            ioQueue.async {
                do {
                    let fd = try Self.connectSocket(at: targetURL.path, timeoutSeconds: timeout)
                    defer { Darwin.close(fd) }

                    try Self.writeAll(fd: fd, data: lineData)
                    let replyLine = try Self.readLine(fd: fd)

                    let decoder = IpcJSON.makeDecoder()
                    let reply: IpcReply
                    do {
                        reply = try decoder.decode(IpcReply.self, from: replyLine)
                    } catch {
                        throw IPCClientError.decodingFailed(error.localizedDescription)
                    }
                    continuation.resume(returning: reply)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    public func subscribeEvents(envelope: IpcEnvelope) -> AsyncThrowingStream<IpcEvent, Error> {
        let targetURL = Self.resolveSocketURL(preferred: socketURL)
        let timeout = requestTimeoutSeconds

        return AsyncThrowingStream { continuation in
            let state = StreamSocketState()

            continuation.onTermination = { @Sendable _ in
                state.close()
            }

            ioQueue.async {
                do {
                    let encoder = IpcJSON.makeEncoder()
                    var encoded = try encoder.encode(envelope)
                    encoded.append(0x0A)

                    let fd = try Self.connectSocket(at: targetURL.path, timeoutSeconds: nil)
                    state.setFD(fd)

                    try Self.writeAll(fd: fd, data: encoded)
                    let initialLine = try Self.readLine(fd: fd, timeoutSeconds: timeout, isCancelled: { state.isClosed })
                    let decoder = IpcJSON.makeDecoder()
                    let reply = try decoder.decode(IpcReply.self, from: initialLine)
                    guard reply.ok else {
                        throw IPCClientError.daemonError(reply.error ?? "Subscription rejected")
                    }

                    var buffer = Data()
                    var chunk = [UInt8](repeating: 0, count: 4096)

                    while !state.isClosed {
                        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                        let pollResult = Darwin.poll(&pfd, 1, 250)
                        if state.isClosed {
                            break
                        }
                        if pollResult < 0 {
                            if errno == EINTR {
                                continue
                            }
                            throw IPCClientError.ioError(String(cString: strerror(errno)))
                        }
                        if pollResult == 0 {
                            continue
                        }
                        if (pfd.revents & Int16(POLLERR | POLLNVAL)) != 0 {
                            throw IPCClientError.ioError("Socket error while listening for events")
                        }

                        let bytesRead = Darwin.read(fd, &chunk, chunk.count)
                        if bytesRead < 0 {
                            if errno == EINTR {
                                continue
                            }
                            throw IPCClientError.ioError(String(cString: strerror(errno)))
                        }
                        if bytesRead == 0 {
                            break
                        }

                        buffer.append(contentsOf: chunk[0..<bytesRead])

                        while let newlineIndex = buffer.firstIndex(of: 0x0A) {
                            let line = Data(buffer[..<newlineIndex])
                            buffer.removeSubrange(...newlineIndex)
                            if line.isEmpty {
                                continue
                            }
                            let event = try decoder.decode(IpcEvent.self, from: line)
                            continuation.yield(event)
                        }
                    }

                    state.close()
                    continuation.finish()
                } catch {
                    state.close()
                    if state.wasExternallyClosed {
                        continuation.finish()
                    } else {
                        continuation.finish(throwing: error)
                    }
                }
            }
        }
    }

    // MARK: POSIX Socket Helpers

    private final class StreamSocketState: @unchecked Sendable {
        private let lock = NSLock()
        private var fd: Int32 = -1
        private var closed = false

        var isClosed: Bool {
            lock.lock()
            defer { lock.unlock() }
            return closed
        }

        var wasExternallyClosed: Bool {
            isClosed
        }

        func setFD(_ newFD: Int32) {
            lock.lock()
            defer { lock.unlock() }
            if closed {
                Darwin.close(newFD)
            } else {
                fd = newFD
            }
        }

        func close() {
            lock.lock()
            let currentFD = fd
            fd = -1
            closed = true
            lock.unlock()

            if currentFD >= 0 {
                Darwin.shutdown(currentFD, SHUT_RDWR)
                Darwin.close(currentFD)
            }
        }
    }

    private static func connectSocket(at path: String, timeoutSeconds: TimeInterval?) throws -> Int32 {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw IPCClientError.connectionFailed(String(cString: strerror(errno)))
        }

        var noSigPipe: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        if let timeoutSeconds {
            var tv = timeval(
                tv_sec: Int(timeoutSeconds),
                tv_usec: __darwin_suseconds_t((timeoutSeconds - floor(timeoutSeconds)) * 1_000_000)
            )
            _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(path.utf8CString)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count <= maxLen else {
            Darwin.close(fd)
            throw IPCClientError.socketPathTooLong(path)
        }

        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: maxLen) { dst in
                for i in 0..<pathBytes.count {
                    dst[i] = pathBytes[i]
                }
            }
        }

        let addrLen = socklen_t(MemoryLayout<sa_family_t>.size + pathBytes.count)
        let connectResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                Darwin.connect(fd, saPtr, addrLen)
            }
        }

        guard connectResult == 0 else {
            let msg = String(cString: strerror(errno))
            Darwin.close(fd)
            throw IPCClientError.connectionFailed("\(msg) (\(path))")
        }

        return fd
    }

    private static func writeAll(fd: Int32, data: Data) throws {
        try data.withUnsafeBytes { rawBuffer in
            guard let basePtr = rawBuffer.baseAddress else { return }
            var totalWritten = 0
            while totalWritten < rawBuffer.count {
                let ptr = basePtr.advanced(by: totalWritten)
                let written = Darwin.write(fd, ptr, rawBuffer.count - totalWritten)
                if written < 0 {
                    if errno == EINTR {
                        continue
                    }
                    throw IPCClientError.ioError(String(cString: strerror(errno)))
                }
                totalWritten += written
            }
        }
    }

    private static func readLine(
        fd: Int32,
        timeoutSeconds: TimeInterval? = nil,
        isCancelled: (() -> Bool)? = nil
    ) throws -> Data {
        var line = Data()
        var byte: UInt8 = 0
        let deadline = timeoutSeconds.map { Date().addingTimeInterval($0) }

        while true {
            if isCancelled?() == true {
                throw CancellationError()
            }
            if let deadline, Date() > deadline {
                throw IPCClientError.ioError("Timed out waiting for response from macmailgated")
            }

            if timeoutSeconds != nil {
                var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                let res = Darwin.poll(&pfd, 1, 200)
                if res < 0 {
                    if errno == EINTR { continue }
                    throw IPCClientError.ioError(String(cString: strerror(errno)))
                }
                if res == 0 {
                    continue
                }
            }

            let count = Darwin.read(fd, &byte, 1)
            if count < 0 {
                if errno == EINTR {
                    continue
                }
                throw IPCClientError.ioError(String(cString: strerror(errno)))
            }
            if count == 0 {
                if line.isEmpty {
                    throw IPCClientError.unexpectedEOF
                }
                return line
            }
            if byte == 0x0A {
                return line
            }
            line.append(byte)
        }
    }
}

// MARK: - Typed High-Level IPC Client

public final class IPCClient: Sendable {
    public let transport: any IPCTransport

    public init(transport: any IPCTransport = UnixSocketIPCTransport()) {
        self.transport = transport
    }

    public convenience init(socketURL: URL) {
        self.init(transport: UnixSocketIPCTransport(socketURL: socketURL))
    }

    public func sendRequest(_ request: IpcRequest) async throws -> IpcResponse {
        let envelope = IpcEnvelope(request: request)
        let reply = try await transport.send(envelope)
        guard reply.ok else {
            throw IPCClientError.daemonError(reply.error ?? "Unknown daemon error")
        }
        guard let response = reply.response else {
            throw IPCClientError.unexpectedResponse(expected: "response payload", actual: "nil")
        }
        return response
    }

    public func subscribeEvents() -> AsyncThrowingStream<IpcEvent, Error> {
        transport.subscribeEvents(envelope: IpcEnvelope(request: .subscribeEvents))
    }

    // MARK: Typed Endpoints

    public func getStatus() async throws -> DaemonStatus {
        let response = try await sendRequest(.getStatus)
        guard case .status(let status) = response else {
            throw IPCClientError.unexpectedResponse(expected: "status", actual: String(describing: response))
        }
        return status
    }

    public func listAccounts() async throws -> [AccountConfig] {
        let response = try await sendRequest(.listAccounts)
        guard case .accounts(let accounts) = response else {
            throw IPCClientError.unexpectedResponse(expected: "accounts", actual: String(describing: response))
        }
        return accounts
    }

    public func upsertAccount(
        _ account: AccountConfig,
        localPassword: String? = nil,
        upstreamPassword: String? = nil
    ) async throws -> String {
        let response = try await sendRequest(
            .upsertAccount(account: account, localPassword: localPassword, upstreamPassword: upstreamPassword)
        )
        guard case .accountSaved(let accountId) = response else {
            throw IPCClientError.unexpectedResponse(expected: "account_saved", actual: String(describing: response))
        }
        return accountId
    }

    public func deleteAccount(id: String) async throws -> String {
        let response = try await sendRequest(.deleteAccount(accountId: id))
        guard case .accountDeleted(let accountId) = response else {
            throw IPCClientError.unexpectedResponse(expected: "account_deleted", actual: String(describing: response))
        }
        return accountId
    }

    public func startOAuthFlow(
        accountId: String,
        authKind: AuthKind,
        clientIdOverride: String? = nil
    ) async throws -> Date? {
        let response = try await sendRequest(
            .startOAuthFlow(accountId: accountId, authKind: authKind, clientIdOverride: clientIdOverride)
        )
        guard case .oAuthCompleted(_, let expiresAt) = response else {
            throw IPCClientError.unexpectedResponse(expected: "o_auth_completed", actual: String(describing: response))
        }
        return expiresAt
    }

    public func generateMobileConfig(accountId: String) async throws -> (filename: String, xmlContent: String) {
        let response = try await sendRequest(.generateMobileConfig(accountId: accountId))
        guard case .mobileConfig(let filename, let xmlContent) = response else {
            throw IPCClientError.unexpectedResponse(expected: "mobile_config", actual: String(describing: response))
        }
        return (filename, xmlContent)
    }

    public func exportCaCert() async throws -> (pemContent: String, path: String) {
        let response = try await sendRequest(.exportCaCert)
        guard case .caCert(let pemContent, let path) = response else {
            throw IPCClientError.unexpectedResponse(expected: "ca_cert", actual: String(describing: response))
        }
        return (pemContent, path)
    }

    public func trustLocalCa() async throws -> Bool {
        let response = try await sendRequest(.trustLocalCa)
        guard case .caTrusted(let trusted) = response else {
            throw IPCClientError.unexpectedResponse(expected: "ca_trusted", actual: String(describing: response))
        }
        return trusted
    }

    public func listScanLogs(verdictFilter: Verdict? = nil, limit: Int? = 200) async throws -> [ScanLogRecord] {
        let response = try await sendRequest(.listScanLogs(verdictFilter: verdictFilter, limit: limit))
        guard case .scanLogs(let records) = response else {
            throw IPCClientError.unexpectedResponse(expected: "scan_logs", actual: String(describing: response))
        }
        return records
    }

    public func listIncompleteScans(includeResolved: Bool = false) async throws -> [IncompleteScanRecord] {
        let response = try await sendRequest(.listIncompleteScans(includeResolved: includeResolved))
        guard case .incompleteScans(let records) = response else {
            throw IPCClientError.unexpectedResponse(expected: "incomplete_scans", actual: String(describing: response))
        }
        return records
    }

    public func rescanIncomplete(id: Int64? = nil) async throws -> (attempted: Int, resolved: Int, movedCount: Int) {
        let response = try await sendRequest(.rescanIncomplete(incompleteId: id))
        guard case .rescanSummary(let attempted, let resolved, let movedCount) = response else {
            throw IPCClientError.unexpectedResponse(expected: "rescan_summary", actual: String(describing: response))
        }
        return (attempted, resolved, movedCount)
    }

    public func triggerRetroScan(
        accountId: String,
        folder: String = "INBOX",
        limit: Int? = nil
    ) async throws -> (scanned: Int, movedCount: Int, incompleteCount: Int) {
        let response = try await sendRequest(.triggerRetroScan(accountId: accountId, folder: folder, limit: limit))
        guard case .retroScanSummary(let scanned, let movedCount, let incompleteCount) = response else {
            throw IPCClientError.unexpectedResponse(expected: "retro_scan_summary", actual: String(describing: response))
        }
        return (scanned, movedCount, incompleteCount)
    }

    public func releaseQuarantinedMessage(
        accountId: String,
        quarantineUid: UInt32,
        uidvalidity: UInt32? = nil
    ) async throws -> (accountId: String, quarantineUid: UInt32) {
        let response = try await sendRequest(
            .releaseQuarantinedMessage(accountId: accountId, quarantineUid: quarantineUid, uidvalidity: uidvalidity)
        )
        guard case .messageReleased(let accId, let qUid) = response else {
            throw IPCClientError.unexpectedResponse(expected: "message_released", actual: String(describing: response))
        }
        return (accId, qUid)
    }

    public func listAllowBlock() async throws -> [AllowBlockEntry] {
        let response = try await sendRequest(.listAllowBlock)
        guard case .allowBlockList(let entries) = response else {
            throw IPCClientError.unexpectedResponse(expected: "allow_block_list", actual: String(describing: response))
        }
        return entries
    }

    public func addAllowBlock(entryKind: ListEntryKind, scope: ListScope, value: String) async throws -> AllowBlockEntry {
        let response = try await sendRequest(.addAllowBlock(entryKind: entryKind, scope: scope, value: value))
        guard case .allowBlockAdded(let entry) = response else {
            throw IPCClientError.unexpectedResponse(expected: "allow_block_added", actual: String(describing: response))
        }
        return entry
    }

    public func removeAllowBlock(id: Int64) async throws -> Int64 {
        let response = try await sendRequest(.removeAllowBlock(id: id))
        guard case .allowBlockRemoved(let removedId) = response else {
            throw IPCClientError.unexpectedResponse(expected: "allow_block_removed", actual: String(describing: response))
        }
        return removedId
    }

    public func getEngineHealth() async throws -> [EngineHealth] {
        let response = try await sendRequest(.getEngineHealth)
        guard case .engineHealth(let engines) = response else {
            throw IPCClientError.unexpectedResponse(expected: "engine_health", actual: String(describing: response))
        }
        return engines
    }

    public func reloadYaraRules() async throws -> Int {
        let response = try await sendRequest(.reloadYaraRules)
        guard case .yaraReloaded(let count) = response else {
            throw IPCClientError.unexpectedResponse(expected: "yara_reloaded", actual: String(describing: response))
        }
        return count
    }

    public func getScannerConfig() async throws -> ScannerConfig {
        let response = try await sendRequest(.getScannerConfig)
        guard case .scannerConfig(let config) = response else {
            throw IPCClientError.unexpectedResponse(expected: "scanner_config", actual: String(describing: response))
        }
        return config
    }

    public func updateScannerConfig(
        _ scanner: ScannerConfig,
        virustotalApiKey: String? = nil,
        safeBrowsingApiKey: String? = nil
    ) async throws -> ScannerConfig {
        let response = try await sendRequest(
            .updateScannerConfig(
                scanner: scanner,
                virustotalApiKey: virustotalApiKey,
                safeBrowsingApiKey: safeBrowsingApiKey
            )
        )
        guard case .scannerConfig(let updated) = response else {
            throw IPCClientError.unexpectedResponse(expected: "scanner_config", actual: String(describing: response))
        }
        return updated
    }

    public func trainMessage(rawBase64: String, isSpam: Bool) async throws -> (isSpam: Bool, tokens: Int) {
        let response = try await sendRequest(.trainMessage(rawBase64: rawBase64, isSpam: isSpam))
        guard case .trained(let trainedSpam, let tokens) = response else {
            throw IPCClientError.unexpectedResponse(expected: "trained", actual: String(describing: response))
        }
        return (trainedSpam, tokens)
    }
}

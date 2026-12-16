import Foundation
import Testing
@testable import MacMailGateCore

@Suite("IPC Models, Transport, and DaemonManager Tests")
struct IPCModelsTests {
    private let encoder = IpcJSON.makeEncoder()
    private let decoder = IpcJSON.makeDecoder()

    @Test("Empty-payload IpcRequest variants encode without payload and tolerate null payload")
    func emptyPayloadIpcRequestEncodingAndDecoding() throws {
        let envelope = IpcEnvelope(id: "req-1", request: .getStatus)
        let data = try encoder.encode(envelope)
        let jsonObject = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(jsonObject["id"] as? String == "req-1")

        let reqObj = try #require(jsonObject["request"] as? [String: Any])
        #expect(reqObj["type"] as? String == "get_status")
        #expect(reqObj["payload"] == nil)

        let decoded = try decoder.decode(IpcEnvelope.self, from: data)
        #expect(decoded == envelope)

        let withNullPayload = #"{"id":"req-2","request":{"type":"subscribe_events","payload":null}}"#
        let decodedSub = try decoder.decode(IpcEnvelope.self, from: Data(withNullPayload.utf8))
        #expect(decodedSub.id == "req-2")
        #expect(decodedSub.request == .subscribeEvents)
    }

    @Test("Payload IpcRequest variants match Rust serde snake_case encoding")
    func payloadIpcRequestVariantsMatchRustSerde() throws {
        let account = AccountConfig(
            id: "acc-gmail",
            displayName: "Gmail",
            localUsername: "user@gmail.com",
            upstreamHost: "imap.gmail.com",
            upstreamPort: 993,
            upstreamUsername: "user@gmail.com",
            authKind: .oauth2Gmail,
            oauthClientIdOverride: "custom-client-id",
            monitoredFolders: ["INBOX", "Work"],
            junkFolder: "Junk",
            quarantineFolder: "Quarantine",
            enabled: true
        )

        let upsert = IpcEnvelope(
            id: "req-upsert",
            request: .upsertAccount(account: account, localPassword: "local-secret", upstreamPassword: nil)
        )
        let upsertData = try encoder.encode(upsert)
        let upsertDecoded = try decoder.decode(IpcEnvelope.self, from: upsertData)
        #expect(upsertDecoded == upsert)

        let oauthReq = IpcRequest.startOAuthFlow(
            accountId: "acc-gmail",
            authKind: .oauth2Microsoft365,
            clientIdOverride: nil
        )
        let oauthData = try encoder.encode(oauthReq)
        let oauthJson = try #require(try JSONSerialization.jsonObject(with: oauthData) as? [String: Any])
        #expect(oauthJson["type"] as? String == "start_o_auth_flow")
        let oauthPayload = try #require(oauthJson["payload"] as? [String: Any])
        #expect(oauthPayload["account_id"] as? String == "acc-gmail")
        #expect(oauthPayload["auth_kind"] as? String == "o_auth2_microsoft365")
        #expect(try decoder.decode(IpcRequest.self, from: oauthData) == oauthReq)

        let releaseReq = IpcRequest.releaseQuarantinedMessage(
            accountId: "acc-gmail",
            quarantineUid: 42,
            uidvalidity: 999
        )
        let releaseData = try encoder.encode(releaseReq)
        #expect(try decoder.decode(IpcRequest.self, from: releaseData) == releaseReq)

        let scannerUpdate = IpcRequest.updateScannerConfig(
            scanner: ScannerConfig(
                sensitivity: .strict,
                spamThreshold: 3.5,
                phishThreshold: 5.5,
                malwareThreshold: 8.0,
                yaraCustomDir: "/tmp/yara",
                clamdEnabled: true,
                clamdSocketOverride: "/opt/homebrew/var/run/clamav/clamd.sock",
                threatIntel: ThreatIntelConfig(
                    enabled: true,
                    dnsblEnabled: true,
                    urlhausEnabled: false,
                    malwarebazaarEnabled: true,
                    openphishEnabled: false,
                    virustotalEnabled: true,
                    safeBrowsingEnabled: false
                )
            ),
            virustotalApiKey: "vt-key",
            safeBrowsingApiKey: nil
        )
        let scannerData = try encoder.encode(scannerUpdate)
        #expect(try decoder.decode(IpcRequest.self, from: scannerData) == scannerUpdate)
    }

    @Test("IpcReply and DaemonStatus decode from Rust JSON and round-trip")
    func ipcReplyAndDaemonStatusDecodingFromRustJson() throws {
        let rustReplyJson = """
        {
          "id": "abc-123",
          "ok": true,
          "response": {
            "type": "status",
            "payload": {
              "running": true,
              "version": "0.1.0",
              "imaps_bind": "127.0.0.1:1993",
              "starttls_bind": "127.0.0.1:1143",
              "account_count": 2,
              "incomplete_scan_count": 1,
              "total_scanned": 1234,
              "total_quarantined": 7,
              "total_spam": 42,
              "ca_trusted": true,
              "engines": [
                {"name": "Native Core", "state": "ready", "detail": "Active"},
                {"name": "ClamAV", "state": "unavailable", "detail": "Socket not found"}
              ]
            }
          },
          "error": null
        }
        """

        let reply = try decoder.decode(IpcReply.self, from: Data(rustReplyJson.utf8))
        #expect(reply.id == "abc-123")
        #expect(reply.ok == true)
        #expect(reply.error == nil)

        guard case .status(let status) = reply.response else {
            Issue.record("Expected .status response")
            return
        }
        #expect(status.running == true)
        #expect(status.version == "0.1.0")
        #expect(status.imapsBind == "127.0.0.1:1993")
        #expect(status.starttlsBind == "127.0.0.1:1143")
        #expect(status.accountCount == 2)
        #expect(status.incompleteScanCount == 1)
        #expect(status.totalScanned == 1234)
        #expect(status.totalQuarantined == 7)
        #expect(status.totalSpam == 42)
        #expect(status.caTrusted == true)
        #expect(status.engines.count == 2)
        #expect(status.engines[1].state == .unavailable)

        let reencoded = try encoder.encode(reply)
        #expect(try decoder.decode(IpcReply.self, from: reencoded) == reply)
    }

    @Test("ScanLogRecord decodes nanosecond and whole-second ISO-8601 timestamps and findings")
    func scanLogRecordWithNanosecondTimestampAndFindings() throws {
        let rustLogJson = """
        {
          "id": 99,
          "account_id": "acc1",
          "folder": "INBOX",
          "uid": 512,
          "uidvalidity": 1700001,
          "message_id": "<msg-512@example.com>",
          "content_sha256": "deadbeef",
          "from_addr": "attacker@evil.test",
          "subject_summary": "Urgent invoice",
          "verdict": "malware",
          "status": "complete",
          "total_score": 12.5,
          "findings": [
            {
              "engine": "clamav",
              "rule_id": "Win.Trojan.Test",
              "category": "clam_av",
              "score": 10.0,
              "description": "Matched ClamAV signature",
              "attachment_name": "invoice.pdf.exe"
            }
          ],
          "attachments": [
            {
              "filename": "invoice.pdf.exe",
              "content_type": "application/octet-stream",
              "size_bytes": 4096,
              "sha256": "cafebabe",
              "extension_mismatch": true,
              "has_macros": false,
              "archive_entries": null
            }
          ],
          "routed_to": "Quarantine",
          "created_at": "2026-12-14T22:21:42.123456789Z"
        }
        """

        let record = try decoder.decode(ScanLogRecord.self, from: Data(rustLogJson.utf8))
        #expect(record.id == 99)
        #expect(record.verdict == .malware)
        #expect(record.status == .complete)
        #expect(record.findings.first?.category == .clamAv)
        #expect(record.attachments.first?.extensionMismatch == true)
        #expect(record.routedTo == "Quarantine")

        let noFrac = rustLogJson.replacingOccurrences(of: "2026-12-14T22:21:42.123456789Z", with: "2026-12-14T22:21:42Z")
        let recordNoFrac = try decoder.decode(ScanLogRecord.self, from: Data(noFrac.utf8))
        #expect(recordNoFrac.id == 99)
    }

    @Test("All IpcEvent variants round-trip cleanly")
    func ipcEventRoundTrip() throws {
        let events: [IpcEvent] = [
            .threatDetected(
                accountId: "acc1",
                folder: "INBOX",
                verdict: .phishing,
                fromAddr: "spoof@bank.example",
                subjectSummary: "Verify account",
                routedTo: "Quarantine",
                totalScore: 8.5
            ),
            .scanIncomplete(
                accountId: "acc1",
                folder: "INBOX",
                uid: 77,
                fromAddr: "sender@example.com",
                subjectSummary: "Attachment",
                skippedEngines: ["clamav"],
                errorReason: "clamd unreachable"
            ),
            .rescanResolved(incompleteId: 5, verdict: .clean, routedTo: nil),
            .engineHealthChanged(engines: [
                EngineHealth(name: "YARA", state: .ready, detail: "14 rules loaded")
            ])
        ]

        for event in events {
            let data = try encoder.encode(event)
            let decoded = try decoder.decode(IpcEvent.self, from: data)
            #expect(decoded == event)
        }
    }

    @Test("MockIPCTransport and IPCClient handle typed requests, event streams, and errors")
    func mockIPCTransportAndClient() async throws {
        let mock = MockIPCTransport()
        mock.setReplyHandler { envelope in
            switch envelope.request {
            case .getStatus:
                let status = DaemonStatus(
                    running: true,
                    version: "0.1.0",
                    imapsBind: "127.0.0.1:1993",
                    starttlsBind: nil,
                    accountCount: 1,
                    incompleteScanCount: 0,
                    totalScanned: 10,
                    totalQuarantined: 1,
                    totalSpam: 2,
                    caTrusted: true,
                    engines: []
                )
                return IpcReply(id: envelope.id, ok: true, response: .status(status))
            case .listAccounts:
                return IpcReply(id: envelope.id, ok: true, response: .accounts([]))
            default:
                return IpcReply(id: envelope.id, ok: false, error: "Unsupported in test")
            }
        }
        mock.setQueuedEvents([
            .rescanResolved(incompleteId: 1, verdict: .clean, routedTo: nil)
        ])

        let client = IPCClient(transport: mock)
        let status = try await client.getStatus()
        #expect(status.totalScanned == 10)
        let accounts = try await client.listAccounts()
        #expect(accounts.isEmpty)

        var received: [IpcEvent] = []
        for try await event in client.subscribeEvents() {
            received.append(event)
        }
        #expect(received == [.rescanResolved(incompleteId: 1, verdict: .clean, routedTo: nil)])

        do {
            _ = try await client.reloadYaraRules()
            Issue.record("Expected daemonError")
        } catch let error as IPCClientError {
            #expect(error == .daemonError("Unsupported in test"))
        }
    }

    @Test("DaemonManager generates valid LaunchAgent plist and invokes launchctl actions")
    func launchAgentPlistGenerationAndLifecycleCommands() async throws {
        final class MockExecutor: ProcessExecuting, @unchecked Sendable {
            private let lock = NSLock()
            private var _invocations: [(String, [String])] = []

            var invocations: [(String, [String])] {
                lock.lock()
                defer { lock.unlock() }
                return _invocations
            }

            func run(
                executableURL: URL,
                arguments: [String]
            ) async throws -> (exitCode: Int32, stdout: String, stderr: String) {
                record(executableURL.path, arguments)
                return (0, "", "")
            }

            private func record(_ path: String, _ args: [String]) {
                lock.lock()
                defer { lock.unlock() }
                _invocations.append((path, args))
            }
        }

        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("macmailgate-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let plistURL = tempDir.appendingPathComponent("LaunchAgents/com.macmailgate.daemon.plist")
        let logDir = tempDir.appendingPathComponent("Logs/macmailgate")
        let mockExec = MockExecutor()

        let manager = DaemonManager(
            plistURL: plistURL,
            logDirectoryURL: logDir,
            socketURL: tempDir.appendingPathComponent("macmailgated.sock"),
            executor: mockExec
        )

        let plistData = try manager.generateLaunchAgentPlist(daemonPath: "/Applications/macmailgate.app/Contents/MacOS/macmailgated")
        let parsed = try #require(
            try PropertyListSerialization.propertyList(from: plistData, format: nil) as? [String: Any]
        )

        #expect(parsed["Label"] as? String == "com.macmailgate.daemon")
        #expect(parsed["ProgramArguments"] as? [String] == ["/Applications/macmailgate.app/Contents/MacOS/macmailgated"])
        #expect(parsed["RunAtLoad"] as? Bool == true)
        #expect(parsed["ProcessType"] as? String == "Background")
        #expect(parsed["StandardOutPath"] as? String == logDir.appendingPathComponent("macmailgated.stdout.log").path)
        #expect(parsed["StandardErrorPath"] as? String == logDir.appendingPathComponent("macmailgated.stderr.log").path)

        try manager.installLaunchAgent(daemonPath: "/Applications/macmailgate.app/Contents/MacOS/macmailgated")
        #expect(FileManager.default.fileExists(atPath: plistURL.path))
        #expect(manager.isSocketAvailable() == false)

        try await manager.bootstrap()
        try await manager.kickstart()
        try await manager.bootout()

        let invocations = mockExec.invocations
        #expect(invocations.count == 3)
        #expect(invocations[0].1.first == "bootstrap")
        #expect(invocations[1].1.first == "kickstart")
        #expect(invocations[2].1.first == "bootout")
    }

    @Test("All IpcResponse variants round-trip cleanly")
    func allIpcResponseVariantsRoundTrip() throws {
        let now = Date(timeIntervalSince1970: 1_765_750_902.123)
        let account = AccountConfig(
            id: "a1",
            displayName: "Work",
            localUsername: "work@example.com",
            upstreamHost: "imap.example.com",
            upstreamPort: 993,
            upstreamUsername: "work@example.com",
            authKind: .password
        )
        let incomplete = IncompleteScanRecord(
            id: 7,
            accountId: "a1",
            folder: "INBOX",
            uid: 101,
            uidvalidity: 55,
            messageId: nil,
            skippedEngines: ["clamav"],
            errorReason: "timeout",
            retryCount: 1,
            lastAttemptAt: now,
            resolved: false
        )
        let allowEntry = AllowBlockEntry(
            id: 3,
            entryKind: .allow,
            scope: .domain,
            value: "trusted.org",
            createdAt: now
        )

        let responses: [IpcResponse] = [
            .accounts([account]),
            .accountSaved(accountId: "a1"),
            .accountDeleted(accountId: "a1"),
            .oAuthCompleted(accountId: "a1", expiresAt: now),
            .mobileConfig(filename: "work.mobileconfig", xmlContent: "<plist/>"),
            .caCert(pemContent: "-----BEGIN CERTIFICATE-----", path: "/tmp/ca.pem"),
            .caTrusted(trusted: true),
            .scanLogs([]),
            .incompleteScans([incomplete]),
            .rescanSummary(attempted: 2, resolved: 1, movedCount: 1),
            .retroScanSummary(scanned: 50, movedCount: 3, incompleteCount: 0),
            .messageReleased(accountId: "a1", quarantineUid: 44),
            .allowBlockList([allowEntry]),
            .allowBlockAdded(allowEntry),
            .allowBlockRemoved(id: 3),
            .engineHealth([EngineHealth(name: "YARA", state: .ready, detail: "ok")]),
            .yaraReloaded(ruleCount: 12),
            .scannerConfig(ScannerConfig()),
            .trained(isSpam: true, tokens: 85),
            .subscribed
        ]

        for response in responses {
            let data = try encoder.encode(response)
            let decoded = try decoder.decode(IpcResponse.self, from: data)
            #expect(decoded == response)
        }
    }

    @Test("UnixSocketIPCTransport validates socket paths and reports connection failures cleanly")
    func unixSocketTransportPathValidationAndErrors() async throws {
        #expect(UnixSocketIPCTransport.defaultSocketURL.path.hasSuffix("Library/Application Support/macmailgate/macmailgated.sock"))

        let tooLongPath = "/tmp/" + String(repeating: "a", count: 140) + ".sock"
        let longClient = IPCClient(socketURL: URL(fileURLWithPath: tooLongPath))
        do {
            _ = try await longClient.getStatus()
            Issue.record("Expected socketPathTooLong error")
        } catch let error as IPCClientError {
            #expect(error == .socketPathTooLong(tooLongPath))
        }

        let missingPath = "/tmp/macmailgate-nonexistent-\(UUID().uuidString).sock"
        let missingClient = IPCClient(socketURL: URL(fileURLWithPath: missingPath))
        do {
            _ = try await missingClient.getStatus()
            Issue.record("Expected connectionFailed error")
        } catch let error as IPCClientError {
            if case .connectionFailed(let detail) = error {
                #expect(detail.contains(missingPath))
            } else {
                Issue.record("Expected .connectionFailed, got \(error)")
            }
        }
    }
}

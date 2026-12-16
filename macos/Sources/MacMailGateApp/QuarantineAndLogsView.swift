import MacMailGateCore
import SwiftUI

public enum LogFilterOption: String, CaseIterable, Identifiable {
    case all = "All"
    case clean = "Clean"
    case spam = "Spam"
    case phishing = "Phishing"
    case malware = "Malware"
    case incomplete = "Incomplete"

    public var id: String { rawValue }
}

public struct QuarantineAndLogsView: View {
    @Bindable var viewModel: AppViewModel

    @State private var selectedFilter: LogFilterOption = .all
    @State private var searchQuery: String = ""
    @State private var expandedRecordIDs: Set<Int64> = []

    @State private var retroAccountID: String = ""
    @State private var retroFolder: String = "INBOX"
    @State private var retroLimit: Int = 50

    public init(viewModel: AppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        VStack(spacing: 0) {
            toolbarSection
            Divider()

            if selectedFilter == .incomplete {
                incompleteScansSection
            } else {
                scanLogsSection
            }
        }
        .onAppear {
            if retroAccountID.isEmpty, let first = viewModel.accounts.first {
                retroAccountID = first.id
            }
        }
        .onChange(of: viewModel.accounts) { _, accounts in
            if retroAccountID.isEmpty, let first = accounts.first {
                retroAccountID = first.id
            }
        }
    }

    private var toolbarSection: some View {
        VStack(spacing: 10) {
            HStack(spacing: 12) {
                Picker("Filter", selection: $selectedFilter) {
                    ForEach(LogFilterOption.allCases) { option in
                        Text(option.rawValue).tag(option)
                    }
                }
                .pickerStyle(.segmented)

                TextField("Search sender or subject", text: $searchQuery)
                    .textFieldStyle(.roundedBorder)
                    .frame(maxWidth: 220)

                Button {
                    Task { await viewModel.refreshAll() }
                } label: {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
                .disabled(!viewModel.isDaemonConnected || viewModel.isBusy)
            }

            HStack(spacing: 10) {
                Button {
                    Task { await viewModel.rescanIncomplete(id: nil) }
                } label: {
                    Label("Rescan All Incomplete (\(viewModel.incompleteScans.count))", systemImage: "arrow.triangle.2.circlepath")
                }
                .disabled(!viewModel.isDaemonConnected || viewModel.isBusy || viewModel.incompleteScans.isEmpty)

                Divider()
                    .frame(height: 18)

                Picker("Account", selection: $retroAccountID) {
                    if viewModel.accounts.isEmpty {
                        Text("No Accounts").tag("")
                    } else {
                        ForEach(viewModel.accounts) { account in
                            Text(account.displayName.isEmpty ? account.upstreamUsername : account.displayName)
                                .tag(account.id)
                        }
                    }
                }
                .frame(maxWidth: 200)

                TextField("Folder", text: $retroFolder)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 110)

                Stepper("Limit: \(retroLimit)", value: $retroLimit, in: 10...500, step: 10)
                    .fixedSize()

                Button {
                    Task {
                        await viewModel.triggerRetroScan(
                            accountId: retroAccountID,
                            folder: retroFolder.isEmpty ? "INBOX" : retroFolder,
                            limit: retroLimit
                        )
                    }
                } label: {
                    Label("Retro-Scan INBOX", systemImage: "magnifyingglass")
                }
                .buttonStyle(.borderedProminent)
                .disabled(!viewModel.isDaemonConnected || viewModel.isBusy || retroAccountID.isEmpty)

                Spacer(minLength: 0)
            }
        }
        .padding(12)
    }

    private var filteredLogs: [ScanLogRecord] {
        viewModel.scanLogs.filter { record in
            let matchesFilter: Bool = switch selectedFilter {
            case .all:
                true
            case .clean:
                record.verdict == .clean
            case .spam:
                record.verdict == .spam
            case .phishing:
                record.verdict == .phishing
            case .malware:
                record.verdict == .malware
            case .incomplete:
                record.status == .incomplete
            }

            guard matchesFilter else { return false }
            let query = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !query.isEmpty else { return true }
            return record.fromAddr.localizedCaseInsensitiveContains(query)
                || record.subjectSummary.localizedCaseInsensitiveContains(query)
                || record.folder.localizedCaseInsensitiveContains(query)
        }
    }

    private var filteredIncomplete: [IncompleteScanRecord] {
        let query = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return viewModel.incompleteScans }
        return viewModel.incompleteScans.filter { rec in
            rec.folder.localizedCaseInsensitiveContains(query)
                || rec.errorReason.localizedCaseInsensitiveContains(query)
                || rec.skippedEngines.joined(separator: ",").localizedCaseInsensitiveContains(query)
        }
    }

    @ViewBuilder
    private var scanLogsSection: some View {
        if filteredLogs.isEmpty {
            ContentUnavailableView(
                "No Scan Logs",
                systemImage: "doc.text.magnifyingglass",
                description: Text("No messages match the current filter.")
            )
        } else {
            List {
                ForEach(filteredLogs) { record in
                    DisclosureGroup(
                        isExpanded: Binding(
                            get: { expandedRecordIDs.contains(record.id) },
                            set: { expanded in
                                if expanded {
                                    expandedRecordIDs.insert(record.id)
                                } else {
                                    expandedRecordIDs.remove(record.id)
                                }
                            }
                        )
                    ) {
                        logDetailView(record)
                    } label: {
                        logHeaderRow(record)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var incompleteScansSection: some View {
        if filteredIncomplete.isEmpty {
            ContentUnavailableView(
                "No Incomplete Scans",
                systemImage: "checkmark.circle",
                description: Text("All messages were scanned with all active engines.")
            )
        } else {
            List(filteredIncomplete) { item in
                HStack(alignment: .top, spacing: 12) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                        .font(.title3)

                    VStack(alignment: .leading, spacing: 4) {
                        Text("Account \(item.accountId) • \(item.folder) • UID \(item.uid)")
                            .font(.headline)
                        Text("Skipped engines: \(item.skippedEngines.joined(separator: ", "))")
                            .font(.subheadline)
                        Text(item.errorReason)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text("Retries: \(item.retryCount) • Last attempt: \(item.lastAttemptAt.formatted(date: .abbreviated, time: .shortened))")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }

                    Spacer()

                    Button {
                        Task { await viewModel.rescanIncomplete(id: item.id) }
                    } label: {
                        Label("Rescan", systemImage: "arrow.clockwise")
                    }
                    .disabled(!viewModel.isDaemonConnected || viewModel.isBusy)
                }
                .padding(.vertical, 4)
            }
        }
    }

    private func logHeaderRow(_ record: ScanLogRecord) -> some View {
        HStack(spacing: 10) {
            verdictBadge(for: record)

            VStack(alignment: .leading, spacing: 2) {
                Text(record.subjectSummary.isEmpty ? "(No Subject)" : record.subjectSummary)
                    .font(.body.weight(.medium))
                    .lineLimit(1)
                Text("\(record.fromAddr) • \(record.folder) UID \(record.uid)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer()

            VStack(alignment: .trailing, spacing: 2) {
                Text(String(format: "Score %.1f", record.totalScore))
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                Text(record.createdAt.formatted(date: .abbreviated, time: .shortened))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 2)
    }

    private func logDetailView(_ record: ScanLogRecord) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 16) {
                Text("Account: \(record.accountId)")
                Text("UIDValidity: \(record.uidvalidity)")
                if let routedTo = record.routedTo {
                    Text("Routed to: \(routedTo)")
                        .fontWeight(.medium)
                }
                Spacer()
                if record.verdict != .clean || record.routedTo != nil {
                    Button {
                        Task {
                            await viewModel.releaseQuarantinedMessage(
                                accountId: record.accountId,
                                quarantineUid: record.uid,
                                uidvalidity: record.uidvalidity
                            )
                        }
                    } label: {
                        Label("Release Original to INBOX", systemImage: "tray.and.arrow.up")
                    }
                    .disabled(!viewModel.isDaemonConnected || viewModel.isBusy)
                }
            }
            .font(.caption)
            .foregroundStyle(.secondary)

            Text("SHA-256: \(record.contentSha256)")
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)

            if !record.findings.isEmpty {
                Text("Findings (\(record.findings.count))")
                    .font(.caption.weight(.semibold))
                ForEach(record.findings) { finding in
                    HStack(alignment: .top, spacing: 8) {
                        Text("+\(String(format: "%.1f", finding.score))")
                            .font(.caption.monospacedDigit().weight(.semibold))
                            .foregroundStyle(.orange)
                            .frame(width: 44, alignment: .trailing)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("[\(finding.engine)] \(finding.ruleId) (\(finding.category.rawValue))")
                                .font(.caption.weight(.medium))
                            Text(finding.description)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            if let att = finding.attachmentName {
                                Text("Attachment: \(att)")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            } else {
                Text("No threat findings recorded.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            if !record.attachments.isEmpty {
                Text("Attachments (\(record.attachments.count))")
                    .font(.caption.weight(.semibold))
                ForEach(record.attachments) { att in
                    HStack(spacing: 8) {
                        Image(systemName: "paperclip")
                            .font(.caption)
                        Text("\(att.filename) (\(att.contentType), \(att.sizeBytes) B)")
                            .font(.caption)
                        if att.extensionMismatch {
                            Text("EXT MISMATCH")
                                .font(.caption2.weight(.bold))
                                .foregroundStyle(.red)
                        }
                        if att.hasMacros {
                            Text("MACROS")
                                .font(.caption2.weight(.bold))
                                .foregroundStyle(.orange)
                        }
                    }
                }
            }
        }
        .padding(.vertical, 6)
        .padding(.leading, 8)
    }

    private func verdictBadge(for record: ScanLogRecord) -> some View {
        let color: Color = switch record.verdict {
        case .clean:
            record.status == .incomplete ? .yellow : .green
        case .spam:
            .orange
        case .phishing:
            .red
        case .malware:
            .purple
        }

        let label = record.status == .incomplete ? "\(record.verdict.label) (INC)" : record.verdict.label

        return Text(label)
            .font(.caption2.weight(.bold))
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(color.opacity(0.16))
            .foregroundStyle(color)
            .clipShape(Capsule())
    }
}

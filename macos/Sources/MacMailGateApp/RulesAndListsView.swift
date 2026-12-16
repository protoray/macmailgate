import AppKit
import MacMailGateCore
import SwiftUI

public struct RulesAndListsView: View {
    @Bindable var viewModel: AppViewModel

    @State private var draftConfig = ScannerConfig()
    @State private var yaraDirText = ""
    @State private var clamdSocketText = ""
    @State private var virustotalAPIKey = ""
    @State private var safeBrowsingAPIKey = ""

    @State private var newEntryKind: ListEntryKind = .allow
    @State private var newEntryScope: ListScope = .sender
    @State private var newEntryValue: String = ""

    public init(viewModel: AppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                sensitivityAndThresholdsBox
                yaraAndClamAVBox
                threatIntelBox
                allowBlockListsBox
            }
            .padding(20)
        }
        .onAppear {
            syncDraftFromViewModel()
        }
        .onChange(of: viewModel.scannerConfig) { _, _ in
            syncDraftFromViewModel()
        }
    }

    private var sensitivityAndThresholdsBox: some View {
        GroupBox("Sensitivity & Score Thresholds") {
            VStack(alignment: .leading, spacing: 12) {
                Picker("Preset", selection: $draftConfig.sensitivity) {
                    ForEach(SensitivityPreset.allCases, id: \.self) { preset in
                        Text(preset.displayName).tag(preset)
                    }
                }
                .pickerStyle(.segmented)
                .onChange(of: draftConfig.sensitivity) { _, preset in
                    let defaults = preset.defaultThresholds
                    draftConfig.spamThreshold = defaults.spam
                    draftConfig.phishThreshold = defaults.phish
                    draftConfig.malwareThreshold = defaults.malware
                }

                thresholdRow(title: "Spam Threshold", value: $draftConfig.spamThreshold, range: 1...20)
                thresholdRow(title: "Phishing Threshold", value: $draftConfig.phishThreshold, range: 1...20)
                thresholdRow(title: "Malware Threshold", value: $draftConfig.malwareThreshold, range: 1...25)

                HStack {
                    Spacer()
                    Button("Save Scanner Settings") {
                        saveScannerConfig()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!viewModel.isDaemonConnected || viewModel.isBusy)
                }
            }
            .padding(10)
        }
    }

    private func thresholdRow(title: String, value: Binding<Double>, range: ClosedRange<Double>) -> some View {
        HStack {
            Text(title)
                .frame(width: 150, alignment: .leading)
            Slider(value: value, in: range, step: 0.5)
            Text(String(format: "%.1f", value.wrappedValue))
                .font(.body.monospacedDigit())
                .frame(width: 44, alignment: .trailing)
        }
    }

    private var yaraAndClamAVBox: some View {
        GroupBox("YARA Rules & ClamAV Daemon") {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 10) {
                    TextField("Custom YARA Rules Directory", text: $yaraDirText)
                        .textFieldStyle(.roundedBorder)
                    Button {
                        Task { await viewModel.reloadYaraRules() }
                    } label: {
                        Label("Reload YARA", systemImage: "arrow.clockwise")
                    }
                    .disabled(!viewModel.isDaemonConnected || viewModel.isBusy)
                }

                Divider()

                Toggle("Enable ClamAV (clamd) Attachment & Archive Scanning", isOn: $draftConfig.clamdEnabled)

                TextField("clamd Socket Override (optional, leave blank for auto-detect)", text: $clamdSocketText)
                    .textFieldStyle(.roundedBorder)
                    .disabled(!draftConfig.clamdEnabled)

                if let clamHealth = viewModel.engines.first(where: { $0.name.localizedCaseInsensitiveContains("clam") }) {
                    HStack(spacing: 8) {
                        Circle()
                            .fill(clamHealth.state == .ready ? Color.green : Color.orange)
                            .frame(width: 8, height: 8)
                        Text("ClamAV Status: \(clamHealth.state.rawValue.capitalized) — \(clamHealth.detail)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                } else {
                    Text("ClamAV Status: Not reported yet")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                HStack(spacing: 8) {
                    Text("Install via Homebrew:")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text("brew install clamav")
                        .font(.caption.monospaced())
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.secondary.opacity(0.12))
                        .clipShape(RoundedRectangle(cornerRadius: 4))
                        .textSelection(.enabled)
                    Button("Copy") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString("brew install clamav", forType: .string)
                        viewModel.statusMessage = "Copied 'brew install clamav' to clipboard."
                    }
                    .controlSize(.small)
                }

                HStack {
                    Spacer()
                    Button("Save Engine Paths") {
                        saveScannerConfig()
                    }
                    .disabled(!viewModel.isDaemonConnected || viewModel.isBusy)
                }
            }
            .padding(10)
        }
    }

    private var threatIntelBox: some View {
        GroupBox("Opt-In Threat Intelligence (Privacy-Preserving)") {
            VStack(alignment: .leading, spacing: 10) {
                Text("Disabled by default. Only anonymized hashes, domains, or URLs are queried; raw email bodies and attachments are never uploaded.")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                Toggle("Enable Opt-In Threat Intel Lookups", isOn: $draftConfig.threatIntel.enabled)

                Group {
                    Toggle("DNSBL (Sender IP / Domain reputation)", isOn: $draftConfig.threatIntel.dnsblEnabled)
                    Toggle("URLhaus (Malicious URL feed)", isOn: $draftConfig.threatIntel.urlhausEnabled)
                    Toggle("MalwareBazaar (SHA-256 attachment hash lookup)", isOn: $draftConfig.threatIntel.malwarebazaarEnabled)
                    Toggle("OpenPhish (Phishing URL feed)", isOn: $draftConfig.threatIntel.openphishEnabled)
                    Toggle("VirusTotal (SHA-256 / URL lookup, BYO API key)", isOn: $draftConfig.threatIntel.virustotalEnabled)
                    if draftConfig.threatIntel.virustotalEnabled {
                        SecureField("VirusTotal API Key (stored in Keychain; leave blank to keep)", text: $virustotalAPIKey)
                            .textFieldStyle(.roundedBorder)
                    }
                    Toggle("Google Safe Browsing (URL hash prefix lookup, BYO API key)", isOn: $draftConfig.threatIntel.safeBrowsingEnabled)
                    if draftConfig.threatIntel.safeBrowsingEnabled {
                        SecureField("Safe Browsing API Key (stored in Keychain; leave blank to keep)", text: $safeBrowsingAPIKey)
                            .textFieldStyle(.roundedBorder)
                    }
                }
                .disabled(!draftConfig.threatIntel.enabled)
                .padding(.leading, 12)

                HStack {
                    Spacer()
                    Button("Save Threat Intel Settings") {
                        saveScannerConfig()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!viewModel.isDaemonConnected || viewModel.isBusy)
                }
            }
            .padding(10)
        }
    }

    private var allowBlockListsBox: some View {
        GroupBox("Sender & Domain Allowlist / Blocklist") {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Picker("Action", selection: $newEntryKind) {
                        Text("Allow").tag(ListEntryKind.allow)
                        Text("Block").tag(ListEntryKind.block)
                    }
                    .frame(width: 110)

                    Picker("Scope", selection: $newEntryScope) {
                        Text("Sender").tag(ListScope.sender)
                        Text("Domain").tag(ListScope.domain)
                    }
                    .frame(width: 120)

                    TextField(
                        newEntryScope == .sender ? "user@example.com" : "example.com",
                        text: $newEntryValue
                    )
                    .textFieldStyle(.roundedBorder)

                    Button("Add") {
                        let value = newEntryValue
                        newEntryValue = ""
                        Task {
                            await viewModel.addAllowBlock(entryKind: newEntryKind, scope: newEntryScope, value: value)
                        }
                    }
                    .disabled(!viewModel.isDaemonConnected || viewModel.isBusy || newEntryValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }

                if viewModel.allowBlockEntries.isEmpty {
                    Text("No allowlist or blocklist entries configured.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 6)
                } else {
                    ForEach(viewModel.allowBlockEntries) { entry in
                        HStack {
                            Text(entry.entryKind == .allow ? "ALLOW" : "BLOCK")
                                .font(.caption2.weight(.bold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background((entry.entryKind == .allow ? Color.green : Color.red).opacity(0.15))
                                .foregroundStyle(entry.entryKind == .allow ? .green : .red)
                                .clipShape(Capsule())

                            Text(entry.scope.rawValue.capitalized)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .frame(width: 60, alignment: .leading)

                            Text(entry.value)
                                .font(.body.monospaced())
                                .textSelection(.enabled)

                            Spacer()

                            Button(role: .destructive) {
                                Task { await viewModel.removeAllowBlock(id: entry.id) }
                            } label: {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.plain)
                            .disabled(!viewModel.isDaemonConnected || viewModel.isBusy)
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
            .padding(10)
        }
    }

    private func syncDraftFromViewModel() {
        draftConfig = viewModel.scannerConfig
        yaraDirText = viewModel.scannerConfig.yaraCustomDir ?? ""
        clamdSocketText = viewModel.scannerConfig.clamdSocketOverride ?? ""
    }

    private func saveScannerConfig() {
        let trimmedYara = yaraDirText.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedClam = clamdSocketText.trimmingCharacters(in: .whitespacesAndNewlines)
        draftConfig.yaraCustomDir = trimmedYara.isEmpty ? nil : trimmedYara
        draftConfig.clamdSocketOverride = trimmedClam.isEmpty ? nil : trimmedClam

        let vtKey = virustotalAPIKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let sbKey = safeBrowsingAPIKey.trimmingCharacters(in: .whitespacesAndNewlines)

        Task {
            await viewModel.updateScannerConfig(
                draftConfig,
                virustotalApiKey: vtKey.isEmpty ? nil : vtKey,
                safeBrowsingApiKey: sbKey.isEmpty ? nil : sbKey
            )
            virustotalAPIKey = ""
            safeBrowsingAPIKey = ""
        }
    }
}

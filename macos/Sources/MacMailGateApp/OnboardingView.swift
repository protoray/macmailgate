import AppKit
import MacMailGateCore
import SwiftUI
import UniformTypeIdentifiers

public struct OnboardingView: View {
    @Bindable var viewModel: AppViewModel

    public init(viewModel: AppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                daemonStatusBox
                localCATrustBox
                appleMailGuideBox
            }
            .padding(20)
        }
    }

    private var daemonStatusBox: some View {
        GroupBox("1. Background Security Proxy (macmailgated)") {
            HStack(spacing: 12) {
                Image(systemName: viewModel.isDaemonConnected ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                    .font(.title2)
                    .foregroundStyle(viewModel.isDaemonConnected ? .green : .orange)

                VStack(alignment: .leading, spacing: 4) {
                    Text(viewModel.isDaemonConnected ? "macmailgated is running" : "macmailgated is not running")
                        .font(.headline)
                    if let status = viewModel.daemonStatus {
                        Text("Listening on IMAPS \(status.imapsBind)\(status.starttlsBind.map { " and STARTTLS \($0)" } ?? "")")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        Text("Install or start the LaunchAgent to listen locally on 127.0.0.1:1993.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                Spacer()

                Button(viewModel.isDaemonConnected ? "Restart Daemon" : "Start Daemon") {
                    Task { await viewModel.startOrRestartDaemon() }
                }
                .buttonStyle(.borderedProminent)
                .disabled(viewModel.isBusy)
            }
            .padding(10)
        }
    }

    private var localCATrustBox: some View {
        let isTrusted = viewModel.daemonStatus?.caTrusted ?? false

        return GroupBox("2. Local TLS Certificate Authority") {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 12) {
                    Image(systemName: isTrusted ? "lock.shield.fill" : "lock.trianglebadge.exclamationmark.fill")
                        .font(.title2)
                        .foregroundStyle(isTrusted ? .green : .orange)

                    VStack(alignment: .leading, spacing: 3) {
                        Text(isTrusted ? "Local CA is trusted in Keychain" : "Local CA is not yet trusted")
                            .font(.headline)
                        Text("macmailgated generates a private local CA on first run so Apple Mail verifies TLS on 127.0.0.1:1993 without warnings.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    Spacer()
                }

                HStack(spacing: 10) {
                    Button {
                        Task { await viewModel.trustLocalCa() }
                    } label: {
                        Label("Trust Local CA", systemImage: "checkmark.seal.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!viewModel.isDaemonConnected || viewModel.isBusy)

                    Button {
                        Task { await exportCAPem() }
                    } label: {
                        Label("Export CA Certificate (.pem)", systemImage: "square.and.arrow.down")
                    }
                    .disabled(!viewModel.isDaemonConnected || viewModel.isBusy)
                }
            }
            .padding(10)
        }
    }

    private var appleMailGuideBox: some View {
        GroupBox("3. Apple Mail Localhost IMAPS Setup Guide") {
            VStack(alignment: .leading, spacing: 10) {
                guideStep(
                    number: "1",
                    title: "Add your upstream account in the Accounts tab",
                    detail: "Set your upstream IMAP host (e.g., imap.gmail.com or outlook.office365.com), choose Password or OAuth2, and save a local proxy password."
                )
                guideStep(
                    number: "2",
                    title: "Recommended: Install a generated .mobileconfig profile",
                    detail: "Click Export .mobileconfig in the Accounts tab and double-click the file to open System Settings -> Profiles -> Install."
                )
                guideStep(
                    number: "3",
                    title: "Or configure Apple Mail manually",
                    detail: "In Mail -> Settings -> Accounts -> Server Settings, point the Incoming Mail Server (IMAP) to:"
                )

                Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 6) {
                    GridRow {
                        Text("Incoming Hostname").foregroundStyle(.secondary)
                        Text("127.0.0.1").font(.body.monospaced()).textSelection(.enabled)
                    }
                    GridRow {
                        Text("Port & Security").foregroundStyle(.secondary)
                        Text("1993 (Use TLS/SSL) — or 1143 (STARTTLS)").font(.body.monospaced()).textSelection(.enabled)
                    }
                    GridRow {
                        Text("Authentication").foregroundStyle(.secondary)
                        Text("Password (using your Local Proxy Username & Password)")
                    }
                    GridRow {
                        Text("Outgoing (SMTP)").foregroundStyle(.secondary)
                        Text("Keep your existing upstream SMTP server unchanged")
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.secondary.opacity(0.08))
                .clipShape(RoundedRectangle(cornerRadius: 6))
            }
            .padding(10)
        }
    }

    private func guideStep(number: String, title: String, detail: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Text(number)
                .font(.caption.weight(.bold))
                .frame(width: 20, height: 20)
                .background(Color.accentColor.opacity(0.18))
                .foregroundStyle(Color.accentColor)
                .clipShape(Circle())

            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.subheadline.weight(.semibold))
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func exportCAPem() async {
        guard let result = await viewModel.exportCaCert() else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "macmailgate-local-ca.pem"
        panel.allowedContentTypes = [.x509Certificate, .plainText]
        panel.canCreateDirectories = true

        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try result.pemContent.write(to: url, atomically: true, encoding: .utf8)
            viewModel.statusMessage = "Exported CA certificate to \(url.lastPathComponent)."
        } catch {
            viewModel.lastError = "Failed to export CA certificate: \(error.localizedDescription)"
        }
    }
}

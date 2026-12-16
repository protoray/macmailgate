import AppKit
import MacMailGateCore
import SwiftUI

public struct MenuBarView: View {
    @Bindable var viewModel: AppViewModel
    @Environment(\.openWindow) private var openWindow

    public init(viewModel: AppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerSection

            Divider()

            countersSection

            Divider()

            enginesSection

            if let error = viewModel.lastError {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .lineLimit(3)
            } else if let statusMessage = viewModel.statusMessage {
                Text(statusMessage)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }

            Divider()

            actionsSection
        }
        .padding(14)
        .frame(width: 320)
        .task {
            await viewModel.refreshStatusAndListsLight()
        }
    }

    private var headerSection: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: viewModel.menuBarIconName)
                .font(.title2)
                .foregroundStyle(statusColor)

            VStack(alignment: .leading, spacing: 2) {
                HStack {
                    Text("macmailgate")
                        .font(.headline)
                    Spacer()
                    Text(viewModel.isDaemonConnected ? "Running" : "Offline")
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(statusColor.opacity(0.15))
                        .foregroundStyle(statusColor)
                        .clipShape(Capsule())
                }

                if let status = viewModel.daemonStatus {
                    Text("v\(status.version) • IMAPS \(status.imapsBind)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text("\(status.accountCount) monitored account(s)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    Text("macmailgated is not reachable on IPC socket")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private var countersSection: some View {
        HStack(spacing: 8) {
            counterBox(
                title: "Scanned",
                value: "\(viewModel.daemonStatus?.totalScanned ?? 0)",
                color: .primary
            )
            counterBox(
                title: "Quarantined",
                value: "\(viewModel.daemonStatus?.totalQuarantined ?? 0)",
                color: .red
            )
            counterBox(
                title: "Spam",
                value: "\(viewModel.daemonStatus?.totalSpam ?? 0)",
                color: .orange
            )
            counterBox(
                title: "Incomplete",
                value: "\(viewModel.daemonStatus?.incompleteScanCount ?? 0)",
                color: (viewModel.daemonStatus?.incompleteScanCount ?? 0) > 0 ? .yellow : .secondary
            )
        }
    }

    private func counterBox(title: String, value: String, color: Color) -> some View {
        VStack(spacing: 2) {
            Text(value)
                .font(.system(.callout, design: .rounded).weight(.semibold))
                .foregroundStyle(color)
            Text(title)
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 6)
        .background(Color.secondary.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }

    private var enginesSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Engines")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)

            let badges = resolvedEngineBadges()
            LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 6) {
                ForEach(badges, id: \.name) { engine in
                    HStack(spacing: 6) {
                        Circle()
                            .fill(colorForEngineState(engine.state))
                            .frame(width: 7, height: 7)
                        Text(engine.name)
                            .font(.caption)
                            .lineLimit(1)
                        Spacer(minLength: 0)
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(Color.secondary.opacity(0.08))
                    .clipShape(RoundedRectangle(cornerRadius: 5))
                    .help(engine.detail)
                }
            }
        }
    }

    private var actionsSection: some View {
        VStack(spacing: 6) {
            HStack(spacing: 8) {
                Button {
                    Task { await viewModel.rescanIncomplete() }
                } label: {
                    Label("Rescan Incomplete", systemImage: "arrow.clockwise")
                        .frame(maxWidth: .infinity)
                }
                .disabled(!viewModel.isDaemonConnected || viewModel.isBusy)

                if !viewModel.isDaemonConnected {
                    Button {
                        Task { await viewModel.startOrRestartDaemon() }
                    } label: {
                        Label("Start Daemon", systemImage: "play.fill")
                    }
                    .disabled(viewModel.isBusy)
                }
            }

            HStack(spacing: 8) {
                Button {
                    openWindow(id: "dashboard")
                    NSApp.activate(ignoringOtherApps: true)
                } label: {
                    Label("Open Dashboard", systemImage: "rectangle.3.group")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)

                Button("Quit") {
                    NSApplication.shared.terminate(nil)
                }
            }
        }
    }

    private var statusColor: Color {
        if viewModel.isScanningActive {
            return .blue
        }
        guard viewModel.isDaemonConnected else {
            return .red
        }
        if (viewModel.daemonStatus?.incompleteScanCount ?? 0) > 0 ||
            viewModel.engines.contains(where: { $0.state == .unavailable || $0.state == .degraded }) {
            return .orange
        }
        return .green
    }

    private func resolvedEngineBadges() -> [EngineHealth] {
        if !viewModel.engines.isEmpty {
            return viewModel.engines
        }
        return [
            EngineHealth(name: "Native Core", state: .unavailable, detail: "Daemon offline"),
            EngineHealth(name: "YARA", state: .unavailable, detail: "Daemon offline"),
            EngineHealth(name: "ClamAV", state: .unavailable, detail: "Daemon offline"),
            EngineHealth(name: "Threat Intel", state: .disabled, detail: "Daemon offline")
        ]
    }

    private func colorForEngineState(_ state: EngineState) -> Color {
        switch state {
        case .ready:
            return .green
        case .degraded:
            return .yellow
        case .unavailable:
            return .red
        case .disabled:
            return .gray
        }
    }
}

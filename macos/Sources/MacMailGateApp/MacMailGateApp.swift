import AppKit
import MacMailGateCore
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    var onLaunch: (() -> Void)?

    func applicationDidFinishLaunching(_ notification: Notification) {
        onLaunch?()
    }
}

@main
public struct MacMailGateApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var viewModel = AppViewModel()

    public init() {}

    public var body: some Scene {
        MenuBarExtra {
            MenuBarView(viewModel: viewModel)
                .onAppear {
                    appDelegate.onLaunch = { [viewModel] in
                        viewModel.start()
                    }
                    viewModel.start()
                }
        } label: {
            Label(viewModel.menuBarStatusTitle, systemImage: viewModel.menuBarIconName)
        }
        .menuBarExtraStyle(.window)

        Window("macmailgate Dashboard", id: "dashboard") {
            DashboardView(viewModel: viewModel)
                .frame(minWidth: 880, minHeight: 580)
                .task {
                    viewModel.start()
                    await viewModel.refreshAll()
                }
        }
        .defaultSize(width: 980, height: 660)
    }
}

private enum DashboardTab: String, CaseIterable, Identifiable {
    case overview = "Overview"
    case accounts = "Accounts"
    case quarantineAndLogs = "Quarantine & Logs"
    case rulesAndLists = "Rules & Lists"
    case onboarding = "Setup & Local CA"

    var id: String { rawValue }

    var systemImage: String {
        switch self {
        case .overview:
            return "shield.lefthalf.filled"
        case .accounts:
            return "person.2"
        case .quarantineAndLogs:
            return "tray.full"
        case .rulesAndLists:
            return "slider.horizontal.3"
        case .onboarding:
            return "lock.shield"
        }
    }
}

struct DashboardView: View {
    @Bindable var viewModel: AppViewModel
    @State private var selectedTab: DashboardTab = .overview

    var body: some View {
        NavigationSplitView {
            List(DashboardTab.allCases, selection: $selectedTab) { tab in
                Label(tab.rawValue, systemImage: tab.systemImage)
                    .tag(tab)
            }
            .navigationSplitViewColumnWidth(min: 190, ideal: 210)
        } detail: {
            VStack(spacing: 0) {
                if let error = viewModel.lastError {
                    bannerView(text: error, isError: true)
                } else if let msg = viewModel.statusMessage {
                    bannerView(text: msg, isError: false)
                }

                switch selectedTab {
                case .overview:
                    OverviewPane(viewModel: viewModel, selectedTab: $selectedTab)
                case .accounts:
                    AccountsView(viewModel: viewModel)
                case .quarantineAndLogs:
                    QuarantineAndLogsView(viewModel: viewModel)
                case .rulesAndLists:
                    RulesAndListsView(viewModel: viewModel)
                case .onboarding:
                    OnboardingView(viewModel: viewModel)
                }
            }
        }
        .toolbar {
            ToolbarItem(placement: .automatic) {
                if viewModel.isBusy {
                    HStack(spacing: 6) {
                        ProgressView()
                            .controlSize(.small)
                        if let label = viewModel.activeActionLabel {
                            Text(label)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
            ToolbarItem(placement: .primaryAction) {
                Button {
                    Task { await viewModel.refreshAll() }
                } label: {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
                .disabled(viewModel.isBusy)
            }
        }
    }

    private func bannerView(text: String, isError: Bool) -> some View {
        HStack {
            Image(systemName: isError ? "exclamationmark.triangle.fill" : "info.circle.fill")
                .foregroundStyle(isError ? .red : .blue)
            Text(text)
                .font(.caption)
            Spacer()
            Button("Dismiss") {
                viewModel.clearBannerMessages()
            }
            .controlSize(.small)
            .buttonStyle(.borderless)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .background((isError ? Color.red : Color.blue).opacity(0.1))
    }
}

private struct OverviewPane: View {
    @Bindable var viewModel: AppViewModel
    @Binding var selectedTab: DashboardTab

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(spacing: 14) {
                    Image(systemName: viewModel.menuBarIconName)
                        .font(.system(size: 36))
                        .foregroundStyle(viewModel.isDaemonConnected ? .green : .orange)
                    VStack(alignment: .leading, spacing: 4) {
                        Text("macmailgate Security Proxy")
                            .font(.title2.weight(.semibold))
                        if let status = viewModel.daemonStatus {
                            Text("macmailgated v\(status.version) • IMAPS \(status.imapsBind) • CA \(status.caTrusted ? "Trusted" : "Not Trusted")")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        } else {
                            Text("Daemon offline — start macmailgated from the Setup tab or button below.")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    if viewModel.isDaemonConnected {
                        Button("Restart Daemon") {
                            Task { await viewModel.startOrRestartDaemon() }
                        }
                        .disabled(viewModel.isBusy)
                    } else {
                        Button("Start Daemon") {
                            Task { await viewModel.startOrRestartDaemon() }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(viewModel.isBusy)
                    }
                }

                HStack(spacing: 12) {
                    statCard("Total Scanned", value: "\(viewModel.daemonStatus?.totalScanned ?? 0)", tint: .blue)
                    statCard("Quarantined", value: "\(viewModel.daemonStatus?.totalQuarantined ?? 0)", tint: .red)
                    statCard("Spam Moved", value: "\(viewModel.daemonStatus?.totalSpam ?? 0)", tint: .orange)
                    statCard("Incomplete", value: "\(viewModel.daemonStatus?.incompleteScanCount ?? 0)", tint: .yellow)
                    statCard("Accounts", value: "\(viewModel.daemonStatus?.accountCount ?? viewModel.accounts.count)", tint: .green)
                }

                GroupBox("Scanner Engine Health") {
                    if viewModel.engines.isEmpty {
                        Text("Connect to macmailgated to view live engine health.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .padding(8)
                    } else {
                        VStack(alignment: .leading, spacing: 8) {
                            ForEach(viewModel.engines) { engine in
                                HStack {
                                    Circle()
                                        .fill(engineColor(engine.state))
                                        .frame(width: 9, height: 9)
                                    Text(engine.name)
                                        .font(.body.weight(.medium))
                                        .frame(width: 140, alignment: .leading)
                                    Text(engine.state.rawValue.capitalized)
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(engineColor(engine.state))
                                        .frame(width: 90, alignment: .leading)
                                    Text(engine.detail)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                }
                            }
                        }
                        .padding(8)
                    }
                }

                HStack(spacing: 10) {
                    Button("Manage Accounts") { selectedTab = .accounts }
                    Button("Inspect Logs & Quarantine") { selectedTab = .quarantineAndLogs }
                    Button("Configure Rules & Threat Intel") { selectedTab = .rulesAndLists }
                    Button("Local CA & Apple Mail Guide") { selectedTab = .onboarding }
                }
            }
            .padding(20)
        }
    }

    private func statCard(_ title: String, value: String, tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.title2.monospacedDigit().weight(.bold))
                .foregroundStyle(tint)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(Color.secondary.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private func engineColor(_ state: EngineState) -> Color {
        switch state {
        case .ready: return .green
        case .degraded: return .yellow
        case .unavailable: return .red
        case .disabled: return .gray
        }
    }
}

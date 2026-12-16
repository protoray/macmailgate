import AppKit
import MacMailGateCore
import SwiftUI
import UniformTypeIdentifiers

public struct AccountsView: View {
    @Bindable var viewModel: AppViewModel

    @State private var selectedAccountID: String?
    @State private var isEditingSheetPresented = false
    @State private var draftAccount = AccountConfig()
    @State private var draftIsNew = true
    @State private var localPasswordInput = ""
    @State private var upstreamPasswordInput = ""
    @State private var newFolderInput = ""

    public init(viewModel: AppViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        HSplitView {
            accountListPane
                .frame(minWidth: 240, idealWidth: 280)

            accountDetailPane
                .frame(minWidth: 400, maxWidth: .infinity, maxHeight: .infinity)
        }
        .sheet(isPresented: $isEditingSheetPresented) {
            AccountEditorSheet(
                account: $draftAccount,
                isNew: draftIsNew,
                localPassword: $localPasswordInput,
                upstreamPassword: $upstreamPasswordInput,
                newFolderInput: $newFolderInput,
                isBusy: viewModel.isBusy,
                onSave: {
                    Task {
                        let ok = await viewModel.saveAccount(
                            draftAccount,
                            localPassword: localPasswordInput,
                            upstreamPassword: upstreamPasswordInput
                        )
                        if ok {
                            selectedAccountID = draftAccount.id
                            isEditingSheetPresented = false
                        }
                    }
                },
                onCancel: {
                    isEditingSheetPresented = false
                }
            )
        }
    }

    private var selectedAccount: AccountConfig? {
        guard let id = selectedAccountID else { return viewModel.accounts.first }
        return viewModel.accounts.first(where: { $0.id == id }) ?? viewModel.accounts.first
    }

    private var accountListPane: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Accounts")
                    .font(.headline)
                Spacer()
                Button {
                    startCreatingAccount()
                } label: {
                    Label("Add", systemImage: "plus")
                }
                .disabled(!viewModel.isDaemonConnected)
            }
            .padding(12)

            Divider()

            if viewModel.accounts.isEmpty {
                ContentUnavailableView(
                    "No Accounts",
                    systemImage: "envelope.badge.shield.half.filled",
                    description: Text("Add an upstream IMAP account to route Apple Mail through macmailgated.")
                )
            } else {
                List(viewModel.accounts, selection: $selectedAccountID) { account in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(account.displayName.isEmpty ? account.upstreamUsername : account.displayName)
                                .font(.body.weight(.medium))
                            Text("\(account.upstreamHost):\(account.upstreamPort) • \(account.authKind.displayName)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Circle()
                            .fill(account.enabled ? Color.green : Color.gray)
                            .frame(width: 8, height: 8)
                    }
                    .tag(account.id)
                }
            }
        }
    }

    @ViewBuilder
    private var accountDetailPane: some View {
        if let account = selectedAccount {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    HStack(alignment: .center) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(account.displayName.isEmpty ? account.id : account.displayName)
                                .font(.title2.weight(.semibold))
                            Text("Account ID: \(account.id)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                        Spacer()
                        Button("Edit") {
                            startEditing(account)
                        }
                        Button(role: .destructive) {
                            Task {
                                await viewModel.deleteAccount(id: account.id)
                                if selectedAccountID == account.id {
                                    selectedAccountID = nil
                                }
                            }
                        } label: {
                            Text("Remove")
                        }
                    }

                    GroupBox("IMAP & Proxy Connection") {
                        Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 8) {
                            GridRow {
                                Text("Local Proxy Username").foregroundStyle(.secondary)
                                Text(account.localUsername).textSelection(.enabled)
                            }
                            GridRow {
                                Text("Upstream Server").foregroundStyle(.secondary)
                                Text("\(account.upstreamHost):\(account.upstreamPort)").textSelection(.enabled)
                            }
                            GridRow {
                                Text("Upstream Username").foregroundStyle(.secondary)
                                Text(account.upstreamUsername).textSelection(.enabled)
                            }
                            GridRow {
                                Text("Authentication").foregroundStyle(.secondary)
                                Text(account.authKind.displayName)
                            }
                            if let override = account.oauthClientIdOverride, !override.isEmpty {
                                GridRow {
                                    Text("OAuth Client ID Override").foregroundStyle(.secondary)
                                    Text(override).textSelection(.enabled)
                                }
                            }
                            GridRow {
                                Text("Status").foregroundStyle(.secondary)
                                Text(account.enabled ? "Enabled" : "Disabled")
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(8)
                    }

                    GroupBox("Folders") {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Monitored: \(account.monitoredFolders.joined(separator: ", "))")
                            Text("Spam / Junk Destination: \(account.junkFolder)")
                            Text("Quarantine Destination: \(account.quarantineFolder)")
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(8)
                    }

                    GroupBox("Actions & Apple Mail Provisioning") {
                        HStack(spacing: 12) {
                            if account.authKind != .password {
                                Button {
                                    Task {
                                        await viewModel.startOAuthFlow(
                                            accountId: account.id,
                                            authKind: account.authKind,
                                            clientIdOverride: account.oauthClientIdOverride
                                        )
                                    }
                                } label: {
                                    Label("Start OAuth2 Sign-In", systemImage: "person.badge.key.fill")
                                }
                                .buttonStyle(.borderedProminent)
                                .disabled(viewModel.isBusy)
                            }

                            Button {
                                Task {
                                    await exportMobileConfigWithSavePanel(accountId: account.id)
                                }
                            } label: {
                                Label("Export .mobileconfig", systemImage: "square.and.arrow.down")
                            }
                            .disabled(viewModel.isBusy)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(8)
                    }
                }
                .padding(20)
            }
        } else {
            ContentUnavailableView(
                "Select an Account",
                systemImage: "person.crop.circle",
                description: Text("Choose an account on the left or click Add to configure a new IMAP mailbox.")
            )
        }
    }

    private func startCreatingAccount() {
        draftAccount = AccountConfig()
        draftIsNew = true
        localPasswordInput = ""
        upstreamPasswordInput = ""
        newFolderInput = ""
        isEditingSheetPresented = true
    }

    private func startEditing(_ account: AccountConfig) {
        draftAccount = account
        draftIsNew = false
        localPasswordInput = ""
        upstreamPasswordInput = ""
        newFolderInput = ""
        isEditingSheetPresented = true
    }

    private func exportMobileConfigWithSavePanel(accountId: String) async {
        guard let result = await viewModel.fetchMobileConfig(accountId: accountId) else { return }

        let panel = NSSavePanel()
        panel.nameFieldStringValue = result.filename.hasSuffix(".mobileconfig")
            ? result.filename
            : "\(result.filename).mobileconfig"
        if let mobileConfigType = UTType(filenameExtension: "mobileconfig") {
            panel.allowedContentTypes = [mobileConfigType]
        }
        panel.canCreateDirectories = true

        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try result.xmlContent.write(to: url, atomically: true, encoding: .utf8)
            viewModel.statusMessage = "Exported \(url.lastPathComponent)."
        } catch {
            viewModel.lastError = "Failed to save .mobileconfig: \(error.localizedDescription)"
        }
    }
}

private struct AccountEditorSheet: View {
    @Binding var account: AccountConfig
    let isNew: Bool
    @Binding var localPassword: String
    @Binding var upstreamPassword: String
    @Binding var newFolderInput: String
    let isBusy: Bool
    let onSave: () -> Void
    let onCancel: () -> Void

    @State private var clientIdOverrideText: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(isNew ? "Add IMAP Account" : "Edit IMAP Account")
                .font(.title3.weight(.semibold))

            Form {
                Section("Identity & Local Apple Mail Login") {
                    TextField("Display Name", text: $account.displayName)
                    TextField("Local Proxy Username (Apple Mail)", text: $account.localUsername)
                    SecureField(
                        isNew ? "Local Proxy Password (for Apple Mail)" : "Local Proxy Password (leave blank to keep)",
                        text: $localPassword
                    )
                    Toggle("Account Enabled", isOn: $account.enabled)
                }

                Section("Upstream Mail Server") {
                    TextField("Upstream IMAP Host", text: $account.upstreamHost)
                    TextField(
                        "Upstream Port",
                        value: $account.upstreamPort,
                        format: .number.grouping(.never)
                    )
                    TextField("Upstream Username", text: $account.upstreamUsername)

                    Picker("Authentication", selection: $account.authKind) {
                        ForEach(AuthKind.allCases, id: \.self) { kind in
                            Text(kind.displayName).tag(kind)
                        }
                    }

                    if account.authKind == .password {
                        SecureField(
                            isNew ? "Upstream Password / App Password" : "Upstream Password (leave blank to keep)",
                            text: $upstreamPassword
                        )
                    } else {
                        TextField("BYO OAuth Client ID Override (optional)", text: $clientIdOverrideText)
                            .onChange(of: clientIdOverrideText) { _, newValue in
                                let trimmed = newValue.trimmingCharacters(in: .whitespacesAndNewlines)
                                account.oauthClientIdOverride = trimmed.isEmpty ? nil : trimmed
                            }
                    }
                }

                Section("Monitored & Routing Folders") {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(account.monitoredFolders, id: \.self) { folder in
                            HStack {
                                Text(folder)
                                Spacer()
                                Button(role: .destructive) {
                                    account.monitoredFolders.removeAll { $0 == folder }
                                } label: {
                                    Image(systemName: "minus.circle")
                                }
                                .buttonStyle(.plain)
                                .disabled(account.monitoredFolders.count <= 1)
                            }
                        }

                        HStack {
                            TextField("Add monitored folder (e.g. Receipts)", text: $newFolderInput)
                            Button("Add") {
                                let trimmed = newFolderInput.trimmingCharacters(in: .whitespacesAndNewlines)
                                guard !trimmed.isEmpty, !account.monitoredFolders.contains(trimmed) else { return }
                                account.monitoredFolders.append(trimmed)
                                newFolderInput = ""
                            }
                            .disabled(newFolderInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }
                    }

                    TextField("Junk Folder", text: $account.junkFolder)
                    TextField("Quarantine Folder", text: $account.quarantineFolder)
                }
            }
            .formStyle(.grouped)

            HStack {
                Spacer()
                Button("Cancel", role: .cancel, action: onCancel)
                Button("Save Account", action: onSave)
                    .buttonStyle(.borderedProminent)
                    .disabled(isBusy || account.localUsername.isEmpty || account.upstreamHost.isEmpty)
            }
        }
        .padding(20)
        .frame(width: 540, height: 600)
        .onAppear {
            clientIdOverrideText = account.oauthClientIdOverride ?? ""
        }
    }
}

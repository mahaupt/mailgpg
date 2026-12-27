// KeyManagementView.swift
// MailGPGExtension

import SwiftUI

struct KeyManagementView: View {
    @State private var selectedTab = 0

    var body: some View {
        VStack(spacing: 0) {
            Picker("Tab", selection: $selectedTab) {
                Label("My Keys", systemImage: "key.fill").tag(0)
                Label("All Public Keys", systemImage: "person.2.fill").tag(1)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .padding(.horizontal)
            .padding(.vertical, 8)

            Divider()

            if selectedTab == 0 {
                MyKeysTab()
            } else {
                PublicKeysTab()
            }
        }
        .navigationTitle("Key Management")
    }
}

// MARK: - My Keys tab (secret keys)

private struct MyKeysTab: View {
    @State private var keys: [KeyInfo] = []
    @State private var overrides: [KeyInfo.SenderUse: [String: String]] = [:]
    @State private var defaultFingerprint: String? = nil
    @State private var isLoading = false
    @State private var errorMessage: String? = nil

    var body: some View {
        Group {
            if isLoading {
                ProgressView("Loading keys…")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let error = errorMessage {
                ContentUnavailableView("Error", systemImage: "exclamationmark.triangle",
                                       description: Text(error))
            } else if keys.isEmpty {
                ContentUnavailableView("No Secret Keys",
                                       systemImage: "key.slash",
                                       description: Text("No GPG secret keys found on this device."))
            } else {
                List {
                    Section("Default key") {
                        ForEach(keys) { key in
                            SecretKeyRow(key: key,
                                         isDefault: key.fingerprint == defaultFingerprint,
                                         onSelect: { setDefault(key.fingerprint) })
                        }
                    }
                    ForEach(addresses, id: \.self) { address in
                        Section(address) {
                            senderPicker(address, use: .signing)
                            senderPicker(address, use: .sentCopy)
                        }
                    }
                }
            }
        }
        .task { await loadKeys() }
        .refreshable { await loadKeys() }
    }

    private var addresses: [String] {
        let known = keys.flatMap(\.allEmails).map { $0.lowercased() }
        return Set(known).union(overrides.values.flatMap { $0.keys }).sorted()
    }

    private func senderPicker(_ address: String, use: KeyInfo.SenderUse) -> some View {
        let choices = keys.filter { $0.supports(use) && $0.matches(email: address) }
        let selection = Binding<String>(
            get: { overrides[use]?[address] ?? "" },
            set: { value in
                let fingerprint = value.isEmpty ? nil : value
                overrides[use, default: [:]][address] = fingerprint
                Task { await GPGService.shared.setSenderKey(fingerprint, for: address, use: use) }
            })
        return Picker(use == .signing ? "Signing" : "Sent copy encryption", selection: selection) {
            Text("Automatic").tag("")
            if let saved = overrides[use]?[address], !choices.contains(where: { $0.fingerprint == saved }) {
                Text("Unavailable · \(saved.suffix(16))").tag(saved)
            }
            ForEach(choices) { key in
                Text("\(key.name) · \(key.fingerprint.suffix(16))").tag(key.fingerprint)
            }
        }
    }

    private func loadKeys() async {
        isLoading = true
        errorMessage = nil
        do {
            keys = try await GPGService.shared.listSecretKeys()
            overrides[.signing] = await GPGService.shared.senderOverrides(for: .signing)
            overrides[.sentCopy] = await GPGService.shared.senderOverrides(for: .sentCopy)
            defaultFingerprint = await GPGService.shared.getDefaultSigningKey()
        } catch {
            errorMessage = error.localizedDescription
        }
        isLoading = false
    }

    private func setDefault(_ fingerprint: String) {
        Task {
            await GPGService.shared.setDefaultSigningKey(fingerprint)
            defaultFingerprint = fingerprint
        }
    }
}

private struct SecretKeyRow: View {
    let key: KeyInfo
    let isDefault: Bool
    let onSelect: () -> Void

    var body: some View {
        Button(action: onSelect) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(key.name.isEmpty ? key.email : key.name)
                        .font(.callout)
                        .foregroundStyle(.primary)
                    Text(key.allEmails.isEmpty ? key.email : key.allEmails.joined(separator: ", "))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    HStack(spacing: 4) {
                        Text("ID: \(key.keyID)")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        if let expiry = key.expiresAt {
                            Text("· Expires \(expiry.formatted(date: .abbreviated, time: .omitted))")
                                .font(.caption2)
                                .foregroundStyle(expiry < Date() ? Color.red : Color.secondary)
                        }
                        if key.isRevoked {
                            Text("· REVOKED")
                                .font(.caption2)
                                .foregroundStyle(.red)
                        }
                    }
                }
                Spacer()
                if isDefault {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(.blue)
                }
            }
        }
        .buttonStyle(.plain)
        .disabled(!key.supports(.signing) && !key.supports(.sentCopy))
    }
}

// MARK: - All Public Keys tab

private struct PublicKeysTab: View {
    @State private var keys: [KeyInfo] = []
    @State private var isLoading = false
    @State private var errorMessage: String? = nil
    @State private var searchText = ""

    private var filteredKeys: [KeyInfo] {
        if searchText.isEmpty { return keys }
        let q = searchText.lowercased()
        return keys.filter {
            $0.allEmails.contains { $0.lowercased().contains(q) } ||
            $0.name.lowercased().contains(q) ||
            $0.keyID.lowercased().contains(q)
        }
    }

    var body: some View {
        Group {
            if isLoading {
                ProgressView("Loading keys…")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let error = errorMessage {
                ContentUnavailableView("Error", systemImage: "exclamationmark.triangle",
                                       description: Text(error))
            } else if filteredKeys.isEmpty {
                ContentUnavailableView.search(text: searchText)
            } else {
                List(filteredKeys) { key in
                    NavigationLink {
                        KeyDetailView(key: key, onDeleted: { await loadKeys() })
                    } label: {
                        PublicKeyRow(key: key)
                    }
                }
            }
        }
        .searchable(text: $searchText, prompt: "Filter by name or email")
        .task { await loadKeys() }
        .refreshable { await loadKeys() }
    }

    private func loadKeys() async {
        isLoading = true
        errorMessage = nil
        do {
            keys = try await GPGService.shared.listPublicKeys()
                .sorted { $0.email.lowercased() < $1.email.lowercased() }
        } catch {
            errorMessage = error.localizedDescription
        }
        isLoading = false
    }
}

private struct PublicKeyRow: View {
    let key: KeyInfo

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack {
                Text(key.name.isEmpty ? key.email : key.name)
                    .font(.callout)
                Spacer()
                TrustLevelBadge(level: key.validity)
            }
            Text(key.allEmails.isEmpty ? key.email : key.allEmails.joined(separator: ", "))
                .font(.caption)
                .foregroundStyle(.secondary)
            HStack(spacing: 4) {
                Text("ID: \(key.keyID)")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                if let expiry = key.expiresAt {
                    Text("· Expires \(expiry.formatted(date: .abbreviated, time: .omitted))")
                        .font(.caption2)
                        .foregroundStyle(expiry < Date() ? Color.red : Color.secondary)
                }
                if key.isRevoked {
                    Text("· REVOKED")
                        .font(.caption2)
                        .foregroundStyle(.red)
                }
            }
        }
    }
}

// MARK: - Trust level badge

/// Displays the calculated key validity (lsign / web-of-trust result).
/// Shows nothing for unknown/unverified keys to avoid cluttering the list.
struct TrustLevelBadge: View {
    let level: TrustLevel

    var showUnverified: Bool

    init(level: TrustLevel, showUnverified: Bool = false) {
        self.level = level
        self.showUnverified = showUnverified
    }

    var body: some View {
        switch level {
        case .ultimate: badge("My Key",     color: .blue)
        case .full:     badge("Verified",   color: .green)
        case .marginal: badge("Marginal",   color: .yellow)
        case .none, .unknown:
            if showUnverified { badge("Unverified", color: .secondary) } else { EmptyView() }
        }
    }

    private func badge(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.15))
            .foregroundStyle(color)
            .clipShape(Capsule())
    }
}

import SwiftUI
import UniformTypeIdentifiers

@main
struct LDLinkApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}

struct DeviceRow: Identifiable {
    let label: String
    let value: String
    var id: String { label }
}

@MainActor
final class LDLinkViewModel: ObservableObject {
    @Published var statusLine = "Not connected"
    @Published var pathLine = ""
    @Published var deviceRows: [DeviceRow] = []
    @Published var pairingLine = "No pairing record imported"
    @Published var apps: [InstalledApp] = []
    @Published var logText = ""
    @Published var busy = false

    private let client = LockdownClient()
    private var pairing: PairingRecord?

    init() {
        LDLog.shared.onChange = { [weak self] text in
            Task { @MainActor in self?.logText = text }
        }
        if let stored = PairingRecord.loadStored() {
            pairing = stored
            pairingLine = "Pairing record loaded (HostID \(stored.hostID))"
        }
        refreshPath()
    }

    func refreshPath() {
        let interfaces = usableInterfaces()
        if let first = interfaces.first {
            pathLine = "Path available: \(first.pathLabel) — \(first.ipv4). No VPN needed."
        } else {
            pathLine = "No usable path. Join Wi-Fi, or turn on Personal Hotspot (cellular alone and Airplane Mode cannot work)."
        }
    }

    func connect() {
        run("Connecting to lockdownd…") { [self] in
            let type = try client.connect()
            let values = try client.deviceValues()
            let rows = Self.displayRows(from: values)
            await MainActor.run {
                self.statusLine = "Connected — \(type)"
                if let iface = self.client.viaInterface {
                    self.pathLine = "Connected via \(iface.pathLabel) (\(iface.ipv4)), no VPN."
                }
                self.deviceRows = rows
            }
        }
    }

    func importPairing(from url: URL) {
        run("Importing pairing record…") { [self] in
            let accessing = url.startAccessingSecurityScopedResource()
            defer { if accessing { url.stopAccessingSecurityScopedResource() } }
            let data = try Data(contentsOf: url)
            let record = try PairingRecord(data: data)
            try record.save()
            await MainActor.run {
                self.pairing = record
                self.pairingLine = "Pairing record imported (HostID \(record.hostID))"
            }
            ldlog("Pairing record imported and saved")
        }
    }

    func validateAndStartSession() {
        guard let pairing else {
            ldlog("Import a pairing record first")
            return
        }
        run("Validating pairing and starting session…") { [self] in
            if !client.isConnected {
                _ = try client.connect()
            }
            try client.validatePairing(pairing)
            try client.startSession()
            await MainActor.run {
                self.pairingLine = "Paired ✓ — authenticated TLS session active"
            }
        }
    }

    func loadApps() {
        run("Loading installed apps…") { [self] in
            let found = try InstallationProxy.browseApps(client: client)
            await MainActor.run { self.apps = found }
        }
    }

    func disconnect() {
        client.disconnect()
        statusLine = "Not connected"
        deviceRows = []
        apps = []
        refreshPath()
        ldlog("Disconnected")
    }

    func clearLog() { LDLog.shared.clear() }

    // MARK: - Helpers

    private func run(_ label: String, work: @escaping () async throws -> Void) {
        guard !busy else { return }
        busy = true
        ldlog(label)
        Task.detached(priority: .userInitiated) { [weak self] in
            do {
                try await work()
            } catch {
                ldlog("Error: \(error)")
                await MainActor.run { self?.statusLine = "Error — see log" }
            }
            await MainActor.run { self?.busy = false }
        }
    }

    private static func displayRows(from values: [String: Any]) -> [DeviceRow] {
        let wanted: [(String, String)] = [
            ("DeviceName", "Name"),
            ("ProductType", "Model"),
            ("ProductVersion", "iOS"),
            ("BuildVersion", "Build"),
            ("DeviceClass", "Class"),
            ("HardwareModel", "Hardware"),
            ("CPUArchitecture", "CPU"),
            ("UniqueDeviceID", "UDID"),
            ("SerialNumber", "Serial"),
            ("WiFiAddress", "Wi-Fi MAC"),
            ("BluetoothAddress", "Bluetooth MAC"),
            ("TimeZone", "Time zone")
        ]
        return wanted.compactMap { key, label in
            guard let value = values[key] else { return nil }
            return DeviceRow(label: label, value: "\(value)")
        }
    }
}

struct ContentView: View {
    @StateObject private var model = LDLinkViewModel()
    @State private var importing = false

    var body: some View {
        NavigationStack {
            List {
                Section("lockdownd — no VPN") {
                    Text(model.statusLine).font(.headline)
                    Text(model.pathLine)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    HStack {
                        Button("Connect") { model.connect() }
                            .disabled(model.busy)
                        Spacer()
                        Button("Disconnect", role: .destructive) { model.disconnect() }
                            .disabled(model.busy)
                    }
                }

                if !model.deviceRows.isEmpty {
                    Section("Device") {
                        ForEach(model.deviceRows) { row in
                            HStack {
                                Text(row.label).foregroundStyle(.secondary)
                                Spacer()
                                Text(row.value)
                                    .multilineTextAlignment(.trailing)
                                    .textSelection(.enabled)
                            }
                        }
                    }
                }

                Section("Pairing") {
                    Text(model.pairingLine)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Button("Import pairing record (.plist)") { importing = true }
                        .disabled(model.busy)
                    Button("Validate pairing + start TLS session") {
                        model.validateAndStartSession()
                    }
                    .disabled(model.busy)
                }

                Section("Installed apps (installation_proxy)") {
                    Button("Load apps") { model.loadApps() }
                        .disabled(model.busy)
                    ForEach(model.apps) { app in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack {
                                Text(app.displayName)
                                Spacer()
                                Text(app.applicationType)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Text("\(app.bundleID)  \(app.version)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }

                Section("Log") {
                    Text(model.logText.isEmpty ? "—" : model.logText)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                    Button("Clear log") { model.clearLog() }
                }
            }
            .navigationTitle("LDLink")
            .fileImporter(
                isPresented: $importing,
                allowedContentTypes: [.propertyList, .data]
            ) { result in
                if case .success(let url) = result {
                    model.importPairing(from: url)
                }
            }
        }
    }
}

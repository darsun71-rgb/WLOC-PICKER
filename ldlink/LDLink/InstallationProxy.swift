import Foundation

struct InstalledApp: Identifiable {
    let bundleID: String
    let displayName: String
    let version: String
    let applicationType: String // "User" or "System"

    var id: String { bundleID }
}

/// com.apple.mobile.installation_proxy — proves privileged, paired access
/// works over the VPN-free transport. (Installing/refreshing apps also needs
/// Apple ID signing, which is a separate stack; see README.)
enum InstallationProxy {
    static func browseApps(client: LockdownClient) throws -> [InstalledApp] {
        let service = try client.startService("com.apple.mobile.installation_proxy")
        defer { service.close() }

        try service.sendPlist([
            "Command": "Browse",
            "ClientOptions": [
                "ApplicationType": "Any",
                "ReturnAttributes": [
                    "CFBundleIdentifier",
                    "CFBundleDisplayName",
                    "CFBundleName",
                    "CFBundleShortVersionString",
                    "ApplicationType"
                ]
            ]
        ])

        var apps: [InstalledApp] = []
        while true {
            let response = try service.receivePlist()
            if let error = response["Error"] as? String {
                throw LockdownClient.ClientError.lockdownError("installation_proxy: \(error)")
            }
            if let list = response["CurrentList"] as? [[String: Any]] {
                for entry in list {
                    guard let bundleID = entry["CFBundleIdentifier"] as? String else { continue }
                    let name = (entry["CFBundleDisplayName"] as? String)
                        ?? (entry["CFBundleName"] as? String)
                        ?? bundleID
                    apps.append(InstalledApp(
                        bundleID: bundleID,
                        displayName: name,
                        version: (entry["CFBundleShortVersionString"] as? String) ?? "",
                        applicationType: (entry["ApplicationType"] as? String) ?? ""
                    ))
                }
            }
            if (response["Status"] as? String) == "Complete" {
                break
            }
        }
        ldlog("installation_proxy Browse → \(apps.count) apps")
        return apps.sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }
    }
}

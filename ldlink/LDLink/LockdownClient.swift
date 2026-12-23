import Foundation

/// A lockdownd session over the VPN-free transport.
final class LockdownClient {
    private(set) var connection: ServiceConnection?
    private(set) var sessionID: String?
    private(set) var pairing: PairingRecord?

    enum ClientError: Error, CustomStringConvertible {
        case notConnected
        case lockdownError(String)
        case unexpectedResponse(String)

        var description: String {
            switch self {
            case .notConnected: return "Not connected to lockdownd"
            case .lockdownError(let error): return "lockdownd returned error: \(error)"
            case .unexpectedResponse(let why): return "Unexpected lockdownd response: \(why)"
            }
        }
    }

    var isConnected: Bool { connection != nil }
    var viaInterface: LocalInterface? { connection?.viaInterface }

    func disconnect() {
        if let connection, let sessionID {
            _ = try? connection.request(["Request": "StopSession", "SessionID": sessionID])
        }
        connection?.close()
        connection = nil
        sessionID = nil
    }

    /// Opens the transport and confirms we are really talking to lockdownd.
    @discardableResult
    func connect() throws -> String {
        disconnect()
        let conn = try LockdownTransport.connect()
        connection = conn
        let response = try conn.request(["Request": "QueryType"])
        try checkError(response)
        guard let type = response["Type"] as? String else {
            throw ClientError.unexpectedResponse("QueryType has no Type")
        }
        ldlog("QueryType → \(type)")
        return type
    }

    /// All public device values (name, model, iOS version, UDID, ...).
    /// No pairing needed for these.
    func deviceValues() throws -> [String: Any] {
        guard let connection else { throw ClientError.notConnected }
        let response = try connection.request(["Request": "GetValue"])
        try checkError(response)
        guard let value = response["Value"] as? [String: Any] else {
            throw ClientError.unexpectedResponse("GetValue has no Value dictionary")
        }
        return value
    }

    func value(forKey key: String, domain: String? = nil) throws -> Any? {
        guard let connection else { throw ClientError.notConnected }
        var request: [String: Any] = ["Request": "GetValue", "Key": key]
        if let domain { request["Domain"] = domain }
        let response = try connection.request(request)
        try checkError(response)
        return response["Value"]
    }

    /// Checks the pairing record against this device (pair-verify).
    func validatePairing(_ record: PairingRecord) throws {
        guard let connection else { throw ClientError.notConnected }
        let response = try connection.request([
            "Request": "ValidatePair",
            "PairRecord": [
                "HostID": record.hostID,
                "SystemBUID": record.systemBUID
            ]
        ])
        try checkError(response)
        pairing = record
        ldlog("ValidatePair → success (HostID \(record.hostID))")
    }

    /// Starts an authenticated session and upgrades it to TLS, which
    /// privileged services require.
    func startSession() throws {
        guard let connection else { throw ClientError.notConnected }
        guard let pairing else {
            throw ClientError.unexpectedResponse("validate a pairing record first")
        }
        let response = try connection.request([
            "Request": "StartSession",
            "HostID": pairing.hostID,
            "SystemBUID": pairing.systemBUID,
            "EnableSessionSSL": true
        ])
        try checkError(response)
        sessionID = response["SessionID"] as? String
        if (response["EnableSessionSSL"] as? Bool) == true {
            let identity = try pairing.makeIdentity()
            try connection.upgradeToTLS(identity: identity)
        }
        ldlog("StartSession → \(sessionID ?? "no session id"), TLS=\(connection.isTLS)")
    }

    /// Starts a lockdownd service and returns a fresh connection to it,
    /// TLS-wrapped when the service asks for it.
    func startService(_ name: String) throws -> ServiceConnection {
        guard let connection else { throw ClientError.notConnected }
        let response = try connection.request([
            "Request": "StartService",
            "Service": name
        ])
        try checkError(response)
        guard let port = response["Port"] as? Int, port > 0, port <= 65535 else {
            throw ClientError.unexpectedResponse("StartService \(name) returned no valid Port")
        }
        ldlog("StartService \(name) → port \(port)")
        let service = try LockdownTransport.connect(port: UInt16(port))
        if (response["EnableServiceSSL"] as? Bool) == true {
            guard let pairing else {
                throw ClientError.unexpectedResponse("service wants SSL but no pairing record is loaded")
            }
            try service.upgradeToTLS(identity: try pairing.makeIdentity())
        }
        return service
    }

    private func checkError(_ response: [String: Any]) throws {
        if let error = response["Error"] as? String {
            throw ClientError.lockdownError(error)
        }
    }
}

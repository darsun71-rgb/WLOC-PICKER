import Foundation
import Security

/// A Classic pairing record, as exported by iloader / SideStore / libimobiledevice.
/// Privileged lockdownd services still require one — the LDProbe transport
/// removes the VPN, not the pairing.
struct PairingRecord {
    let hostID: String
    let systemBUID: String
    let hostCertificateDER: Data
    let hostPrivateKeyDER: Data
    let rootCertificateDER: Data?
    let deviceCertificateDER: Data?
    /// The full record, kept so it can be re-saved verbatim.
    let raw: [String: Any]

    enum RecordError: Error, CustomStringConvertible {
        case missingField(String)
        case badPEM(String)
        case identityFailed(String)

        var description: String {
            switch self {
            case .missingField(let field): return "Pairing record is missing \(field)"
            case .badPEM(let field): return "Could not decode \(field) (expected PEM or DER)"
            case .identityFailed(let why): return "Could not build TLS identity: \(why)"
            }
        }
    }

    init(data: Data) throws {
        let parsed = try PropertyListSerialization.propertyList(from: data, options: [], format: nil)
        guard let dict = parsed as? [String: Any] else {
            throw RecordError.missingField("root dictionary")
        }
        try self.init(dict: dict)
    }

    init(dict: [String: Any]) throws {
        raw = dict
        guard let hostID = dict["HostID"] as? String else { throw RecordError.missingField("HostID") }
        guard let systemBUID = dict["SystemBUID"] as? String else { throw RecordError.missingField("SystemBUID") }
        self.hostID = hostID
        self.systemBUID = systemBUID
        hostCertificateDER = try Self.derValue(dict["HostCertificate"], field: "HostCertificate")
        hostPrivateKeyDER = try Self.derValue(dict["HostPrivateKey"], field: "HostPrivateKey")
        rootCertificateDER = try? Self.derValue(dict["RootCertificate"], field: "RootCertificate")
        deviceCertificateDER = try? Self.derValue(dict["DeviceCertificate"], field: "DeviceCertificate")
    }

    /// Pairing tools store certs/keys either as DER data or as PEM text
    /// (sometimes as Data containing PEM). Normalise everything to DER.
    private static func derValue(_ value: Any?, field: String) throws -> Data {
        guard let value else { throw RecordError.missingField(field) }
        if let data = value as? Data {
            if let text = String(data: data, encoding: .utf8), text.contains("-----BEGIN") {
                return try pemToDER(text, field: field)
            }
            return data
        }
        if let text = value as? String {
            if text.contains("-----BEGIN") {
                return try pemToDER(text, field: field)
            }
            if let data = Data(base64Encoded: text) {
                return data
            }
        }
        throw RecordError.badPEM(field)
    }

    private static func pemToDER(_ pem: String, field: String) throws -> Data {
        let body = pem
            .components(separatedBy: .newlines)
            .filter { !$0.hasPrefix("-----") && !$0.contains(":") }
            .joined()
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard let data = Data(base64Encoded: body) else {
            throw RecordError.badPEM(field)
        }
        return data
    }

    /// Builds the client identity (HostCertificate + HostPrivateKey) that
    /// lockdownd expects for the StartSession TLS handshake.
    func makeIdentity() throws -> SecIdentity {
        guard let certificate = SecCertificateCreateWithData(nil, hostCertificateDER as CFData) else {
            throw RecordError.identityFailed("HostCertificate is not valid DER")
        }

        // Import the private key into the keychain so it can pair with the
        // certificate. Replace any previous import of ours.
        let tag = Data("com.ldlink.hostkey".utf8)
        let deleteKeyQuery: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag
        ]
        SecItemDelete(deleteKeyQuery as CFDictionary)

        let addKeyQuery: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrApplicationTag as String: tag,
            kSecValueData as String: hostPrivateKeyDER,
            kSecAttrIsPermanent as String: true
        ]
        let addKeyStatus = SecItemAdd(addKeyQuery as CFDictionary, nil)
        guard addKeyStatus == errSecSuccess else {
            throw RecordError.identityFailed("keychain key import status \(addKeyStatus)")
        }

        // Import the certificate too (ignore "already exists").
        let addCertQuery: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecValueRef as String: certificate
        ]
        let addCertStatus = SecItemAdd(addCertQuery as CFDictionary, nil)
        guard addCertStatus == errSecSuccess || addCertStatus == errSecDuplicateItem else {
            throw RecordError.identityFailed("keychain certificate import status \(addCertStatus)")
        }

        // SecIdentityCreateWithCertificate is macOS-only; on iOS, query the
        // keychain for identities and pick the one holding our certificate.
        let identityQuery: [String: Any] = [
            kSecClass as String: kSecClassIdentity,
            kSecReturnRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll
        ]
        var result: CFTypeRef?
        let queryStatus = SecItemCopyMatching(identityQuery as CFDictionary, &result)
        guard queryStatus == errSecSuccess, let identities = result as? [SecIdentity] else {
            throw RecordError.identityFailed("identity query status \(queryStatus)")
        }
        for identity in identities {
            var identityCert: SecCertificate?
            if SecIdentityCopyCertificate(identity, &identityCert) == errSecSuccess,
               let identityCert,
               SecCertificateCopyData(identityCert) as Data == hostCertificateDER {
                return identity
            }
        }
        throw RecordError.identityFailed("no identity matched the host certificate")
    }

    // MARK: - Persistence (app container only)

    private static var storedURL: URL? {
        FileManager.default
            .urls(for: .documentDirectory, in: .userDomainMask)
            .first?
            .appendingPathComponent("pairing-record.plist")
    }

    func save() throws {
        guard let url = Self.storedURL else { return }
        let data = try PropertyListSerialization.data(fromPropertyList: raw, format: .xml, options: 0)
        try data.write(to: url, options: .atomic)
    }

    static func loadStored() -> PairingRecord? {
        guard let url = storedURL, let data = try? Data(contentsOf: url) else { return nil }
        return try? PairingRecord(data: data)
    }

    static func deleteStored() {
        guard let url = storedURL else { return }
        try? FileManager.default.removeItem(at: url)
    }
}

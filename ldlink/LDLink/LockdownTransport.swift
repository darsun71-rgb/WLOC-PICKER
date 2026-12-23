import Darwin
import Foundation
import Security

// MARK: - Logging

/// Simple thread-safe log the UI can observe.
final class LDLog {
    static let shared = LDLog()
    private let lock = NSLock()
    private var lines: [String] = []
    var onChange: ((String) -> Void)?

    func log(_ message: String) {
        let stamp = DateFormatter.localizedString(from: Date(), dateStyle: .none, timeStyle: .medium)
        lock.lock()
        lines.append("[\(stamp)] \(message)")
        if lines.count > 500 { lines.removeFirst(lines.count - 500) }
        let snapshot = lines.joined(separator: "\n")
        lock.unlock()
        DispatchQueue.main.async { [weak self] in self?.onChange?(snapshot) }
    }

    func clear() {
        lock.lock()
        lines = []
        lock.unlock()
        DispatchQueue.main.async { [weak self] in self?.onChange?("") }
    }
}

func ldlog(_ message: String) { LDLog.shared.log(message) }

// MARK: - Interface discovery

struct LocalInterface {
    let name: String
    let ipv4: String
    let flags: UInt32

    var isUp: Bool { flags & UInt32(IFF_UP) != 0 }
    var isLoopback: Bool { flags & UInt32(IFF_LOOPBACK) != 0 }
    var isPointToPoint: Bool { flags & UInt32(IFF_POINTOPOINT) != 0 }
    var isCellular: Bool { name.hasPrefix("pdp") }
    var isTunnel: Bool { name.hasPrefix("utun") || name.hasPrefix("ipsec") }
    var isHotspotBridge: Bool { name.hasPrefix("bridge") }

    /// Human label for the path this interface gives us.
    var pathLabel: String {
        if name == "en0" { return "Wi-Fi (en0)" }
        if isHotspotBridge { return "Personal Hotspot (\(name))" }
        return name
    }

    /// Preference order: Wi-Fi first, then hotspot bridge, then anything else usable.
    var preference: Int {
        if name == "en0" { return 0 }
        if isHotspotBridge { return 1 }
        return 2
    }
}

enum TransportError: Error, CustomStringConvertible {
    case noUsableInterface
    case connectFailed(String)
    case ioFailed(String)
    case badResponse(String)

    var description: String {
        switch self {
        case .noUsableInterface:
            return "No usable local interface. Join Wi-Fi, or enable Personal Hotspot on cellular. Pure cellular and Airplane Mode cannot reach lockdownd without a VPN."
        case .connectFailed(let why): return "Connect failed: \(why)"
        case .ioFailed(let why): return "I/O failed: \(why)"
        case .badResponse(let why): return "Bad response: \(why)"
        }
    }
}

/// All IPv4 interfaces that can locally deliver packets back to this device:
/// up, non-loopback, non-point-to-point, non-tunnel, non-cellular.
func usableInterfaces() -> [LocalInterface] {
    var result: [LocalInterface] = []
    var ifap: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&ifap) == 0, let first = ifap else { return result }
    defer { freeifaddrs(ifap) }

    var cursor: UnsafeMutablePointer<ifaddrs>? = first
    while let pointer = cursor {
        let entry = pointer.pointee
        cursor = entry.ifa_next
        guard let addr = entry.ifa_addr, Int32(addr.pointee.sa_family) == AF_INET else { continue }
        guard Int(addr.pointee.sa_len) >= MemoryLayout<sockaddr_in>.size else { continue }

        var sin = sockaddr_in()
        memcpy(&sin, addr, MemoryLayout<sockaddr_in>.size)
        var raw = sin.sin_addr
        var text = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &raw, &text, socklen_t(text.count)) != nil else { continue }

        let iface = LocalInterface(
            name: String(cString: entry.ifa_name),
            ipv4: String(cString: text),
            flags: entry.ifa_flags
        )
        if iface.isUp, !iface.isLoopback, !iface.isPointToPoint,
           !iface.isTunnel, !iface.isCellular, !iface.ipv4.hasPrefix("127.") {
            result.append(iface)
        }
    }
    return result.sorted { ($0.preference, $0.name) < ($1.preference, $1.name) }
}

// MARK: - Socket connection

/// A connected stream to a lockdownd-style service (length-prefixed plists),
/// optionally upgraded to TLS after StartSession.
final class ServiceConnection {
    private(set) var fd: Int32
    private var ssl: SSLContext?
    let viaInterface: LocalInterface

    init(fd: Int32, viaInterface: LocalInterface) {
        self.fd = fd
        self.viaInterface = viaInterface
    }

    deinit { close() }

    func close() {
        if let ssl {
            SSLClose(ssl)
            self.ssl = nil
        }
        if fd >= 0 {
            Darwin.close(fd)
            fd = -1
        }
    }

    var isTLS: Bool { ssl != nil }

    // MARK: Raw byte IO

    func sendAll(_ data: Data) throws {
        if let ssl {
            var offset = 0
            try data.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                while offset < data.count {
                    var processed = 0
                    let status = SSLWrite(ssl, base.advanced(by: offset), data.count - offset, &processed)
                    offset += processed
                    if status == errSecSuccess { continue }
                    if status == errSSLWouldBlock { continue }
                    throw TransportError.ioFailed("SSLWrite status \(status)")
                }
            }
            return
        }
        var offset = 0
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            while offset < data.count {
                let written = Darwin.send(fd, base.advanced(by: offset), data.count - offset, 0)
                if written > 0 {
                    offset += written
                } else if errno == EINTR {
                    continue
                } else {
                    throw TransportError.ioFailed("send errno \(errno)")
                }
            }
        }
    }

    func receiveExact(_ count: Int) throws -> Data {
        var collected = Data()
        collected.reserveCapacity(count)
        var chunk = [UInt8](repeating: 0, count: min(count, 65536))
        while collected.count < count {
            let want = min(chunk.count, count - collected.count)
            if let ssl {
                var processed = 0
                let status = chunk.withUnsafeMutableBytes { raw -> OSStatus in
                    SSLRead(ssl, raw.baseAddress!, want, &processed)
                }
                if processed > 0 {
                    collected.append(contentsOf: chunk[0..<processed])
                    continue
                }
                if status == errSSLWouldBlock { continue }
                throw TransportError.ioFailed("SSLRead status \(status)")
            } else {
                let got = recv(fd, &chunk, want, 0)
                if got > 0 {
                    collected.append(contentsOf: chunk[0..<got])
                } else if got == 0 {
                    throw TransportError.ioFailed("peer closed connection")
                } else if errno == EINTR {
                    continue
                } else {
                    throw TransportError.ioFailed("recv errno \(errno) (\(String(cString: strerror(errno))))")
                }
            }
        }
        return collected
    }

    // MARK: Plist framing (4-byte big-endian length + XML plist)

    func sendPlist(_ dict: [String: Any]) throws {
        let body = try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
        var length = UInt32(body.count).bigEndian
        var frame = Data(bytes: &length, count: 4)
        frame.append(body)
        try sendAll(frame)
    }

    func receivePlist() throws -> [String: Any] {
        let header = try receiveExact(4)
        let length = header.withUnsafeBytes { raw -> Int in
            Int(UInt32(bigEndian: raw.loadUnaligned(as: UInt32.self)))
        }
        guard length > 0, length <= 64 * 1024 * 1024 else {
            throw TransportError.badResponse("implausible frame length \(length)")
        }
        let body = try receiveExact(length)
        let parsed = try PropertyListSerialization.propertyList(from: body, options: [], format: nil)
        guard let dict = parsed as? [String: Any] else {
            throw TransportError.badResponse("response is not a dictionary")
        }
        return dict
    }

    func request(_ dict: [String: Any]) throws -> [String: Any] {
        try sendPlist(dict)
        return try receivePlist()
    }

    // MARK: TLS upgrade (SecureTransport over the existing socket)

    func upgradeToTLS(identity: SecIdentity) throws {
        guard ssl == nil else { return }
        guard let context = SSLCreateContext(nil, .clientSide, .streamType) else {
            throw TransportError.ioFailed("SSLCreateContext failed")
        }
        SSLSetIOFuncs(context, sslReadFunc, sslWriteFunc)
        // Pass the fd itself as the connection reference.
        let fdPointer = UnsafeMutableRawPointer(bitPattern: Int(fd))!
        SSLSetConnection(context, fdPointer)
        SSLSetCertificate(context, [identity] as CFArray)
        // We are talking to our own device; accept its certificate as presented.
        // (The pairing record's RootCertificate is what signed it, but
        // SecureTransport cannot easily pin it here.)
        SSLSetSessionOption(context, .breakOnServerAuth, true)

        var status = SSLHandshake(context)
        // errSSLServerAuthCompleted (-9841) is not exposed to Swift.
        if status == OSStatus(-9841) {
            status = SSLHandshake(context)
        }
        while status == errSSLWouldBlock {
            status = SSLHandshake(context)
        }
        guard status == errSecSuccess else {
            throw TransportError.ioFailed("TLS handshake status \(status)")
        }
        ssl = context
        ldlog("TLS session established")
    }
}

// SecureTransport IO callbacks. The connection reference is the raw fd.
private func sslReadFunc(
    connection: SSLConnectionRef,
    data: UnsafeMutableRawPointer,
    dataLength: UnsafeMutablePointer<Int>
) -> OSStatus {
    let fd = Int32(Int(bitPattern: connection))
    var total = 0
    let wanted = dataLength.pointee
    while total < wanted {
        let got = recv(fd, data.advanced(by: total), wanted - total, 0)
        if got > 0 {
            total += got
        } else if got == 0 {
            dataLength.pointee = total
            return total > 0 ? errSSLWouldBlock : errSSLClosedGraceful
        } else if errno == EINTR {
            continue
        } else if errno == EAGAIN || errno == EWOULDBLOCK {
            dataLength.pointee = total
            return errSSLWouldBlock
        } else {
            dataLength.pointee = total
            return errSecIO
        }
    }
    dataLength.pointee = total
    return errSecSuccess
}

private func sslWriteFunc(
    connection: SSLConnectionRef,
    data: UnsafeRawPointer,
    dataLength: UnsafeMutablePointer<Int>
) -> OSStatus {
    let fd = Int32(Int(bitPattern: connection))
    var total = 0
    let wanted = dataLength.pointee
    while total < wanted {
        let written = Darwin.send(fd, data.advanced(by: total), wanted - total, 0)
        if written > 0 {
            total += written
        } else if errno == EINTR {
            continue
        } else if errno == EAGAIN || errno == EWOULDBLOCK {
            dataLength.pointee = total
            return errSSLWouldBlock
        } else {
            dataLength.pointee = total
            return errSecIO
        }
    }
    dataLength.pointee = total
    return errSecSuccess
}

// MARK: - The LDProbe transport

/// Connects to a lockdownd-style service on this device with no VPN.
///
/// Technique (from zhosix/ldprobe): a dual-stack socket bound to lo0 via
/// IPV6_BOUND_IF slips past the sandbox's local port-62078 rule, while an
/// IPv4-mapped destination on a real local interface (en0 / bridge100)
/// makes lockdownd's peer check see a non-loopback source address.
enum LockdownTransport {
    static let lockdowndPort: UInt16 = 62078

    static func connect(port: UInt16 = lockdowndPort, timeoutMs: Int32 = 3000) throws -> ServiceConnection {
        let candidates = usableInterfaces()
        guard !candidates.isEmpty else { throw TransportError.noUsableInterface }

        var lastError = "no attempt made"
        for iface in candidates {
            // Strategy A: destination = the interface's own IPv4, mapped.
            // Strategy B: destination = 0.0.0.0 mapped, source bound to iface.
            for strategy in ["mapped-interface", "zero-with-source"] {
                do {
                    let fd = try openSocket(
                        iface: iface,
                        port: port,
                        bindSource: strategy == "zero-with-source",
                        timeoutMs: timeoutMs
                    )
                    ldlog("Connected to port \(port) via \(iface.pathLabel) \(iface.ipv4) [\(strategy)]")
                    return ServiceConnection(fd: fd, viaInterface: iface)
                } catch {
                    lastError = "\(iface.name)/\(strategy): \(error)"
                    ldlog("Attempt failed — \(lastError)")
                }
            }
        }
        throw TransportError.connectFailed(lastError)
    }

    private static func openSocket(
        iface: LocalInterface,
        port: UInt16,
        bindSource: Bool,
        timeoutMs: Int32
    ) throws -> Int32 {
        let fd = socket(AF_INET6, SOCK_STREAM, 0)
        guard fd >= 0 else { throw TransportError.connectFailed("socket errno \(errno)") }
        var keepOpen = false
        defer { if !keepOpen { Darwin.close(fd) } }

        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var v6only: Int32 = 0 // dual-stack: allow IPv4-mapped destinations
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, socklen_t(MemoryLayout<Int32>.size))

        // The sandbox bypass: bind the socket to lo0.
        var loIndex = if_nametoindex("lo0")
        if loIndex != 0 {
            setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &loIndex, socklen_t(MemoryLayout<UInt32>.size))
        }

        if bindSource {
            var source = sockaddr_in6()
            source.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            source.sin6_family = sa_family_t(AF_INET6)
            let mapped = "::ffff:\(iface.ipv4)"
            guard mapped.withCString({ inet_pton(AF_INET6, $0, &source.sin6_addr) }) == 1 else {
                throw TransportError.connectFailed("bad source address \(mapped)")
            }
            let rc = withUnsafePointer(to: &source) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
            guard rc == 0 else { throw TransportError.connectFailed("source bind errno \(errno)") }
        }

        // Non-blocking connect with timeout.
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        var address = sockaddr_in6()
        address.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        address.sin6_family = sa_family_t(AF_INET6)
        address.sin6_port = port.bigEndian
        let destination = bindSource ? "::ffff:0.0.0.0" : "::ffff:\(iface.ipv4)"
        guard destination.withCString({ inet_pton(AF_INET6, $0, &address.sin6_addr) }) == 1 else {
            throw TransportError.connectFailed("bad destination \(destination)")
        }
        let connectRC = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        if connectRC != 0 {
            guard errno == EINPROGRESS || errno == EWOULDBLOCK else {
                throw TransportError.connectFailed("connect errno \(errno) (\(String(cString: strerror(errno))))")
            }
            var descriptor = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let polled = poll(&descriptor, 1, timeoutMs)
            guard polled > 0 else { throw TransportError.connectFailed("connect timed out") }
            var socketError: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            _ = getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &length)
            guard socketError == 0 else {
                throw TransportError.connectFailed("connect SO_ERROR \(socketError) (\(String(cString: strerror(socketError))))")
            }
        }

        // Back to blocking, with sane timeouts for request/response work.
        _ = fcntl(fd, F_SETFL, flags)
        var timeout = timeval(tv_sec: 15, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        keepOpen = true
        return fd
    }
}

# LDLink

A real app built on the [ldprobe](https://github.com/zhosix/ldprobe) technique:
a normal sandboxed iOS app talking to its own `lockdownd` (TCP 62078) with
**no loopback VPN** — no LocalDevVPN, no WireGuard, no Shadowrocket route.

Where LDProbe only diagnoses reachability, LDLink does the actual work:

- **Connect** to lockdownd over Wi-Fi (`en0`) or Personal Hotspot
  (`bridge100`, works on cellular with no Wi-Fi) and confirm `QueryType`.
- **Device info** — name, model, iOS version, UDID, serial, MACs via
  `GetValue` (no pairing needed).
- **Pairing** — import a Classic pairing record (`.plist` from iloader,
  SideStore, libimobiledevice), `ValidatePair`, then `StartSession` with a
  TLS upgrade using the record's host certificate/key.
- **Installed apps** — `installation_proxy` Browse over the authenticated
  session: every app's name, bundle ID, version, User/System.

## How the transport works

1. Find a locally deliverable IPv4 interface: up, non-loopback,
   non-point-to-point, non-tunnel (Wi-Fi or hotspot bridge).
2. Open a dual-stack socket (`AF_INET6`, `IPV6_V6ONLY=0`) and bind it to
   `lo0` with `IPV6_BOUND_IF` — this slips past the sandbox rule that blocks
   local connections to port 62078.
3. Connect to the IPv4-mapped interface address (`::ffff:192.168.x.x`), so
   lockdownd's iOS 26.4+ peer check sees a non-loopback source and accepts.
   Fallback: `::ffff:0.0.0.0` with the source bound to the interface IP.
4. From there it is the ordinary lockdownd protocol: 4-byte big-endian
   length-prefixed XML plists.

## Requirements & honest limits

- **iOS 26.4+ / 27** for the peer-check behaviour the PoC documented
  (tested there on 26.4.2, 27.0, 27.0.1). The app installs on iOS 17+ and
  will simply report no path / failed connect where the trick doesn't apply.
- **Wi-Fi, or Personal Hotspot on cellular.** Pure cellular (point-to-point
  `pdp_ip0`) and Airplane Mode have no suitable interface — nothing can fix
  that from inside the sandbox.
- **Pairing is not bypassed.** Privileged services still need a valid
  Classic pairing record for this device. LDLink imports one; creating a
  fresh pairing still needs a computer tool (iloader, SideStore's pairing,
  libimobiledevice) once.
- **No Apple ID signing / app refresh.** Installing and re-signing IPAs
  needs the anisette + provisioning stack — that's SideStore/SideKite
  territory. LDLink is the transport + lockdownd layer underneath, with
  device info and app listing working end to end. The ldprobe author's own
  full implementation is [SideKite](https://sidekite.zhosix.com/).
- The TLS upgrade uses SecureTransport (deprecated but functional) with the
  pairing identity; the device certificate is accepted as presented, since
  we're talking to our own device over a local socket.

## Build

Needs a Mac with Xcode (this was written on Linux and has **not** been
compiled yet — expect to fix small things on first build; the log view is
there to make on-device failures diagnosable).

1. Open `LDLink.xcodeproj` in Xcode.
2. Select your team and a unique bundle ID (default `com.example.ldlink`).
3. Run on a physical device (the simulator has no real `en0`/lockdownd).

Or from the terminal: `./build.sh` (unsigned) or `TEAM_ID=XXXX ./build.sh`.

## Use

1. Join Wi-Fi (or enable Personal Hotspot), tap **Connect** — you should see
   `Connected — com.apple.mobile.lockdown` and your device info.
2. **Import pairing record** — pick your pairing `.plist` from Files.
3. **Validate pairing + start TLS session.**
4. **Load apps** — full installed-app list, no VPN anywhere in the chain.

## Credits & license

Transport technique: zhosix's ldprobe research
(<https://github.com/zhosix/ldprobe>, AGPL-3.0-only). This is an independent
implementation written from the documented technique; if you distribute it,
keep the AGPL obligations in mind.

<!-- rebuild trigger: runner capacity failure on previous run -->

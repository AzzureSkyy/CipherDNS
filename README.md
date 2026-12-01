# CipherDNS

Personal Windows tray app for encrypted DNS using the DNSCrypt protocol.
It runs the official [dnscrypt-proxy](https://github.com/DNSCrypt/dnscrypt-proxy) engine
(ISC licence) and lets you pick a DNSCrypt service from a list.

## Download
**[Get the Windows installer: CipherDNS-Setup-1.1.0.0.exe (latest release)](https://github.com/AzzureSkyy/CipherDNS/releases/latest)**

Self-contained (no .NET needed), lets you choose the install folder, and puts an uninstaller (`unins000.exe`) in it.
The installer is a release download and is not stored in the source tree; the folders in this repo are source code only.
It isn't code-signed, so Windows SmartScreen may warn about an unknown publisher (More info > Run anyway).
SHA-256 of 1.1.0: `77BA853EB22698F1CA962F940EC96828C6EB08894A31BAA9D88FDAAA67677D7D`.

## Services
| Service | Type |
|---|---|
| Quad9 (malware blocking / no filtering) | Security / Privacy |
| AdGuard (ads + trackers / Family / no filtering) | Ad blocking / Family / Privacy |
| CleanBrowsing (Security / Adult / Family) | Security / Family |
| Cisco OpenDNS | Security |
| Scaleway (France / Amsterdam / Safe) | Privacy / Security |
| DNSCrypt.ca, Plan9 DNS, Serbica, DCT | Privacy |
| dnscry.pt (North America / Europe / Asia-Pacific) | Privacy |
| Automatic | Fastest no-log, DNSSEC DNSCrypt server |

Edit `Providers.cs` to add more; names come from the official
[public resolvers list](https://dnscrypt.info/public-servers).

## What it does
- **Connect:** writes a throwaway config to `%TEMP%\CipherDNS`, starts the engine on `127.0.0.1:53`,
  and only once the engine reports a live server saves each adapter's DNS settings and points Windows DNS at it.
  If the engine fails to start or dies, Windows DNS is left alone / restored automatically.
- **Disconnect / Quit:** stops the engine, restores the saved DNS settings and deletes the temp files.
- **VPN-proof DNS:** every active adapter (including any VPN's) is pointed at the engine and re-checked on
  network changes and every few seconds. "Lock DNS" also adds a catch-all Windows name-resolution policy so all
  lookups go to the engine whatever a VPN sets, plus a best-effort firewall rule blocking other plain DNS
  (some third-party firewalls stop Windows from enforcing it; the log says which case applies).
- **TCP/IP fingerprint masking** (on by default, checkbox): once connected, sets the initial TTL/hop limit to 64
  and turns on TCP timestamps, so outgoing connections no longer look like stock Windows (TTL 128, no timestamps)
  to p0f-style fingerprinting sites. A VPN doesn't hide this because it forwards your TCP packets unchanged.
  Originals are saved in `%TEMP%` and restored on disconnect/quit, or on the next launch after a crash.
  Limits: the TCP option *order*, SYN window size and MSS are fixed by the Windows kernel (changing them needs a
  packet-rewriting driver), so this makes the fingerprint generic/inconsistent rather than a perfect impersonation,
  and a site comparing it with your browser's User-Agent could notice the mismatch.
- **HTTP header scrubbing** (on by default, checkbox): a small local proxy on `127.0.0.1` (random port) is set as the
  per-user Windows proxy. For plain-HTTP requests it replaces `User-Agent` and `Accept-Language` with a random
  one of **25 built-in desktop identities** (Safari / Chrome / Edge / Firefox / Opera on macOS, Linux and ChromeOS;
  never your real Windows, never mobile, English variants only so sites keep working). They are dealt as a **shuffled
  sequence**: each new site gets the next identity, all 25 are used once before any repeats, and the order is reshuffled
  from a cryptographic random generator each round (and at every connect). A site keeps its identity for the whole
  session, because changing it between requests breaks logins; different sites (including third-party CDNs) can see
  different identities.
  It also removes Client Hints (`Sec-CH-*`, `Device-Memory`, ...), `Via`, `Forwarded`, `X-Forwarded-For`,
  `X-Real-IP`, `From` and any cross-site `Referer`. LAN and loopback addresses bypass it. Your previous proxy
  settings are saved in `%TEMP%` and restored on disconnect/quit, or on the next launch after a crash; if another
  proxy or PAC script is already configured, scrubbing is skipped rather than overriding it.
- **HTTPS scrubbing** (checkbox "Also scrub HTTPS"; on by default only if the installer's root certificate is installed,
  otherwise off): HTTPS headers are encrypted end to end, so scrubbing them means decrypting locally.
  - **Installer certificate** (optional installer task): the installer generates a **local root certificate on your PC**
    (never shipped, so no two installs share a key), trusts it machine-wide, and the uninstaller removes it. Its key is
    non-exportable in the machine key store (only SYSTEM and Administrators can use it), it is valid for **10 years**
    (back-dated one day so a slow clock can't reject it, renewed automatically within a year of expiry), and the
    installer verifies a real certificate chain against Windows before finishing. It also sets Firefox's
    `ImportEnterpriseRoots` policy so Firefox trusts it (only if you have no such policy already; removed on uninstall).
    Nothing is sent anywhere.
  - **Without the installer certificate**, CipherDNS makes a **session-only local certificate
    authority** instead: its private key is memory-only and **non-exportable** (even code inside the process can't copy it out),
  and its public certificate is trusted for your user account only (Windows asks you to confirm each time). It is
  removed on disconnect or on the next launch after a crash. The CA lasts 12 hours (decryption stops 15 minutes before
  expiry until you reconnect) and per-site certificates last 2 hours and are re-issued hourly. Windows' TLS stack can't
  use memory-only keys, so per-site certificates use a temporary, non-exportable named key in your user key store,
  deleted on disconnect or crash recovery. While HTTPS scrubbing is on, CipherDNS also **hardens its own process**: it
  denies other processes memory-read, memory-write, thread-creation, handle-duplication and suspend access, blocks
  loading unsigned/remote/low-integrity DLLs, and disables legacy extension points (set `CIPHERDNS_NO_HARDEN=1` to
  skip; skipped automatically under a debugger). This stops ordinary malware; it cannot stop SYSTEM, debug-privileged
  tools or kernel drivers. Nothing is sent anywhere; the proxy re-encrypts to the real site and
  **rejects** bad real-site certificates instead of accepting them. These are never decrypted: banks, brokerages,
  crypto exchanges, password managers, `.gov`/`.mil`, health sites, Microsoft/Google/Apple sign-in, Windows Update,
  Norton/Gen services and IP-address hosts, and any site whose client rejects the local certificate (certificate
  pinning) is added to that list for the session. Limits: while it is on, a program with SYSTEM or kernel-level access
  could still abuse the local certificate authority; each request uses its own connection (HTTP/1.1), so pages load a bit slower; Chrome,
  Edge, Opera and Brave use the Windows certificate store; Firefox keeps its own (the installer sets the policy; for a
  manual setup enable `security.enterprise_roots.enabled` in `about:config`). Tested against Edge, Chrome and Firefox
  (Opera and Comet are Chromium-based and use the same store); Windows may block or warn about the root
  certificate if security software objects.
  Header scrubbing does not change what JavaScript can read (canvas, fonts, screen, GPU); for that use a browser built
  for it (Firefox `privacy.resistFingerprinting`, Brave, Tor Browser).
  Only apps that honour the Windows proxy setting (browsers, most desktop apps) are affected.
- **GPU spoofing** (on by default, checkbox "Spoof GPU details"): pages read your graphics card through JavaScript
  (WebGL and WebGPU), not through headers. CipherDNS inserts a small script at the top of HTML pages it can read (plain
  HTTP, plus HTTPS when HTTPS scrubbing is on) that makes the browser report an **older GPU** instead of the real one.
  There are 26-32 models per OS (Intel HD/UHD/Iris, AMD Radeon HD/R7/R9/RX/Pro, NVIDIA GeForce 300-10 series; macOS,
  Linux and ChromeOS pools, chosen to match the random browser identity, written the way that browser formats them).
  They are handed out as a **shuffled sequence** per OS: each new site gets the next model for the OS of its identity,
  every model is used once before any repeats, and the order is reshuffled from a cryptographic random generator each
  round. A site keeps its model for the whole session so nothing looks broken. The script is allowed through a page's Content-Security-Policy by adding its
  own hash (other rules are untouched), makes the patched functions look native, and removes itself after running.
  Limits: only the reported names change (texture limits and extension lists still describe the real GPU); dedicated
  workers, pages whose policy is set with a `<meta>` tag, and Safari-style identities (which only ever report "Apple GPU")
  show no rotation; WebGPU adapter info is also replaced but WebGPU limits are real.
- Nothing is stored in AppData and the last-used service is not remembered. The `--tray` logon start
  always connects to Automatic (retrying a few times if the network isn't up yet).
- Closing the window keeps it running in the tray. On start-up it restores DNS left over from a crash
  and stops any orphaned engine still holding port 53.
- **Crash guard**: while connected, a tiny separate `CipherDNS.exe --guard <pid>` process waits for the app. If the app is
  killed or crashes, the guard restores DNS, the proxy and TCP settings within a few seconds, so the internet never stays
  broken. (A normal quit restores everything itself; a newly started copy repairs leftovers on launch.) Every DNS-cache flush
  and helper command has a time limit so a hung Windows tool can't freeze the app.
- Command-line modes (used by the installer): `--cleanup` (stop the running copy and restore Windows;
  `--remove-startup` also drops the logon task), `--enable-startup`, `--install-ca`, `--remove-ca`, `--check-ca`.
- Optional: put `public-resolvers.md` and `public-resolvers.md.minisig` in `engine\` to seed the resolver list.
- Requires administrator rights (port 53 and adapter DNS changes).

## Setup
Requires 64-bit Windows 10/11 and the .NET 10 SDK (`global.json` pins SDK 10).
```
dotnet build -c Release
```
The build downloads the pinned, SHA-256-verified `dnscrypt-proxy` engine into `engine\` if it is missing
(or run `get-engine.ps1` yourself). Run `bin\Release\net10.0-windows\CipherDNS.exe`.

To run on a machine without .NET installed, publish a self-contained build:
```
dotnet publish -p:PublishProfile=win-x64
```
Copy `bin\publish\win-x64\` (the exe plus `engine\`) anywhere.

### Installer
`installer\build-installer.ps1` (scripts in the `installer\` folder) publishes the app and builds `bin\installer\CipherDNS-Setup-<version>.exe` with
[Inno Setup 6](https://jrsoftware.org/isinfo.php) (free; install it first). The installer lets you choose the install
folder, can add a desktop shortcut, start-at-sign-in and the local root certificate (Firefox policy included), and puts
`unins000.exe` in the install folder. Installing over a running copy, or uninstalling, first stops it and restores
Windows DNS/proxy/TCP settings; uninstalling also removes the certificate and its key. Silent install:
`CipherDNS-Setup-<version>.exe /VERYSILENT /DIR="D:\Apps\CipherDNS"`. Silent installs also accept `/rootca=0` (skip the local root certificate), `/desktopicon=1` and `/startup=1`.

Starting checks give clear errors instead of failing silently: missing engine files, or another program
already using 127.0.0.1:53 (the owning process is named). IPv6 loopback (`::1`) is used only if the machine has it.

If you use an outbound-blocking firewall, allow `engine\dnscrypt-proxy.exe` for **TCP and UDP**.


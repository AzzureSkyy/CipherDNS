# CipherDNS

Personal Windows tray app for encrypted DNS using the DNSCrypt protocol.
It runs the official [dnscrypt-proxy](https://github.com/DNSCrypt/dnscrypt-proxy) engine
(ISC licence) and lets you pick a DNSCrypt service from a list.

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
  never your real Windows, never mobile, English variants only so sites keep working). The identity is picked once
  per connection session and kept for the whole session, because changing it per request breaks logins.
  It also removes Client Hints (`Sec-CH-*`, `Device-Memory`, ...), `Via`, `Forwarded`, `X-Forwarded-For`,
  `X-Real-IP`, `From` and any cross-site `Referer`. LAN and loopback addresses bypass it. Your previous proxy
  settings are saved in `%TEMP%` and restored on disconnect/quit, or on the next launch after a crash; if another
  proxy or PAC script is already configured, scrubbing is skipped rather than overriding it.
- **HTTPS scrubbing** (off by default, checkbox "Also scrub HTTPS"): HTTPS headers are encrypted end to end, so
  scrubbing them means decrypting locally. When you opt in, CipherDNS makes a **session-only local certificate
  authority**: its private key is memory-only and **non-exportable** (even code inside the process can't copy it out),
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
  Edge and Brave use the Windows certificate store, but Firefox keeps its own (enable
  `security.enterprise_roots.enabled` in `about:config`; not verified here); Windows may block or warn about the root
  certificate if security software objects.
  Header scrubbing does not change what JavaScript can read (canvas, fonts, screen, GPU); for that use a browser built
  for it (Firefox `privacy.resistFingerprinting`, Brave, Tor Browser).
  Only apps that honour the Windows proxy setting (browsers, most desktop apps) are affected.
- Nothing is stored in AppData and the last-used service is not remembered. The `--tray` logon start
  always connects to Automatic (retrying a few times if the network isn't up yet).
- Closing the window keeps it running in the tray. On start-up it restores DNS left over from a crash
  and stops any orphaned engine still holding port 53.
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

Starting checks give clear errors instead of failing silently: missing engine files, or another program
already using 127.0.0.1:53 (the owning process is named). IPv6 loopback (`::1`) is used only if the machine has it.

If you use an outbound-blocking firewall, allow `engine\dnscrypt-proxy.exe` for **TCP and UDP**.


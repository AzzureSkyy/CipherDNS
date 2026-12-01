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
  per-user Windows proxy for the `http` scheme only. For plain-HTTP requests it replaces `User-Agent`
  (a common Linux/Firefox string, consistent with the TTL mask) and `Accept-Language`, and removes Client Hints
  (`Sec-CH-*`, `Device-Memory`, ...), `Via`, `Forwarded`, `X-Forwarded-For`, `X-Real-IP`, `From` and any cross-site
  `Referer`. LAN and loopback addresses bypass it. Your previous proxy settings are saved in `%TEMP%` and restored on
  disconnect/quit, or on the next launch after a crash; if another proxy or PAC script is already configured, scrubbing
  is skipped rather than overriding it.
  Limits: **HTTPS is end-to-end encrypted, so its headers cannot be changed from outside and CipherDNS deliberately
  doesn't decrypt it** (that would need a root certificate and break pinned apps). For HTTPS header/browser
  fingerprinting use a browser built for it (Firefox `privacy.resistFingerprinting`, Brave, Tor Browser).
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


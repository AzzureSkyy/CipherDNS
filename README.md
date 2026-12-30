# CipherDNS

Personal Windows tray app for encrypted DNS using the DNSCrypt protocol.
It runs the official [dnscrypt-proxy](https://github.com/DNSCrypt/dnscrypt-proxy) engine
(ISC licence) and lets you pick a DNSCrypt service from a list.

## Download
**[Get the Windows installer: CipherDNS-Setup-1.1.5.0.exe (latest release)](https://github.com/AzzureSkyy/CipherDNS/releases/latest)**
Also an included bad USB powershell auto installer, my Norton temporarily flags Cipher but clears it,thats only because 
the program is unsigned, has no viral content of my knowledge, in this personal distribution.
Self-contained (no .NET needed), lets you choose the install folder, and puts an uninstaller (`unins000.exe`) in it.
The installer is a release download and is not stored in the source tree; the folders in this repo are source code only.
It isn't code-signed, so Windows SmartScreen may warn about an unknown publisher (More info > Run anyway).
SHA-256 of 1.1.5: `08EC16D95F33F884D2F87C2A5C3D619240EB46243862C902015733F162737FB3`.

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
- **Background WSL DNS:** WSL 2 distributions can inherit CipherDNS through Windows DNS tunneling, even when
  their terminals and remote desktops are closed. Set `dnsTunneling=true` under `[wsl2]` in `%USERPROFILE%\.wslconfig`
  and keep `generateResolvConf` enabled (the default) in each distro's `/etc/wsl.conf`. New WSL settings take effect
  after WSL restarts; do not shut down WSL while it is doing important work. Keep CipherDNS connected in the tray;
  Disconnect / Quit restores normal Windows DNS, which tunneled WSL lookups then inherit too. No LAN DNS listener
  or separate Linux daemon is needed. The **Test** button also checks every currently running distro without starting
  stopped ones. `CipherDNS.exe --test-wsl` provides the same checks with exit code 0 for success and 1 for failure
  (redirect stdout to capture output from this GUI executable). Successful resolution alone does not prove DNS encryption.
  Custom Linux resolvers, containers with their own DNS, and browser DNS-over-HTTPS can bypass the tunnel; the Windows
  HTTP/HTTPS proxy, application exceptions, and browser identity features are not automatically applied to Linux apps.
- **TCP/IP fingerprint limitation:** CipherDNS leaves the native Windows TCP stack unchanged. Windows cannot reliably
  impersonate macOS or iOS SYN behavior without a packet-rewriting driver or an Apple-based remote exit. Older builds'
  TTL-64/timestamp approximation was ambiguous and could be identified as Android or Linux, so this release restores
  any saved legacy TCP settings at startup instead of applying that mask. Browser headers and JavaScript still report
  only macOS or iOS, but a p0f-style detector can separately identify the underlying Windows TCP stack.
- **HTTP header scrubbing** (on by default, switch): a small local proxy on `127.0.0.1` (random port) is set as the
  per-user Windows proxy. For plain-HTTP requests it replaces `User-Agent` and `Accept-Language` with a random
  one of **18 built-in identities** (Safari / Chrome / Edge / Firefox / Opera on macOS and Safari / Chrome / Firefox / Edge on
  iOS; never Android, Windows, Linux or ChromeOS; iOS identities are phones, so sites may serve their mobile layout;
  English variants only so sites keep working). They are dealt as a **shuffled sequence**: each new site gets the next identity,
  all 18 are used once before any repeats, and the order is reshuffled

  from a cryptographic random generator each round (and at every connect). A site keeps its identity while you are
  using it, because changing it between requests breaks logins; once a site has had no requests for **30 minutes**, its
  next visit is dealt a fresh identity (with a matching GPU and screen), so a PC that stays connected for days does not
  show the same device to the same site forever. **New identities** (button and tray menu) re-deals every site at once.
  Different sites (including third-party CDNs) can see different identities.
  It also removes Client Hints (`Sec-CH-*`, `Device-Memory`, ...), `Via`, `Forwarded`, `X-Forwarded-For`,
  `X-Real-IP`, `From` and any cross-site `Referer`. LAN and loopback addresses bypass it. Your previous proxy
  settings are saved in the registry (`HKCU\Software\CipherDNS\ProxyBackup`) and restored on disconnect/quit, or on the
  next launch after a crash. Because Windows can end the app before it finishes cleaning up at shutdown/restart, a one-shot
  `RunOnce` entry (`%LOCALAPPDATA%\CipherDNS\restore-proxy.cmd`, no elevation needed) puts the proxy back at the next
  logon if it still points at that session's port, and the app itself switches off any dead `127.0.0.1` proxy of its own it
  finds at start-up even when the backup is gone. If another proxy or PAC script is configured, scrubbing is skipped rather
  than overriding it.
- **HTTPS scrubbing** (switch "Also scrub HTTPS"; on by default only if the installer's root certificate is installed,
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
  could still abuse the local certificate authority; each request uses its own connection (HTTP/1.1), so pages load a bit slower. Chrome,
  Edge, Opera, Brave, Comet and Perplexity use the Windows certificate store. Firefox-family HTTPS is rewritten only when
  its `ImportEnterpriseRoots` policy confirms that it trusts the Windows store; Setup enables that policy with the local
  certificate and leaves Firefox HTTPS encrypted if an existing policy disables it. Windows may block or warn about the root
  certificate if security software objects.
  Header scrubbing does not change what JavaScript can read (canvas, fonts); the screen, GPU and OS values are covered
  by the GPU / screen / OS spoofing below. For the rest use a browser built
  for it (Firefox `privacy.resistFingerprinting`, Brave, Tor Browser).
  Only apps that honour the Windows proxy setting (browsers, most desktop apps) are affected.
- **Browser identity, GPU and screen spoofing** (identity always on for scrubbed pages; GPU/screen details have their own switch): pages read your graphics
  card, monitor and OS through JavaScript (WebGL / WebGPU, `screen.*`, `navigator.*`), not through headers. CipherDNS
  inserts a small script at the top of HTML pages it can read (plain
  HTTP, plus HTTPS when HTTPS scrubbing is on) that makes the browser report a **different GPU, monitor and OS** than the real ones.
  - **GPU**: macOS has 27 models (Intel HD/UHD/Iris, AMD Radeon, NVIDIA GeForce) and iOS has 7 Apple chips; chosen to
    match the random browser identity, written the way that browser formats them.
  - **Screen / monitor**: `screen.width`, `height`, `availWidth`, `availHeight`, `colorDepth`, `pixelDepth` and
    `devicePixelRatio` come from a pool of Mac displays (16 sizes) or iPhone screens (10), matching the identity's OS.
  - **OS**: `navigator.userAgent`, `appVersion`, `platform`, `vendor`, `maxTouchPoints` and `oscpu` match the identity so
    they agree with the headers. Chromium Client Hints (`navigator.userAgentData`) report a matching macOS platform for
    Chromium identities, or are hidden for Safari/iOS identities, instead of leaking Windows.
  Each one is handed out as a **shuffled sequence** per OS: each new site gets the next entry for the OS of its identity,
  every entry is used once before any repeats, and the order is reshuffled from a cryptographic random generator each
  round. A site keeps its values while it is in use (changing them between page loads would look broken) and gets new ones after 30 idle minutes, in step with its identity. The script is allowed through a page's Content-Security-Policy by adding its
  own hash (other rules are untouched), makes the patched functions look native, and removes itself after running.
  - **Browser location**: when "Obfuscate browser location" is on, page JavaScript receives a fresh cryptographically generated
    latitude, longitude and accuracy for every injected document through both `navigator.geolocation` and the
    `Geolocation` prototype (`getCurrentPosition`, `watchPosition` and `clearWatch`). This is not a finite city list: each
    coordinate is generated from random 64-bit components, giving an effectively inexhaustible space of possible locations.
    Google Maps and similar Maps-style calls cannot retain the native geolocation object. Geolocation permission queries
    consistently report granted. It never reads or changes Windows Location Services, adapters, DNS, network settings, GPS or
    the computer's actual location. Turning the switch off leaves the browser's native geolocation methods and permission result
    untouched. The position is only injected into readable HTTP pages and HTTPS pages when HTTPS scrubbing is enabled.
    Edge, Chrome, Brave, Opera, Comet and Perplexity use the Chromium path; Firefox uses the same standard APIs but also needs
    the trusted-certificate policy described above. Browsers or pages that reject the local certificate, use a separate proxy,
    avoid the Windows proxy, or derive location from the network/IP instead of browser geolocation are not covered; preventing
    IP-based location requires a remote egress/VPN location, not JavaScript injection. A true Windows-wide override is not
    exposed to ordinary unpackaged desktop apps: Microsoft's `GeolocationProvider` requires a packaged `runFullTrust`
    capability and a Limited Access Feature token. CipherDNS therefore does not pretend that a browser switch changes Windows
    Location Services, GPS devices, Wi-Fi positioning, or every native application.
  Limits: only the reported names and values change (texture limits, extension lists, window size, media queries and
  touch events still describe the real device); dedicated
  workers, pages whose policy is set with a `<meta>` tag, and Safari-style identities (which only ever report "Apple GPU")
  show no GPU rotation; WebGPU adapter info is also replaced but WebGPU limits are real.
- **Telemetry and ad targeting** (on by default, switch "Block telemetry / ad targeting and randomize device IDs"):
  - **DNS blocklist**: about 90 rules are written to `blocked-names.txt` and loaded by dnscrypt-proxy, so lookups for
    non-essential Windows diagnostics (`telemetry.microsoft.com`, `events.data.microsoft.com`, ...), NVIDIA experience telemetry,
    ad exchanges, ad-ID / device-graph services, session-recording and measurement tools and mobile ad SDKs are refused.
    Windows Update, driver downloads, sign-in, licensing and Store hosts are deliberately **not** listed. This covers every
    app that uses the DNS, not just browsers.
  - **Device-ID randomizing** (needs the local proxy, so HTTP, plus HTTPS when HTTPS scrubbing is on): advertising IDs in query strings
    (`idfa`, `gaid`, `aaid`, `adid`, `android_id`, `device_id`, ...) are replaced with random values of the same shape
    (UUID, hex or digits; all-zero "limit ad tracking" IDs are kept). Device details (`sr`, `sw`, `sh`, `dpr`, `os`, `os_version`,
    `device_model`, `device_make`, ...) are rewritten to match the spoofed identity and screen. Tracking headers
    (`X-Client-Data`, `X-UIDH`, `X-MSISDN`, ...) are dropped, and `X-Advertising-Id`, `X-Device-Id`, `X-Device-Model`, etc. are randomized.
    A site keeps the same fake ID for the whole session and gets a different one from other sites, so sites can't be linked
    by ID; everything is regenerated when you reconnect.
  - Limits: POST bodies and ID values stored in cookies or JavaScript are not rewritten; apps that use hard-coded IPs or their
    own DNS-over-HTTPS bypass the blocklist; a site that ties a login or "remember this device" to a device ID may ask you to verify again.
- **Network speed tuning** (off by default, switch "Network speed tuning (nettune)"; based on the `nettune` project): works on any
  PC and any adapter brand, independent of the DNS connection. For every connected physical adapter it applies the settings
  the driver actually offers and skips the rest:
  - system-wide: TCP auto-tuning Normal, scaling heuristics off, receive segment coalescing on;
  - Wi-Fi: MIMO power save off, preferred band 6/5 GHz, throughput booster on, lowest roaming aggressiveness, highest transmit
    power, newest wireless mode, 5/6 GHz channel width Auto;
  - all adapters: Energy-Efficient Ethernet and selective suspend off, "allow the computer to turn off this device" off;
  - the wireless adapter power plan setting set to Maximum Performance.

  Your original values are saved in `%TEMP%\CipherDNS\nettune-backup.txt` before anything changes and put back when you switch
  it off, quit, after a crash (the crash guard) or on the next launch. Unlike the original scheduled task it is therefore not
  permanent. While on, it is re-applied every 30 minutes and shortly after a network change. The `--tray` logon start turns it
  on automatically. Some driver options may need the adapter to reconnect before they take effect.
- **Smart app handling** (on by default, switch "Smart apps"): the Windows proxy is seen by every program that honours it, not
  only browsers, and programs like the Apple TV app, games, launchers and video-call apps break when their headers or
  certificates are touched. CipherDNS therefore looks up which program owns each proxy connection and decides per program:
  - **Chrome, Edge, Brave, Vivaldi, Opera, Chromium, Thorium, Arc, Comet (Perplexity), Perplexity, Internet Explorer**: fully scrubbed (headers, HTTPS decryption, spoofing);
  - **Firefox and its forks** (LibreWolf, Waterfox, Floorp, Zen, ...): fully scrubbed when Firefox enterprise-root trust is enabled; otherwise plain HTTP is scrubbed and HTTPS is left encrypted;
  - **every other program, and any connection whose program can't be identified**: passed through untouched;
  - **known streaming and call sites** (Apple TV / Music, Netflix, YouTube, Disney+, Prime Video, Max, Hulu, Peacock, Paramount+, Twitch,
    Spotify, Plex, Crunchyroll, Tubi, Pluto, Fubo, Vimeo, Zoom, Webex, ...) are passed through even from a browser, so video keeps working.
  With the switch off every program is scrubbed (except untrusted Firefox-family HTTPS and your exceptions). **App exceptions...** lists the programs
  that have used the proxy and the ones running now, and lets you tick any program (or type a name) that must never be scrubbed.
  The list is the one thing CipherDNS remembers: it is kept in `HKCU\Software\CipherDNS` (value `LeaveAlone`) and is not touched by cleanup.
  The DNS blocklist can't tell programs apart (DNS has no idea which program asked), so it applies to everything; it blocks ad and
  tracker domains only, not the streaming services themselves.
  **Microsoft Store apps** (such as the Apple TV app) run in a sandbox that Windows stops from reaching a proxy on `127.0.0.1`, so with
  the proxy on they would not connect at all. In smart mode the streaming domains are therefore added to the Windows proxy bypass list
  (those apps and browsers connect to them directly), and installed streaming Store apps (Apple TV, iCloud, Netflix, Spotify, Disney+, Prime Video,
  Crunchyroll, ...) get a temporary loopback exemption (`CheckNetIsolation`) so any other connection they make reaches the proxy and is passed
  through. Only exemptions CipherDNS added are removed again, on Disconnect, quit or crash cleanup.
- **Proxy safety**: the local proxy keeps accepting connections after a transient socket error, tries IPv4 addresses before IPv6, and is
  health-checked every few seconds; if it stops answering it is restarted, and if that fails the Windows proxy setting is removed
  so your browser keeps working. As a last resort, Disconnect / cleanup resets any adapter left pointing only at `127.0.0.1` back to automatic DNS.
- **Switches apply live**: every switch takes effect immediately while connected, with no disconnect or reconnect. Turning IPv6 blocking or
  the telemetry blocklist on or off restarts the DNS engine in place (DNS lookups pause for a second or two; Windows DNS stays pointed at it);
  the rest (DNS lock, HTTP/HTTPS scrubbing, spoofing, browser location, smart apps, device-ID randomizing, network tuning) change without any pause.
- All options are on/off switches in the window (hover for the full description).
- Nothing is stored in AppData and the last-used service is not remembered (the only saved settings are the app exceptions list above and,
  while the header proxy is on, the proxy backup / logon safety net described there). The `--tray` logon start
  always connects to Automatic (retrying a few times if the network isn't up yet).
- Closing the window keeps it running in the tray. On start-up it restores DNS and proxy settings left over from a crash
  and stops any orphaned engine still holding port 53. At Windows shutdown / restart the proxy setting is undone first (it is
  an instant registry change) and Windows is told why the app needs a moment, so the slower DNS / tuning restores can finish.
- **Crash guard**: while connected, a tiny separate `CipherDNS.exe --guard <pid>` process waits for the app. If the app is
  killed or crashes, the guard restores DNS, the proxy and TCP settings within a few seconds, so the internet never stays
  broken. (A normal quit restores everything itself; a newly started copy repairs leftovers on launch.) Every DNS-cache flush
  and helper command has a time limit so a hung Windows tool can't freeze the app.
- **Auto-restart**: once you connect, CipherDNS keeps you connected. If the engine stops, fails to start, or the window hits an
  unexpected error, it disconnects, clears its temp data (`%TEMP%\CipherDNS`) and reconnects to the same service from scratch,
  retrying after 3, 6, 12 ... up to 60 seconds. Disconnect or Quit stops this. If the whole app crashes while connected, the
  guard restores DNS, clears the temp data and starts CipherDNS again (up to 5 times in a row); quitting normally, ending it in
  Task Manager, or an installer upgrade does not restart it.
- The engine's "Hot reload is disabled" notice is harmless (the config is rewritten on every connect) and is hidden from the log.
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


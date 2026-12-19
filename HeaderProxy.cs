using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;

namespace CipherDNS;

/// <summary>
/// Local HTTP proxy that scrubs identifying request headers (User-Agent, Accept-Language, Client Hints, cross-site
/// Referer, Via / X-Forwarded-For ...) and replaces the browser identity with a random one per session.
/// Plain HTTP is always scrubbed. HTTPS is scrubbed only when the user opts in to the session-only local certificate
/// (see <see cref="MitmCa"/>); otherwise it is tunnelled untouched. Banks, password managers, update services and
/// anything that rejects the local certificate are never decrypted.
/// The previous per-user proxy settings are kept in the registry (HKCU\Software\CipherDNS) and restored on disconnect, on the
/// next launch after a crash, or by a one-shot logon script if Windows was shut down before the app could clean up.
/// </summary>
static class HeaderProxy
{
    const string SettingsKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const string BackupKey = @"Software\CipherDNS\ProxyBackup";
    const string RunOnceKey = @"Software\Microsoft\Windows\CurrentVersion\RunOnce";
    const string RunOnceName = "CipherDNS-ProxyRestore";
    const string BaseBypass = "<local>;localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;" +
                          "172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;169.254.*";

    // In smart mode streaming services skip the proxy entirely, so apps that must not be touched connect directly.
    static string CurrentBypass => smartApps ? BaseBypass + ";" + AppRules.BypassList : BaseBypass;

    static readonly string LegacyBackupPath = Path.Combine(Path.GetTempPath(), "CipherDNS", "proxy-backup.txt");
    static readonly string RestoreScriptPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CipherDNS", "restore-proxy.cmd");
    static readonly System.Text.RegularExpressions.Regex OurServerPattern =
        new(@"^http=127\.0\.0\.1:(\d{1,5})(?:;https=127\.0\.0\.1:\1)?$", System.Text.RegularExpressions.RegexOptions.Compiled);
    static readonly HashSet<string> Drop = new(StringComparer.OrdinalIgnoreCase)
    {
        "Via", "Forwarded", "From", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP", "X-Client-IP",
        "Client-IP", "True-Client-IP", "X-Originating-IP", "X-Wap-Profile", "X-Device-User-Agent", "Save-Data",
        "Device-Memory", "Viewport-Width", "Width", "DPR", "Downlink", "ECT", "RTT", "Keep-Alive", "Host",
    };

    // Never decrypted: sign-in, money, health, password managers, OS / security-software services.
    static readonly string[] NeverDecryptSuffixes =
    [
        "gov", "mil", "paypal.com", "venmo.com", "chase.com", "wellsfargo.com", "bankofamerica.com", "citi.com",
        "capitalone.com", "americanexpress.com", "discover.com", "fidelity.com", "schwab.com", "vanguard.com",
        "coinbase.com", "binance.com", "kraken.com", "robinhood.com", "1password.com", "bitwarden.com", "lastpass.com",
        "dashlane.com", "keepersecurity.com", "proton.me", "protonmail.com", "mychart.org", "windowsupdate.com",
        "update.microsoft.com", "delivery.mp.microsoft.com", "login.live.com", "login.microsoftonline.com",
        "accounts.google.com", "appleid.apple.com", "norton.com", "gendigital.com", "nortonlifelock.com",
    ];
    static readonly string[] NeverDecryptKeywords = ["bank", "health", "medical", "patient", "mychart"];

    static readonly object gate = new();
    static readonly ConcurrentDictionary<string, byte> pinned = new(StringComparer.OrdinalIgnoreCase);
    static TcpListener? listener;
    static CancellationTokenSource? cts;
    static MitmCa.Authority? authority;
    static int expiredLogged;
    static bool spoofGpu;
    static bool obfuscateIds;
    static bool obfuscateLocation;
    static bool smartApps = true;
    static int probeFailures;
    static Action<string>? log;
    static string ourServer = "";

    public static bool IsRunning => listener != null;

    static string ServerString(MitmCa.Authority? ca, int port) =>
        ca != null ? $"http=127.0.0.1:{port};https=127.0.0.1:{port}" : $"http=127.0.0.1:{port}";

    public static void Start(Action<string>? logger, bool decryptHttps = false, bool spoofGpuDetails = false, bool obfuscateDeviceIds = false, bool smart = true, bool obfuscateBrowserLocation = true)
    {
        lock (gate)
        {
            if (listener != null) { EnsureApplied(); return; }
            log = logger;
            spoofGpu = spoofGpuDetails;
            obfuscateIds = obfuscateDeviceIds;
            obfuscateLocation = obfuscateBrowserLocation;
            smartApps = smart;
            probeFailures = 0;
            Restore(log); // leftovers from a crashed session or a shutdown that cut the clean-up short
            MitmCa.Authority? ca = null;
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(SettingsKey);
                var existing = key?.GetValue("ProxyEnable") is int e && e == 1;
                var pac = !string.IsNullOrWhiteSpace(key?.GetValue("AutoConfigURL") as string);
                if (existing || pac)
                {
                    log?.Invoke("HTTP header scrubbing skipped: another proxy / PAC script is already configured.");
                    return;
                }

                if (decryptHttps)
                {
                    ProcessHardening.Apply(log);
                    try
                    {
                        ca = MitmCa.Authority.OpenPermanent();
                        if (ca == null)
                        {
                            ca = new MitmCa.Authority();
                            MitmCa.Install(ca);
                        }
                        else
                            log?.Invoke($"Using the installed local root certificate (valid until {ca.RootNotAfter.LocalDateTime:yyyy-MM-dd}).");
                    }
                    catch (Exception ex)
                    {
                        ca?.Dispose();
                        ca = null;
                        TryRemoveCa();
                        log?.Invoke("HTTPS decryption not enabled, the local certificate was not trusted (" + ex.Message.Trim() + ").");
                    }
                }

                var port = Listen(ca, spoofGpu, obfuscateDeviceIds, obfuscateBrowserLocation);
                ourServer = ServerString(ca, port);
                WriteBackup(ca);
                ApplySettings();
                if (smartApps) StoreApps.Apply(log);
                Identities.NewSession();
                log?.Invoke($"Header scrubbing on via 127.0.0.1:{port}. Each new site gets the next of {Identities.All.Count} browser identities, in a fresh random order; "
                    + $"a site idle for {Identities.IdleTimeout.TotalMinutes:0} minutes gets a new one on its next visit "
                    + (ca != null ? "(HTTP and HTTPS)." : "(plain HTTP only; HTTPS untouched)."));
                if (smartApps)
                    log?.Invoke("Smart app handling: only web browsers are scrubbed; other apps (Apple TV, streaming, games) and known streaming sites are left alone.");
                if (obfuscateIds)
                    log?.Invoke("Advertising IDs and device details (model, OS, screen) in readable requests are randomized to match the spoofed identity, per site.");
                if (spoofGpu)
                    log?.Invoke("GPU, screen / monitor and OS details are replaced (macOS or iOS; one after another, in a random order) on "
                        + (ca != null ? "HTTP and HTTPS pages." : "plain HTTP pages; turn on HTTPS scrubbing to cover HTTPS pages."));
                if (obfuscateLocation)
                    log?.Invoke("Browser geolocation requests return a coarse synthetic position; Windows and network location settings are unchanged.");
            }
            catch (Exception ex)
            {
                log?.Invoke("HTTP header scrubbing failed to start: " + ex.Message);
                StopListener();
                TryRemoveCa();
                Restore(null);
            }
        }
    }

    public static void Stop(Action<string>? logger = null)
    {
        lock (gate)
        {
            var was = listener != null || HasBackup();
            StopListener();
            Restore(logger);
            if (was) logger?.Invoke("System proxy settings restored.");
        }
    }

    /// <summary>Starts the listener only (no system settings). Also used by tests.</summary>
    internal static int Listen(MitmCa.Authority? ca, bool spoofGpuDetails = false, bool obfuscateDeviceIds = false, bool obfuscateBrowserLocationDetails = true)
    {
        spoofGpu = spoofGpuDetails;
        obfuscateIds = obfuscateDeviceIds;
        obfuscateLocation = obfuscateBrowserLocationDetails;
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        listener = l;
        authority = ca;
        cts = new CancellationTokenSource();
        var token = cts.Token;
        _ = Task.Run(() => AcceptLoop(l, token));
        return ((IPEndPoint)l.LocalEndpoint).Port;
    }

    /// <summary>Changes the spoofing / device-ID / smart-app modes of a running proxy; takes effect on the next request.</summary>
    public static void SetOptions(Action<string>? logger, bool spoofGpuDetails, bool obfuscateDeviceIds, bool smart, bool obfuscateBrowserLocationDetails)
    {
        lock (gate)
        {
            var changed = spoofGpu != spoofGpuDetails || obfuscateIds != obfuscateDeviceIds || smartApps != smart || obfuscateLocation != obfuscateBrowserLocationDetails;
            var smartChanged = smartApps != smart;
            spoofGpu = spoofGpuDetails;
            obfuscateIds = obfuscateDeviceIds;
            obfuscateLocation = obfuscateBrowserLocationDetails;
            smartApps = smart;
            if (listener == null || !changed) return;
            if (smartChanged)
            {
                try { ApplySettings(); } catch { }
                if (smart) StoreApps.Apply(logger); else StoreApps.Remove();
            }
            static string S(bool b) => b ? "on" : "off";
            logger?.Invoke($"Header scrubbing updated: GPU / screen / OS spoofing {S(spoofGpuDetails)}, browser location obfuscation {S(obfuscateBrowserLocationDetails)}, device-ID randomizing {S(obfuscateDeviceIds)}, smart app handling {S(smart)}.");
        }
    }

    /// <summary>Re-applies our proxy setting if something (a VPN client, a tool) changed it, and makes sure the proxy still answers.</summary>
    public static void EnsureApplied()
    {
        lock (gate)
        {
            if (listener == null) return;
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(SettingsKey);
                if (key?.GetValue("ProxyServer") as string != ourServer || key?.GetValue("ProxyEnable") is not 1
                    || key?.GetValue("ProxyOverride") as string != CurrentBypass)
                    ApplySettings();
            }
            catch { }
            if (Probe(((IPEndPoint)listener.LocalEndpoint).Port)) { probeFailures = 0; return; }
            // One missed answer can be a busy moment; two in a row means the proxy is stuck.
            if (++probeFailures < 2) return;
            probeFailures = 0;
            Revive();
        }
    }

    // Sends a harmless request that the proxy answers itself (loopback targets are refused with 502): proves it is really serving.
    static bool Probe(int port)
    {
        try
        {
            using var c = new TcpClient();
            if (!c.ConnectAsync(IPAddress.Loopback, port).Wait(1500)) return false;
            c.ReceiveTimeout = 3000;
            c.SendTimeout = 3000;
            var s = c.GetStream();
            s.Write("CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n"u8);
            var buf = new byte[12];
            var n = 0;
            while (n < buf.Length) { var r = s.Read(buf, n, buf.Length - n); if (r == 0) break; n += r; }
            return n == buf.Length && Encoding.ASCII.GetString(buf) == "HTTP/1.1 502";
        }
        catch { return false; }
    }

    // A stuck proxy would leave browsers hanging, so restart the listener; if that fails, switch the proxy off so browsing keeps working.
    static void Revive()
    {
        try
        {
            log?.Invoke("The local header proxy stopped answering; restarting it.");
            try { cts?.Cancel(); } catch { }
            try { listener?.Stop(); } catch { }
            var ca = authority;
            var port = Listen(ca, spoofGpu, obfuscateIds, obfuscateLocation);
            ourServer = ServerString(ca, port);
            UpdateBackupServer();
            ApplySettings();
        }
        catch (Exception ex)
        {
            log?.Invoke("The header proxy could not be restarted (" + ex.Message + "); it was turned off so browsing keeps working.");
            StopListener();
            TryRemoveCa();
            Restore(null);
        }
    }

    static void UpdateBackupServer()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(BackupKey, writable: true);
            if (key == null) return;
            key.SetValue("ours", ourServer, RegistryValueKind.String);
            WriteRestoreScript(ReadBackup(key)!);
        }
        catch { }
    }

    internal static void StopListener()
    {
        try { cts?.Cancel(); } catch { }
        try { listener?.Stop(); } catch { }
        listener = null;
        cts = null;
        authority?.Dispose();
        authority = null;
        pinned.Clear();
        expiredLogged = 0;
    }

    static void TryRemoveCa()
    {
        try { MitmCa.RemoveAll(); } catch { }
    }

    static bool HasBackup()
    {
        using var key = Registry.CurrentUser.OpenSubKey(BackupKey);
        return key != null || File.Exists(LegacyBackupPath);
    }

    static void WriteBackup(MitmCa.Authority? ca)
    {
        using var key = Registry.CurrentUser.OpenSubKey(SettingsKey);
        using var backup = Registry.CurrentUser.CreateSubKey(BackupKey);
        foreach (var name in backup.GetValueNames()) backup.DeleteValue(name, false);
        backup.SetValue("ours", ourServer, RegistryValueKind.String);
        if (ca != null) backup.SetValue("ca", ca.LeafKeyName, RegistryValueKind.String);
        if (key?.GetValue("ProxyEnable") is int en) backup.SetValue("enable", en, RegistryValueKind.DWord);
        if (key?.GetValue("ProxyServer") is string sv) backup.SetValue("server", sv, RegistryValueKind.String);
        if (key?.GetValue("ProxyOverride") is string ov) backup.SetValue("override", ov, RegistryValueKind.String);
        WriteRestoreScript(ReadBackup(backup)!);
    }

    // Reads the saved settings from the registry, or from the %TEMP% file older versions used (then removes that file).
    static Dictionary<string, string>? ReadBackup(RegistryKey? key)
    {
        if (key != null)
        {
            var d = new Dictionary<string, string>();
            foreach (var name in key.GetValueNames())
                if (key.GetValue(name)?.ToString() is { } v) d[name] = v;
            return d.ContainsKey("ours") ? d : null;
        }
        if (!File.Exists(LegacyBackupPath)) return null;
        try
        {
            var d = File.ReadAllLines(LegacyBackupPath).Select(l => l.Split('=', 2)).Where(p => p.Length == 2)
                .ToDictionary(p => p[0], p => p[1]);
            File.Delete(LegacyBackupPath);
            return d.ContainsKey("ours") ? d : null;
        }
        catch { return null; }
    }

    // Windows may end the process before the clean-up runs (restart, shutdown, power loss). A RunOnce entry then puts the proxy
    // back at the next logon, but only if the registry still names *this* session's port, so a copy that started in the meantime is
    // left alone. It needs no elevation and no CipherDNS binary, so it runs even if the app is no longer installed or auto-started.
    static void WriteRestoreScript(Dictionary<string, string> b)
    {
        try
        {
            var port = OurServerPattern.Match(b["ours"]).Groups[1].Value;
            var enable = int.TryParse(b.GetValueOrDefault("enable"), out var en) ? en : 0;
            var lines = new List<string>
            {
                "@echo off",
                "rem CipherDNS: puts the Windows proxy back if the app could not do it before the last shutdown. Safe to delete.",
                "set \"K=HKCU\\" + SettingsKey + "\"",
                $"reg query \"%K%\" /v ProxyServer 2>nul | find \"127.0.0.1:{port}\" >nul || goto done",
                $"reg add \"%K%\" /v ProxyEnable /t REG_DWORD /d {enable} /f >nul",
                b.TryGetValue("server", out var sv) ? $"reg add \"%K%\" /v ProxyServer /t REG_SZ /d \"{Cmd(sv)}\" /f >nul" : "reg delete \"%K%\" /v ProxyServer /f >nul 2>&1",
                b.TryGetValue("override", out var ov) ? $"reg add \"%K%\" /v ProxyOverride /t REG_SZ /d \"{Cmd(ov)}\" /f >nul" : "reg delete \"%K%\" /v ProxyOverride /f >nul 2>&1",
                "reg delete \"HKCU\\" + BackupKey + "\" /f >nul 2>&1",
                ":done",
                "(goto) 2>nul & del \"%~f0\"",
            };
            Directory.CreateDirectory(Path.GetDirectoryName(RestoreScriptPath)!);
            File.WriteAllLines(RestoreScriptPath, lines, Encoding.ASCII);
            using var run = Registry.CurrentUser.CreateSubKey(RunOnceKey);
            run.SetValue(RunOnceName, $"\"{RestoreScriptPath}\"", RegistryValueKind.String);
        }
        catch (Exception ex) { log?.Invoke("Could not register the logon safety net for the proxy setting: " + ex.Message); }

        static string Cmd(string s) => s.Replace("%", "%%").Replace("\"", "");
    }

    static void RemoveRestoreScript()
    {
        try
        {
            using var run = Registry.CurrentUser.OpenSubKey(RunOnceKey, writable: true);
            run?.DeleteValue(RunOnceName, false);
        }
        catch { }
        try
        {
            if (File.Exists(RestoreScriptPath)) File.Delete(RestoreScriptPath);
            var dir = Path.GetDirectoryName(RestoreScriptPath)!;
            if (Directory.Exists(dir) && !Directory.EnumerateFileSystemEntries(dir).Any()) Directory.Delete(dir);
        }
        catch { }
    }

    static void ApplySettings()
    {
        using var key = Registry.CurrentUser.CreateSubKey(SettingsKey);
        key.SetValue("ProxyServer", ourServer, RegistryValueKind.String);
        key.SetValue("ProxyOverride", CurrentBypass, RegistryValueKind.String);
        key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
        NotifyChanged();
    }

    static void Restore(Action<string>? logger)
    {
        StoreApps.Remove();
        try
        {
            Dictionary<string, string>? b;
            using (var backup = Registry.CurrentUser.OpenSubKey(BackupKey)) b = ReadBackup(backup);
            using var key = Registry.CurrentUser.CreateSubKey(SettingsKey);
            var current = key.GetValue("ProxyServer") as string;
            if (b != null)
            {
                if (b.TryGetValue("ca", out var leafKeyName))
                {
                    TryRemoveCa();
                    MitmCa.DeleteKey(leafKeyName);
                }
                // Don't clobber a proxy the user configured after us.
                if (current == b.GetValueOrDefault("ours"))
                {
                    key.SetValue("ProxyEnable", int.TryParse(b.GetValueOrDefault("enable"), out var en) ? en : 0, RegistryValueKind.DWord);
                    if (b.TryGetValue("server", out var sv)) key.SetValue("ProxyServer", sv, RegistryValueKind.String);
                    else key.DeleteValue("ProxyServer", false);
                    if (b.TryGetValue("override", out var ov)) key.SetValue("ProxyOverride", ov, RegistryValueKind.String);
                    else key.DeleteValue("ProxyOverride", false);
                    NotifyChanged();
                }
                Registry.CurrentUser.DeleteSubKeyTree(BackupKey, false);
            }
            else if (IsStaleOurs(current))
            {
                // The backup is gone (cleaned temp folder, different user profile) but Windows still names a port of ours that
                // nobody answers on: nothing could reach the internet through it, so switch the proxy off and drop the address.
                var wasOn = key.GetValue("ProxyEnable") is 1;
                key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                key.DeleteValue("ProxyServer", false);
                if ((key.GetValue("ProxyOverride") as string)?.StartsWith(BaseBypass, StringComparison.Ordinal) == true)
                    key.DeleteValue("ProxyOverride", false);
                NotifyChanged();
                if (wasOn) logger?.Invoke("A stale proxy setting left by an earlier CipherDNS session was found and switched off.");
            }
        }
        catch (Exception ex) { logger?.Invoke("Could not restore proxy settings: " + ex.Message); }
        RemoveRestoreScript();
    }

    // Our own server string (loopback, random port, same port for http and https) with nothing of ours listening there.
    static bool IsStaleOurs(string? server)
    {
        if (server == null) return false;
        var m = OurServerPattern.Match(server);
        if (!m.Success || !int.TryParse(m.Groups[1].Value, out var port)) return false;
        if (listener != null && ((IPEndPoint)listener.LocalEndpoint).Port == port) return false;
        return !Probe(port);
    }

    [DllImport("wininet.dll", SetLastError = true)]
    static extern bool InternetSetOption(IntPtr hInternet, int option, IntPtr buffer, int length);

    static void NotifyChanged()
    {
        InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0); // INTERNET_OPTION_SETTINGS_CHANGED
        InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0); // INTERNET_OPTION_REFRESH
    }

    static bool NeverDecrypt(string host)
    {
        if (pinned.ContainsKey(host) || IPAddress.TryParse(host, out _)) return true;
        var h = host.ToLowerInvariant().TrimEnd('.');
        foreach (var s in NeverDecryptSuffixes)
            if (h == s || h.EndsWith("." + s, StringComparison.Ordinal)) return true;
        foreach (var k in NeverDecryptKeywords)
            if (h.Contains(k, StringComparison.Ordinal)) return true;
        return false;
    }

    static async Task AcceptLoop(TcpListener l, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient c;
            try { c = await l.AcceptTcpClientAsync(ct); }
            catch (OperationCanceledException) { return; }
            catch (ObjectDisposedException) { return; }
            catch
            {
                // A transient socket error must not end the loop: the proxy would keep accepting connections and never answer them.
                try { await Task.Delay(50, ct); } catch { return; }
                continue;
            }
            _ = Task.Run(() => Handle(c, ct), ct);
        }
    }

    internal readonly record struct Head(byte[] Buf, int Total, int End);

    /// <summary>Reads up to and including the blank line ending the header block. Null on EOF.</summary>
    internal static async Task<Head?> ReadHead(Stream s, CancellationToken ct, int timeoutSeconds = 30)
    {
        var buf = new byte[65536];
        var total = 0;
        var end = -1;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
        while (end < 0 && total < buf.Length)
        {
            var n = await s.ReadAsync(buf.AsMemory(total), timeout.Token);
            if (n == 0) return null;
            total += n;
            end = buf.AsSpan(0, total).IndexOf("\r\n\r\n"u8);
        }
        return new Head(buf, total, end);
    }

    static async Task<TcpClient?> ConnectUpstream(string host, int port, CancellationToken ct)
    {
        TcpClient? up = null;
        try
        {
            var addrs = await Dns.GetHostAddressesAsync(host, ct);
            // Refuse loopback targets so the proxy can never be pointed back at itself.
            if (addrs.Length == 0 || addrs.Any(IPAddress.IsLoopback)) return null;
            // IPv4 first: an unroutable IPv6 address would otherwise stall the connection before IPv4 is tried.
            addrs = [.. addrs.OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1)];
            up = new TcpClient();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            await up.ConnectAsync(addrs, port, timeout.Token);
            return up;
        }
        catch
        {
            up?.Dispose();
            return null;
        }
    }

    static async Task Handle(TcpClient client, CancellationToken ct)
    {
        using var _c = client;
        TcpClient? upstream = null;
        try
        {
            var cs = client.GetStream();
            if (await ReadHead(cs, ct) is not { } head) return;
            if (head.End < 0) { await Reply(cs, 431, "Request Header Fields Too Large"); return; }

            var lines = Encoding.Latin1.GetString(head.Buf, 0, head.End).Split("\r\n");
            var first = lines[0].Split(' ');
            if (first.Length != 3) { await Reply(cs, 400, "Bad Request"); return; }
            var method = first[0];
            var isConnect = method.Equals("CONNECT", StringComparison.OrdinalIgnoreCase);

            string host; int port; var path = "/";
            if (isConnect)
            {
                var sep = first[1].LastIndexOf(':');
                host = sep > 0 ? first[1][..sep].Trim('[', ']') : "";
                if (sep <= 0 || !int.TryParse(first[1][(sep + 1)..], out port)) { await Reply(cs, 400, "Bad Request"); return; }
            }
            else
            {
                if (!Uri.TryCreate(first[1], UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttp)
                { await Reply(cs, 400, "Bad Request"); return; }
                host = uri.DnsSafeHost;
                port = uri.Port;
                path = uri.PathAndQuery;
            }

            var proc = AppRules.ClientProcess(client.Client.RemoteEndPoint as IPEndPoint, (client.Client.LocalEndPoint as IPEndPoint)?.Port ?? 0);
            var handling = AppRules.Decide(proc, host, smartApps);
            AppRules.Note(proc, handling, log);

            if (isConnect && authority is { } ca && handling == Handling.Full && !NeverDecrypt(host))
            {
                if (ca.Usable)
                {
                    await Mitm(cs, host, port, ca, ct);
                    return;
                }
                if (Interlocked.Exchange(ref expiredLogged, 1) == 0)
                    log?.Invoke("The local certificate is about to expire, so HTTPS is no longer decrypted. Reconnect to renew it.");
            }

            upstream = await ConnectUpstream(host, port, ct);
            if (upstream == null) { await Reply(cs, 502, "Bad Gateway"); return; }
            var us = upstream.GetStream();
            var extra = head.Total - head.End - 4;
            var page = !isConnect && (spoofGpu || obfuscateLocation) && handling != Handling.Passthrough && PageInjector.IsPageRequest(lines.Skip(1));

            if (isConnect)
                await cs.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), ct);
            else if (handling == Handling.Passthrough)
                await us.WriteAsync(Forward(method, path, first[2], lines.Skip(1)), ct);
            else
                await us.WriteAsync(Scrub(method, path, first[2], lines.Skip(1), host, port, 80, page), ct);
            if (extra > 0) await us.WriteAsync(head.Buf.AsMemory(head.End + 4, extra), ct);

            await Pipe(cs, us, upstream.Client, ct, page ? (method, host) : null);
        }
        catch { }
        finally { upstream?.Dispose(); }
    }

    /// <summary>HTTPS: answer the CONNECT, terminate TLS with a session certificate, scrub, re-encrypt to the real site.</summary>
    static async Task Mitm(NetworkStream raw, string host, int port, MitmCa.Authority ca, CancellationToken ct)
    {
        await raw.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), ct);
        using var tls = new SslStream(raw, false);
        try
        {
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = ca.Leaf(host),
                ApplicationProtocols = [SslApplicationProtocol.Http11],
                ClientCertificateRequired = false,
            }, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // The client refused our certificate (pinning, own trust store): stop decrypting this host for the session.
            if (pinned.TryAdd(host, 0))
                log?.Invoke($"'{host}' did not accept the local certificate; it will not be decrypted again this session.");
            return;
        }

        if (await ReadHead(tls, ct) is not { End: >= 0 } head) return;
        var lines = Encoding.Latin1.GetString(head.Buf, 0, head.End).Split("\r\n");
        var first = lines[0].Split(' ');
        if (first.Length != 3) { await Reply(tls, 400, "Bad Request"); return; }

        using var up = await ConnectUpstream(host, port, ct);
        if (up == null) { await Reply(tls, 502, "Bad Gateway"); return; }
        using var us = new SslStream(up.GetStream(), false);
        try
        {
            await us.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host,
                ApplicationProtocols = [SslApplicationProtocol.Http11],
            }, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Never accept a bad real-site certificate on the user's behalf.
            await Reply(tls, 502, "Bad Gateway (the site's certificate was rejected)");
            return;
        }

        var page = (spoofGpu || obfuscateLocation) && PageInjector.IsPageRequest(lines.Skip(1));
        await us.WriteAsync(Scrub(first[0], first[1], first[2], lines.Skip(1), host, port, 443, page), ct);
        var extra = head.Total - head.End - 4;
        if (extra > 0) await us.WriteAsync(head.Buf.AsMemory(head.End + 4, extra), ct);
        await Pipe(tls, us, null, ct, page ? (first[0], host) : null);
        // A body that ends with the connection must end with a proper TLS close, or clients treat it as truncated.
        try { await tls.ShutdownAsync(); } catch { }
    }

    /// <summary>Request body flows up, response flows down; the response side ending finishes the exchange.</summary>
    static async Task Pipe(Stream client, Stream upstream, Socket? upstreamSocket, CancellationToken ct, (string Method, string Host)? inject = null)
    {
        _ = client.CopyToAsync(upstream, ct).ContinueWith(t =>
        {
            _ = t.Exception;
            try { upstreamSocket?.Shutdown(SocketShutdown.Send); } catch { }
        }, CancellationToken.None);
        if (inject is { } i) await PageInjector.Respond(upstream, client, i.Method, i.Host, spoofGpu, obfuscateLocation, ct);
        else await upstream.CopyToAsync(client, ct);
    }

    // Used for programs that are left alone: the request is forwarded with its own headers, only the proxy-specific parts change.
    static byte[] Forward(string method, string path, string version, IEnumerable<string> headerLines)
    {
        var sb = new StringBuilder();
        sb.Append(method).Append(' ').Append(path).Append(' ').Append(version).Append("\r\n");
        var upgrade = false;
        foreach (var line in headerLines)
        {
            var colon = line.IndexOf(':');
            if (colon <= 0) continue;
            var name = line[..colon].Trim();
            if (name.Equals("Upgrade", StringComparison.OrdinalIgnoreCase)) upgrade = true;
            if (name.Equals("Connection", StringComparison.OrdinalIgnoreCase) || name.StartsWith("Proxy-", StringComparison.OrdinalIgnoreCase)) continue;
            sb.Append(line).Append("\r\n");
        }
        sb.Append(upgrade ? "Connection: Upgrade\r\n" : "Connection: close\r\n").Append("\r\n");
        return Encoding.Latin1.GetBytes(sb.ToString());
    }

    static byte[] Scrub(string method, string path, string version, IEnumerable<string> headerLines, string host, int port, int defaultPort, bool page = false)
    {
        var id = Identities.ForHost(host);
        var upgrade = false;
        var kept = new List<string>();
        string? referer = null;
        foreach (var line in headerLines)
        {
            var colon = line.IndexOf(':');
            if (colon <= 0) continue;
            var name = line[..colon].Trim();
            var value = line[(colon + 1)..].Trim();
            if (name.Equals("Upgrade", StringComparison.OrdinalIgnoreCase)) upgrade = true;
            if (name.Equals("Referer", StringComparison.OrdinalIgnoreCase)) { referer = value; continue; }
            if (name.Equals("User-Agent", StringComparison.OrdinalIgnoreCase)) { kept.Add("User-Agent: " + id.UserAgent); continue; }
            if (name.Equals("Accept-Language", StringComparison.OrdinalIgnoreCase)) { kept.Add("Accept-Language: " + id.AcceptLanguage); continue; }
            if (name.Equals("Connection", StringComparison.OrdinalIgnoreCase)) continue;
            // Only encodings the page rewriter can decode; and no cached-copy checks, so pages always arrive fresh.
            if (spoofGpu && name.Equals("Accept-Encoding", StringComparison.OrdinalIgnoreCase)) { kept.Add("Accept-Encoding: gzip, deflate, br"); continue; }
            if (page && (name.Equals("If-None-Match", StringComparison.OrdinalIgnoreCase) || name.Equals("If-Modified-Since", StringComparison.OrdinalIgnoreCase))) continue;
            if (Drop.Contains(name) || name.StartsWith("Sec-CH-", StringComparison.OrdinalIgnoreCase)
                || name.StartsWith("Proxy-", StringComparison.OrdinalIgnoreCase)) continue;
            if (obfuscateIds && Telemetry.TryHeader(name, value, host, out var replaced))
            {
                if (replaced != null) kept.Add($"{name}: {replaced}");
                continue;
            }
            kept.Add($"{name}: {value}");
        }

        // A Referer is kept only for same-site requests, so cross-site visits don't reveal where you came from.
        if (referer != null && Uri.TryCreate(referer, UriKind.Absolute, out var r)
            && r.Host.Equals(host, StringComparison.OrdinalIgnoreCase))
            kept.Add("Referer: " + referer);

        var sb = new StringBuilder();
        if (obfuscateIds) path = Telemetry.RewritePath(path, host);
        sb.Append(method).Append(' ').Append(path).Append(' ').Append(version).Append("\r\n");
        sb.Append("Host: ").Append(host.Contains(':') ? $"[{host}]" : host).Append(port == defaultPort ? "" : ":" + port).Append("\r\n");
        foreach (var k in kept) sb.Append(k).Append("\r\n");
        // One request per connection keeps every request passing through the scrubber.
        sb.Append(upgrade ? "Connection: Upgrade\r\n" : "Connection: close\r\n");
        sb.Append("\r\n");
        return Encoding.Latin1.GetBytes(sb.ToString());
    }

    static async Task Reply(Stream s, int code, string text)
    {
        var b = Encoding.ASCII.GetBytes($"HTTP/1.1 {code} {text}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        try { await s.WriteAsync(b); } catch { }
    }
}

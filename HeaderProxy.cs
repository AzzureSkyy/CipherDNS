using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;

namespace CipherDNS;

/// <summary>
/// Local HTTP proxy that scrubs identifying request headers from plain-HTTP traffic (User-Agent, Accept-Language,
/// Client Hints, cross-site Referer, Via / X-Forwarded-For ...). Only the "http" scheme is routed through it;
/// HTTPS is end-to-end encrypted, never touched and never decrypted (no certificates are installed).
/// The previous per-user proxy settings are kept in %TEMP% and restored on disconnect, or on next launch after a crash.
/// </summary>
static class HeaderProxy
{
    // Matches the Linux/Firefox TTL=64 identity set by TcpStack, and is shared by every CipherDNS user.
    const string UserAgent = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0";
    const string AcceptLanguage = "en-US,en;q=0.5";
    const string SettingsKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const string Bypass = "<local>;localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;" +
                          "172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;169.254.*";

    static readonly string BackupPath = Path.Combine(Path.GetTempPath(), "CipherDNS", "proxy-backup.txt");
    static readonly HashSet<string> Drop = new(StringComparer.OrdinalIgnoreCase)
    {
        "Via", "Forwarded", "From", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP", "X-Client-IP",
        "Client-IP", "True-Client-IP", "X-Originating-IP", "X-Wap-Profile", "X-Device-User-Agent", "Save-Data",
        "Device-Memory", "Viewport-Width", "Width", "DPR", "Downlink", "ECT", "RTT", "Keep-Alive", "Host",
    };

    static readonly object gate = new();
    static TcpListener? listener;
    static CancellationTokenSource? cts;
    static string ourServer = "";

    public static bool IsRunning => listener != null;

    public static void Start(Action<string>? log)
    {
        lock (gate)
        {
            if (listener != null) { EnsureApplied(); return; }
            Restore(null); // leftovers from a crashed session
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

                var l = new TcpListener(IPAddress.Loopback, 0);
                l.Start();
                var port = ((IPEndPoint)l.LocalEndpoint).Port;
                ourServer = $"http=127.0.0.1:{port}";
                listener = l;
                cts = new CancellationTokenSource();
                var token = cts.Token;
                _ = Task.Run(() => AcceptLoop(l, token));
                WriteBackup();
                ApplySettings();
                log?.Invoke($"HTTP headers scrubbed for plain-HTTP traffic via 127.0.0.1:{port} (HTTPS is untouched).");
            }
            catch (Exception ex)
            {
                log?.Invoke("HTTP header scrubbing failed to start: " + ex.Message);
                StopListener();
                Restore(null);
            }
        }
    }

    public static void Stop(Action<string>? log = null)
    {
        lock (gate)
        {
            var was = listener != null || File.Exists(BackupPath);
            StopListener();
            Restore(null);
            if (was) log?.Invoke("System proxy settings restored.");
        }
    }

    /// <summary>Re-applies our proxy setting if something (a VPN client, a tool) changed it.</summary>
    public static void EnsureApplied()
    {
        lock (gate)
        {
            if (listener == null) return;
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(SettingsKey);
                if (key?.GetValue("ProxyServer") as string != ourServer || key?.GetValue("ProxyEnable") is not 1)
                    ApplySettings();
            }
            catch { }
        }
    }

    static void StopListener()
    {
        try { cts?.Cancel(); } catch { }
        try { listener?.Stop(); } catch { }
        listener = null;
        cts = null;
    }

    static void WriteBackup()
    {
        using var key = Registry.CurrentUser.OpenSubKey(SettingsKey);
        var lines = new List<string> { "ours=" + ourServer };
        if (key?.GetValue("ProxyEnable") is int en) lines.Add("enable=" + en);
        if (key?.GetValue("ProxyServer") is string sv) lines.Add("server=" + sv);
        if (key?.GetValue("ProxyOverride") is string ov) lines.Add("override=" + ov);
        Directory.CreateDirectory(Path.GetDirectoryName(BackupPath)!);
        File.WriteAllLines(BackupPath, lines);
    }

    static void ApplySettings()
    {
        using var key = Registry.CurrentUser.CreateSubKey(SettingsKey);
        key.SetValue("ProxyServer", ourServer, RegistryValueKind.String);
        key.SetValue("ProxyOverride", Bypass, RegistryValueKind.String);
        key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
        NotifyChanged();
    }

    static void Restore(Action<string>? log)
    {
        if (!File.Exists(BackupPath)) return;
        try
        {
            var b = File.ReadAllLines(BackupPath).Select(l => l.Split('=', 2)).Where(p => p.Length == 2)
                .ToDictionary(p => p[0], p => p[1]);
            using var key = Registry.CurrentUser.CreateSubKey(SettingsKey);
            // Don't clobber a proxy the user configured after us.
            if (key.GetValue("ProxyServer") as string == b.GetValueOrDefault("ours"))
            {
                key.SetValue("ProxyEnable", int.TryParse(b.GetValueOrDefault("enable"), out var en) ? en : 0, RegistryValueKind.DWord);
                if (b.TryGetValue("server", out var sv)) key.SetValue("ProxyServer", sv, RegistryValueKind.String);
                else key.DeleteValue("ProxyServer", false);
                if (b.TryGetValue("override", out var ov)) key.SetValue("ProxyOverride", ov, RegistryValueKind.String);
                else key.DeleteValue("ProxyOverride", false);
                NotifyChanged();
            }
            File.Delete(BackupPath);
        }
        catch (Exception ex) { log?.Invoke("Could not restore proxy settings: " + ex.Message); }
    }

    [DllImport("wininet.dll", SetLastError = true)]
    static extern bool InternetSetOption(IntPtr hInternet, int option, IntPtr buffer, int length);

    static void NotifyChanged()
    {
        InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0); // INTERNET_OPTION_SETTINGS_CHANGED
        InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0); // INTERNET_OPTION_REFRESH
    }

    static async Task AcceptLoop(TcpListener l, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient c;
            try { c = await l.AcceptTcpClientAsync(ct); }
            catch { return; }
            _ = Task.Run(() => Handle(c, ct), ct);
        }
    }

    static async Task Handle(TcpClient client, CancellationToken ct)
    {
        using var _c = client;
        TcpClient? upstream = null;
        try
        {
            var cs = client.GetStream();
            var buf = new byte[65536];
            var total = 0;
            var end = -1;
            using (var headerTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                headerTimeout.CancelAfter(TimeSpan.FromSeconds(30));
                while (end < 0 && total < buf.Length)
                {
                    var n = await cs.ReadAsync(buf.AsMemory(total), headerTimeout.Token);
                    if (n == 0) return;
                    total += n;
                    end = buf.AsSpan(0, total).IndexOf("\r\n\r\n"u8);
                }
            }
            if (end < 0) { await Reply(cs, 431, "Request Header Fields Too Large"); return; }

            var lines = Encoding.Latin1.GetString(buf, 0, end).Split("\r\n");
            var first = lines[0].Split(' ');
            if (first.Length != 3) { await Reply(cs, 400, "Bad Request"); return; }
            var method = first[0];
            var isConnect = method.Equals("CONNECT", StringComparison.OrdinalIgnoreCase);

            string host; int port; string path = "/";
            if (isConnect)
            {
                var hp = first[1].Split(':');
                host = hp[0];
                if (hp.Length != 2 || !int.TryParse(hp[1], out port)) { await Reply(cs, 400, "Bad Request"); return; }
            }
            else
            {
                if (!Uri.TryCreate(first[1], UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttp)
                { await Reply(cs, 400, "Bad Request"); return; }
                host = uri.DnsSafeHost;
                port = uri.Port;
                path = uri.PathAndQuery;
            }

            var addrs = await Dns.GetHostAddressesAsync(host, ct);
            // Refuse loopback targets so the proxy can never be pointed back at itself.
            if (addrs.Length == 0 || addrs.Any(IPAddress.IsLoopback)) { await Reply(cs, 403, "Forbidden"); return; }
            upstream = new TcpClient();
            using (var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                connectTimeout.CancelAfter(TimeSpan.FromSeconds(15));
                try { await upstream.ConnectAsync(addrs, port, connectTimeout.Token); }
                catch { await Reply(cs, 502, "Bad Gateway"); return; }
            }
            var us = upstream.GetStream();

            if (isConnect)
            {
                await cs.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), ct);
                if (total > end + 4) await us.WriteAsync(buf.AsMemory(end + 4, total - end - 4), ct);
            }
            else
            {
                var head = Scrub(method, path, first[2], lines.Skip(1), host, port);
                await us.WriteAsync(head, ct);
                if (total > end + 4) await us.WriteAsync(buf.AsMemory(end + 4, total - end - 4), ct);
            }

            // Request body (if any) flows up, response flows down; the response side ending finishes the exchange.
            var up = cs.CopyToAsync(us, ct).ContinueWith(_ =>
            {
                try { upstream.Client.Shutdown(SocketShutdown.Send); } catch { }
            }, CancellationToken.None);
            await us.CopyToAsync(cs, ct);
        }
        catch { }
        finally { upstream?.Dispose(); }
    }

    static byte[] Scrub(string method, string path, string version, IEnumerable<string> headerLines, string host, int port)
    {
        var upgrade = false;
        var targetHost = host;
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
            if (name.Equals("User-Agent", StringComparison.OrdinalIgnoreCase)) { kept.Add("User-Agent: " + UserAgent); continue; }
            if (name.Equals("Accept-Language", StringComparison.OrdinalIgnoreCase)) { kept.Add("Accept-Language: " + AcceptLanguage); continue; }
            if (name.Equals("Connection", StringComparison.OrdinalIgnoreCase)) continue;
            if (Drop.Contains(name) || name.StartsWith("Sec-CH-", StringComparison.OrdinalIgnoreCase)
                || name.StartsWith("Proxy-", StringComparison.OrdinalIgnoreCase)) continue;
            kept.Add($"{name}: {value}");
        }

        // A Referer is kept only for same-site requests, so cross-site visits don't reveal where you came from.
        if (referer != null && Uri.TryCreate(referer, UriKind.Absolute, out var r)
            && r.Host.Equals(targetHost, StringComparison.OrdinalIgnoreCase))
            kept.Add("Referer: " + referer);

        var sb = new StringBuilder();
        sb.Append(method).Append(' ').Append(path).Append(' ').Append(version).Append("\r\n");
        sb.Append("Host: ").Append(host.Contains(':') ? $"[{host}]" : host).Append(port == 80 ? "" : ":" + port).Append("\r\n");
        foreach (var k in kept) sb.Append(k).Append("\r\n");
        // One request per connection keeps every request passing through the scrubber.
        if (!upgrade) sb.Append("Connection: close\r\n");
        else sb.Append("Connection: Upgrade\r\n");
        sb.Append("\r\n");
        return Encoding.Latin1.GetBytes(sb.ToString());
    }

    static async Task Reply(NetworkStream s, int code, string text)
    {
        var b = Encoding.ASCII.GetBytes($"HTTP/1.1 {code} {text}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        try { await s.WriteAsync(b); } catch { }
    }
}

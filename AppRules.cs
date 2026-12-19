using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace CipherDNS;

/// <summary>What the header proxy does with one connection.</summary>
enum Handling
{
    /// <summary>Forwarded as is: no header changes, no decryption, no page changes.</summary>
    Passthrough,
    /// <summary>Plain HTTP is scrubbed; HTTPS is tunnelled untouched (the app doesn't trust the local certificate).</summary>
    ScrubHttp,
    /// <summary>Headers scrubbed, and HTTPS decrypted when that option is on.</summary>
    Full,
}

/// <summary>
/// Decides which programs and sites the privacy features apply to. Apps that pin certificates, check device details or play
/// protected video (Apple TV, Netflix, Spotify ...) break when their traffic is rewritten, so by default only web browsers are
/// scrubbed and known streaming services are left alone. The user can add more programs to a "leave alone" list.
/// </summary>
static class AppRules
{
    const string RegKey = @"Software\CipherDNS";
    const string RegValue = "LeaveAlone";

    // Browsers that use the Windows certificate store, so the local HTTPS certificate works for them.
    static readonly HashSet<string> TrustingBrowsers = new(StringComparer.OrdinalIgnoreCase)
    { "chrome", "msedge", "brave", "vivaldi", "opera", "chromium", "iexplore", "thorium", "arc", "comet", "perplexity" };

    // Firefox-family browsers use their own certificate store unless enterprise-root import is enabled.
    static readonly HashSet<string> OtherBrowsers = new(StringComparer.OrdinalIgnoreCase)
    { "firefox", "librewolf", "waterfox", "palemoon", "floorp", "zen" };

    // Video, music and call services: DRM, device checks and certificate pinning make rewriting them break playback.
    static readonly string[] StreamingSuffixes =
    [
        "apple.com", "icloud.com", "mzstatic.com", "aaplimg.com", "apple-dns.net", "cdn-apple.com",
        "netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net",
        "youtube.com", "googlevideo.com", "ytimg.com", "youtube-nocookie.com",
        "hulu.com", "huluim.com", "hulustream.com", "disneyplus.com", "disney-plus.net", "dssott.com", "bamgrid.com",
        "primevideo.com", "aiv-cdn.net", "aiv-delivery.net", "pv-cdn.net", "hbomax.com", "max.com", "hbo.com",
        "peacocktv.com", "paramountplus.com", "twitch.tv", "ttvnw.net", "jtvnw.net", "spotify.com", "scdn.co", "spotifycdn.com",
        "plex.tv", "plex.direct", "crunchyroll.com", "tubi.tv", "pluto.tv", "sling.com", "fubo.tv", "vimeo.com", "vimeocdn.com",
        "dazn.com", "zoom.us", "webex.com",
    ];

    static readonly string self = Process.GetCurrentProcess().ProcessName.ToLowerInvariant();
    static readonly ConcurrentDictionary<string, Handling> seen = new(StringComparer.OrdinalIgnoreCase);
    static volatile HashSet<string> leaveAlone = LoadList();

    public static IReadOnlyCollection<string> LeaveAlone => leaveAlone;

    /// <summary>Programs whose traffic went through the proxy this session, with how they were handled.</summary>
    public static IReadOnlyDictionary<string, Handling> Seen => seen;

    public static bool IsBrowser(string name) => TrustingBrowsers.Contains(name) || OtherBrowsers.Contains(name);

    /// <summary>Windows proxy bypass entries for the streaming services (the domain and its subdomains).</summary>
    public static string BypassList { get; } = string.Join(";", StreamingSuffixes.SelectMany(s => new[] { s, "*." + s }));

    public static bool IsStreamingHost(string host)
    {
        var h = host.ToLowerInvariant().TrimEnd('.');
        foreach (var s in StreamingSuffixes)
            if (h == s || h.EndsWith("." + s, StringComparison.Ordinal)) return true;
        return false;
    }

    static bool FirefoxTrustsWindowsRoots()
    {
        try
        {
            using var machine = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Mozilla\Firefox\Certificates");
            if (machine?.GetValue("ImportEnterpriseRoots") is int machineValue) return machineValue != 0;
            using var user = Registry.CurrentUser.OpenSubKey(@"SOFTWARE\Policies\Mozilla\Firefox\Certificates");
            return user?.GetValue("ImportEnterpriseRoots") is int userValue && userValue != 0;
        }
        catch { return false; }
    }

    public static Handling Decide(string? process, string host, bool smart)
    {
        if (process != null && leaveAlone.Contains(process)) return Handling.Passthrough;
        if (smart && IsStreamingHost(host)) return Handling.Passthrough;
        if (process != null && OtherBrowsers.Contains(process))
            return FirefoxTrustsWindowsRoots() ? Handling.Full : Handling.ScrubHttp;
        if (!smart) return Handling.Full;
        // Smart mode: only recognised browsers are scrubbed; anything else, or a program that can't be identified, is left alone.
        return process != null && TrustingBrowsers.Contains(process) ? Handling.Full : Handling.Passthrough;
    }

    /// <summary>Logs the first time a program is seen, or when it is handled differently than before.</summary>
    public static void Note(string? process, Handling h, Action<string>? log)
    {
        if (process == null || process == self) return;
        if (seen.TryGetValue(process, out var old) && old == h) return;
        seen[process] = h;
        log?.Invoke(h switch
        {
            Handling.Passthrough => $"'{process}' is left alone (not scrubbed).",
            Handling.ScrubHttp => $"'{process}': plain HTTP scrubbed, HTTPS left encrypted (it keeps its own certificates).",
            _ => $"'{process}': scrubbed.",
        });
    }

    public static void SetLeaveAlone(IEnumerable<string> names)
    {
        var set = new HashSet<string>(names.Select(Normalize).Where(n => n.Length > 0), StringComparer.OrdinalIgnoreCase);
        leaveAlone = set;
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(RegKey);
            if (set.Count == 0) key.DeleteValue(RegValue, false);
            else key.SetValue(RegValue, set.OrderBy(n => n).ToArray(), RegistryValueKind.MultiString);
        }
        catch { }
    }

    public static string Normalize(string name)
    {
        var n = name.Trim().ToLowerInvariant();
        return n.EndsWith(".exe", StringComparison.Ordinal) ? n[..^4] : n;
    }

    static HashSet<string> LoadList()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RegKey);
            if (key?.GetValue(RegValue) is string[] names)
                return new HashSet<string>(names.Select(Normalize).Where(n => n.Length > 0), StringComparer.OrdinalIgnoreCase);
        }
        catch { }
        return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Name of the program that owns the local end of a connection made to the proxy (loopback only).</summary>
    public static string? ClientProcess(IPEndPoint? client, int proxyPort)
    {
        if (client == null) return null;
        var pid = OwnerPid(client.Port, proxyPort);
        if (pid <= 0) return null;
        try
        {
            using var p = Process.GetProcessById(pid);
            return p.ProcessName.ToLowerInvariant();
        }
        catch { return null; }
    }

    [DllImport("iphlpapi.dll")]
    static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

    static int Port(int raw) => ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF);

    static int OwnerPid(int clientPort, int proxyPort)
    {
        const int InsufficientBuffer = 122, AfInet = 2, TcpTableOwnerPidAll = 5, RowSize = 24;
        var size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
        for (var attempt = 0; attempt < 4; attempt++)
        {
            size += 512;
            var buf = Marshal.AllocHGlobal(size);
            try
            {
                var rc = GetExtendedTcpTable(buf, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
                if (rc == InsufficientBuffer) continue;
                if (rc != 0) return 0;
                var count = Marshal.ReadInt32(buf);
                for (var i = 0; i < count; i++)
                {
                    var row = buf + 4 + i * RowSize;
                    if (Port(Marshal.ReadInt32(row, 8)) == clientPort && Port(Marshal.ReadInt32(row, 16)) == proxyPort)
                        return Marshal.ReadInt32(row, 20);
                }
                return 0;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        return 0;
    }
}

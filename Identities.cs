using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace CipherDNS;

enum DeviceOs { Mac, Ios, Android }

/// <param name="Platform">navigator.platform for this OS.</param>
/// <param name="Vendor">navigator.vendor for this browser engine.</param>
/// <param name="Touch">navigator.maxTouchPoints.</param>
sealed record Identity(string Name, DeviceOs Os, string UserAgent, string AcceptLanguage, string Platform, string Vendor, int Touch)
{
    /// <summary>navigator.appVersion: the User-Agent without "Mozilla/", except desktop and Android Firefox which shorten it.</summary>
    public string AppVersion =>
        Name.StartsWith("Firefox", StringComparison.Ordinal) && Os != DeviceOs.Ios ? (Os == DeviceOs.Mac ? "5.0 (Macintosh)" : "5.0 (Android)")
        : UserAgent.StartsWith("Mozilla/", StringComparison.Ordinal) ? UserAgent["Mozilla/".Length..] : UserAgent;
}

/// <summary>A shuffled sequence of 0..size-1: every value once per round, a fresh cryptographically random order each round, no repeat across rounds.</summary>
sealed class ShuffleDeck(int size)
{
    readonly int[] order = new int[size];
    int pos = size, last = -1;

    public int Next()
    {
        if (pos >= order.Length) Reshuffle();
        return last = order[pos++];
    }

    void Reshuffle()
    {
        for (var i = 0; i < order.Length; i++) order[i] = i;
        for (var i = order.Length - 1; i > 0; i--)
        {
            var j = RandomNumberGenerator.GetInt32(i + 1);
            (order[i], order[j]) = (order[j], order[i]);
        }
        if (order.Length > 1 && order[0] == last)
        {
            var j = 1 + RandomNumberGenerator.GetInt32(order.Length - 1);
            (order[0], order[j]) = (order[j], order[0]);
        }
        pos = 0;
    }
}

/// <summary>
/// 25 self-consistent browser identities (UA + Accept-Language), dealt one after the other from a shuffled
/// sequence: every identity is used once before any repeats, and the order is reshuffled from a cryptographic RNG each
/// round. Each new site gets the next identity and keeps it while you are using that site, because changing it between
/// requests to the same site breaks logins and looks like a bot. Once a site has been idle for <see cref="IdleTimeout"/>
/// its next visit is dealt a fresh identity (and matching GPU and screen), so the same site does not show the same device
/// for days on a machine that stays connected. A new connection session, or "New identities", starts a new random sequence.
/// Only macOS, iOS and Android are used (never Windows, Linux or ChromeOS). iOS and Android identities are phones, so
/// sites may switch to their mobile layouts.
/// </summary>
static class Identities
{
    /// <summary>How long a site can go without a request before its next visit gets a new identity.</summary>
    public static readonly TimeSpan IdleTimeout = TimeSpan.FromMinutes(30);

    sealed class SiteIdentity(Identity id, long seen)
    {
        public readonly Identity Id = id;
        public long Seen = seen;
    }

    public static IReadOnlyList<Identity> All { get; } = Build();
    static readonly object gate = new();
    static readonly ConcurrentDictionary<string, SiteIdentity> bySite = new(StringComparer.OrdinalIgnoreCase);
    static ShuffleDeck deck = new(All.Count);

    public static void NewSession()
    {
        lock (gate)
        {
            bySite.Clear();
            deck = new ShuffleDeck(All.Count);
        }
        Gpus.NewSession();
        Displays.NewSession();
        Telemetry.NewSession();
    }

    public static Identity ForHost(string host)
    {
        var key = Gpus.SiteKey(host);
        var now = Environment.TickCount64;
        if (bySite.TryGetValue(key, out var known) && Touch(known, now)) return known.Id;
        lock (gate)
        {
            if (bySite.TryGetValue(key, out known) && Touch(known, now)) return known.Id;
            if (known != null)
            {
                // The site went idle: drop its GPU and screen too so the new identity is self-consistent.
                Gpus.Forget(key);
                Displays.Forget(key);
            }
            var dealt = All[deck.Next()];
            bySite[key] = new SiteIdentity(dealt, now);
            return dealt;
        }
    }

    /// <summary>Marks the site as in use; false when it has been idle longer than <see cref="IdleTimeout"/>.</summary>
    static bool Touch(SiteIdentity site, long now)
    {
        var seen = Volatile.Read(ref site.Seen);
        if (now - seen > IdleTimeout.TotalMilliseconds) return false;
        // Pages fire many requests a second; one timestamp write per second is plenty.
        if (now - seen >= 1000) Volatile.Write(ref site.Seen, now);
        return true;
    }

    static List<Identity> Build()
    {
        const string mac = "Macintosh; Intel Mac OS X 10_15_7";
        const string macFx = "Macintosh; Intel Mac OS X 10.15";

        static string Chrome(string os, int v) => $"Mozilla/5.0 ({os}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v}.0.0.0 Safari/537.36";
        static string Safari(string v) => $"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{v} Safari/605.1.15";
        static string Firefox(string os, int v) => $"Mozilla/5.0 ({os}; rv:{v}.0) Gecko/20100101 Firefox/{v}.0";
        static string Edge(string os, int v) => Chrome(os, v) + $" Edg/{v}.0.0.0";
        static string Opera(string os, int v, int c) => Chrome(os, c) + $" OPR/{v}.0.0.0";

        const string WebKit = "AppleWebKit/605.1.15 (KHTML, like Gecko)";
        static string IosSafari(string v) => $"Mozilla/5.0 (iPhone; CPU iPhone OS {v.Replace('.', '_')} like Mac OS X) {WebKit} Version/{v} Mobile/15E148 Safari/604.1";
        static string IosChrome(string os, int v) => $"Mozilla/5.0 (iPhone; CPU iPhone OS {os} like Mac OS X) {WebKit} CriOS/{v}.0.6723.37 Mobile/15E148 Safari/604.1";
        static string IosFirefox(string os, int v) => $"Mozilla/5.0 (iPhone; CPU iPhone OS {os} like Mac OS X) {WebKit} FxiOS/{v}.0 Mobile/15E148 Safari/605.1.15";
        static string IosEdge(string os, int v) => $"Mozilla/5.0 (iPhone; CPU iPhone OS {os} like Mac OS X) {WebKit} EdgiOS/{v}.0.2849.80 Version/17.0 Mobile/15E148 Safari/604.1";
        static string AndroidChrome(string device, int android, int v) =>
            $"Mozilla/5.0 (Linux; Android {android}; {device}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v}.0.0.0 Mobile Safari/537.36";
        static string AndroidFirefox(int android, int v) => $"Mozilla/5.0 (Android {android}; Mobile; rv:{v}.0) Gecko/{v}.0 Firefox/{v}.0";
        static string Samsung(string device, int v, int c) =>
            $"Mozilla/5.0 (Linux; Android 14; SAMSUNG {device}) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/{v}.0 Chrome/{c}.0.0.0 Mobile Safari/537.36";

        static Identity Id(string name, DeviceOs os, string ua, string lang)
        {
            var firefoxEngine = name.StartsWith("Firefox", StringComparison.Ordinal) && os != DeviceOs.Ios;
            var vendor = firefoxEngine ? "" : os == DeviceOs.Ios || name.StartsWith("Safari", StringComparison.Ordinal) ? "Apple Computer, Inc." : "Google Inc.";
            var platform = os switch { DeviceOs.Mac => "MacIntel", DeviceOs.Ios => "iPhone", _ => "Linux armv81" };
            return new(name, os, ua, lang, platform, vendor, os == DeviceOs.Mac ? 0 : 5);
        }

        // Each browser family formats Accept-Language its own way.
        static string Lang(string l, bool firefox) => (l, firefox) switch
        {
            ("en-GB", true) => "en-GB,en;q=0.5",
            ("en-CA", true) => "en-CA,en;q=0.5",
            ("en-AU", true) => "en-AU,en;q=0.5",
            (_, true) => "en-US,en;q=0.5",
            ("en-GB", false) => "en-GB,en-US;q=0.9,en;q=0.8",
            ("en-CA", false) => "en-CA,en;q=0.9",
            ("en-AU", false) => "en-AU,en;q=0.9",
            _ => "en-US,en;q=0.9",
        };

        return
        [
            Id("Safari 17.6 / macOS", DeviceOs.Mac, Safari("17.6"), Lang("en-US", false)),
            Id("Safari 17.5 / macOS", DeviceOs.Mac, Safari("17.5"), Lang("en-GB", false)),
            Id("Safari 17.4 / macOS", DeviceOs.Mac, Safari("17.4"), Lang("en-CA", false)),
            Id("Chrome 130 / macOS", DeviceOs.Mac, Chrome(mac, 130), Lang("en-US", false)),
            Id("Chrome 129 / macOS", DeviceOs.Mac, Chrome(mac, 129), Lang("en-GB", false)),
            Id("Chrome 128 / macOS", DeviceOs.Mac, Chrome(mac, 128), Lang("en-AU", false)),
            Id("Firefox 128 / macOS", DeviceOs.Mac, Firefox(macFx, 128), Lang("en-US", true)),
            Id("Firefox 131 / macOS", DeviceOs.Mac, Firefox(macFx, 131), Lang("en-CA", true)),
            Id("Edge 130 / macOS", DeviceOs.Mac, Edge(mac, 130), Lang("en-US", false)),
            Id("Edge 129 / macOS", DeviceOs.Mac, Edge(mac, 129), Lang("en-GB", false)),
            Id("Opera 114 / macOS", DeviceOs.Mac, Opera(mac, 114, 128), Lang("en-AU", false)),

            Id("Safari 17.6 / iOS", DeviceOs.Ios, IosSafari("17.6"), Lang("en-US", false)),
            Id("Safari 17.5 / iOS", DeviceOs.Ios, IosSafari("17.5"), Lang("en-GB", false)),
            Id("Safari 17.4 / iOS", DeviceOs.Ios, IosSafari("17.4"), Lang("en-CA", false)),
            Id("Chrome 130 / iOS", DeviceOs.Ios, IosChrome("17_6", 130), Lang("en-US", false)),
            Id("Chrome 129 / iOS", DeviceOs.Ios, IosChrome("17_5", 129), Lang("en-AU", false)),
            Id("Firefox 131 / iOS", DeviceOs.Ios, IosFirefox("17_6", 131), Lang("en-US", false)),
            Id("Edge 130 / iOS", DeviceOs.Ios, IosEdge("17_6", 130), Lang("en-GB", false)),

            Id("Chrome 130 / Android", DeviceOs.Android, AndroidChrome("Pixel 8", 14, 130), Lang("en-US", false)),
            Id("Chrome 129 / Android", DeviceOs.Android, AndroidChrome("SM-S918B", 14, 129), Lang("en-GB", false)),
            Id("Chrome 128 / Android", DeviceOs.Android, AndroidChrome("Pixel 7", 13, 128), Lang("en-CA", false)),
            Id("Firefox 131 / Android", DeviceOs.Android, AndroidFirefox(14, 131), Lang("en-US", true)),
            Id("Samsung Internet 26 / Android", DeviceOs.Android, Samsung("SM-S918B", 26, 122), Lang("en-US", false)),
            Id("Edge 130 / Android", DeviceOs.Android, AndroidChrome("SM-A546B", 14, 130) + " EdgA/130.0.0.0", Lang("en-AU", false)),
            Id("Opera 84 / Android", DeviceOs.Android, AndroidChrome("Pixel 6", 13, 128) + " OPR/84.0.0.0", Lang("en-CA", false)),
        ];
    }
}

using System.Collections.Concurrent;

namespace CipherDNS;

/// <param name="Width">screen.width, in CSS pixels.</param>
/// <param name="Height">screen.height, in CSS pixels.</param>
/// <param name="AvailWidth">screen.availWidth.</param>
/// <param name="AvailHeight">screen.availHeight (height minus the menu bar on macOS).</param>
/// <param name="Dpr">window.devicePixelRatio.</param>
/// <param name="Depth">screen.colorDepth / pixelDepth.</param>
sealed record Display(int Width, int Height, int AvailWidth, int AvailHeight, double Dpr, int Depth);

/// <summary>
/// Monitor / screen sizes that pages read through JavaScript (screen.width / height / availWidth / availHeight /
/// colorDepth / pixelDepth and devicePixelRatio) instead of the real monitor. Each OS has its own pool that matches the
/// OS of the current browser identity: Mac displays, iPhone screens and Android phone screens. They are handed out as a
/// shuffled sequence like <see cref="Gpus"/>, and a site keeps the same screen for the whole session.
/// </summary>
static class Displays
{
    static readonly object gate = new();
    static readonly ConcurrentDictionary<string, Display> bySite = new(StringComparer.OrdinalIgnoreCase);
    static readonly Dictionary<DeviceOs, ShuffleDeck> decks = [];

    public static IReadOnlyList<Display> MacPool { get; } = BuildMac();
    public static IReadOnlyList<Display> IosPool { get; } = BuildIos();
    public static IReadOnlyList<Display> AndroidPool { get; } = BuildAndroid();

    static IReadOnlyList<Display> PoolOf(DeviceOs os) => os switch { DeviceOs.Mac => MacPool, DeviceOs.Ios => IosPool, _ => AndroidPool };

    public static void NewSession()
    {
        lock (gate)
        {
            bySite.Clear();
            decks.Clear();
        }
    }

    /// <summary>Drops the screen a site was given, so its next page load gets one matching its new identity.</summary>
    internal static void Forget(string siteKey) => bySite.TryRemove(siteKey, out _);

    /// <summary>The screen for a site: one that matches the OS of the identity that site sees, next in that OS's shuffled sequence.</summary>
    public static Display ForHost(string host)
    {
        var key = Gpus.SiteKey(host);
        if (bySite.TryGetValue(key, out var known)) return known;
        lock (gate)
        {
            if (bySite.TryGetValue(key, out known)) return known;
            var os = Identities.ForHost(host).Os;
            var pool = PoolOf(os);
            if (!decks.TryGetValue(os, out var deck)) decks[os] = deck = new ShuffleDeck(pool.Count);
            return bySite[key] = pool[deck.Next()];
        }
    }

    // macOS reserves 25 px at the top for the menu bar; the Dock is assumed hidden.
    static List<Display> BuildMac()
    {
        static Display D(int w, int h, double dpr) => new(w, h, w, h - 25, dpr, 24);
        return
        [
            D(1280, 800, 2), D(1440, 900, 2), D(1680, 1050, 2), D(1920, 1200, 2), D(1920, 1080, 1), D(1920, 1080, 2),
            D(2560, 1440, 1), D(2560, 1440, 2), D(2048, 1152, 2), D(1792, 1120, 2), D(1512, 982, 2), D(1728, 1117, 2),
            D(1366, 768, 1), D(1600, 900, 1), D(2304, 1440, 2), D(1470, 956, 2),
        ];
    }

    // iPhones report the full screen as available.
    static List<Display> BuildIos()
    {
        static Display D(int w, int h, double dpr) => new(w, h, w, h, dpr, 32);
        return
        [
            D(375, 667, 2), D(375, 812, 3), D(390, 844, 3), D(393, 852, 3), D(414, 896, 2), D(414, 896, 3),
            D(428, 926, 3), D(430, 932, 3), D(360, 780, 3), D(402, 874, 3),
        ];
    }

    static List<Display> BuildAndroid()
    {
        static Display D(int w, int h, double dpr) => new(w, h, w, h, dpr, 24);
        return
        [
            D(360, 800, 3), D(360, 760, 3), D(360, 640, 4), D(360, 740, 3), D(412, 915, 2.625), D(412, 892, 2.625),
            D(393, 851, 2.75), D(393, 873, 2.75), D(384, 854, 2.8125), D(411, 731, 2.625), D(412, 846, 2.625),
            D(384, 824, 3.75), D(320, 658, 2), D(360, 720, 3), D(412, 869, 2.625), D(390, 844, 3),
        ];
    }
}

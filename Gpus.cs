using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace CipherDNS;

/// <param name="Maker">intel, amd, nvidia, apple, qualcomm or arm.</param>
/// <param name="Model">The name as the driver reports it, without vendor decoration.</param>
/// <param name="Detail">Driver-specific suffix.</param>
/// <param name="Arch">Architecture name reported by WebGPU.</param>
sealed record Gpu(DeviceOs Os, string Maker, string Model, string Detail, string Arch);

/// <summary>
/// Older GPU models that pages see instead of the real one. Each OS (macOS, iOS, Android) has a pool of models matching
/// the OS of the current browser identity. They are handed out as a shuffled sequence: one after the other, every model
/// used once before any repeats, and the order is reshuffled from a cryptographic RNG each time the sequence runs out.
/// A site keeps the same GPU for the whole session (changing it between page loads would look broken); each new site
/// gets the next one in the sequence.
/// </summary>
static class Gpus
{
    static readonly object gate = new();
    static readonly ConcurrentDictionary<string, Gpu> bySite = new(StringComparer.OrdinalIgnoreCase);
    static readonly Dictionary<DeviceOs, ShuffleDeck> decks = [];

    public static IReadOnlyList<Gpu> MacPool { get; } = BuildMac();
    public static IReadOnlyList<Gpu> IosPool { get; } = BuildIos();
    public static IReadOnlyList<Gpu> AndroidPool { get; } = BuildAndroid();

    static IReadOnlyList<Gpu> PoolOf(DeviceOs os) => os switch { DeviceOs.Mac => MacPool, DeviceOs.Ios => IosPool, _ => AndroidPool };

    /// <summary>Starts a new session: every OS gets a fresh random sequence.</summary>
    public static void NewSession()
    {
        lock (gate)
        {
            bySite.Clear();
            decks.Clear();
        }
    }

    /// <summary>Drops the GPU a site was given, so its next page load gets one matching its new identity.</summary>
    internal static void Forget(string siteKey) => bySite.TryRemove(siteKey, out _);

    /// <summary>The GPU for a site: a model matching the OS of the identity that site sees, next in that OS's shuffled sequence.</summary>
    public static Gpu ForHost(string host)
    {
        var key = SiteKey(host);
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

    /// <summary>Pages on example.com and www.example.com share a GPU; so do their iframes.</summary>
    internal static string SiteKey(string host)
    {
        var parts = host.TrimEnd('.').ToLowerInvariant().Split('.');
        if (parts.Length <= 2) return string.Join('.', parts);
        var take = parts[^1].Length == 2 && parts[^2].Length <= 3 ? 3 : 2;
        return string.Join('.', parts[^take..]);
    }

    /// <summary>The unmasked vendor / renderer strings this GPU shows in the given browser.</summary>
    public static (string Vendor, string Renderer) Describe(Gpu g, Identity id)
    {
        // Every iOS browser is WebKit, and Safari on macOS hides the model too.
        if (id.Os == DeviceOs.Ios || id.Name.StartsWith("Safari", StringComparison.Ordinal)) return ("Apple Inc.", "Apple GPU");
        var firefox = id.Name.StartsWith("Firefox", StringComparison.Ordinal);
        if (g.Os == DeviceOs.Android)
            return g.Maker switch
            {
                "qualcomm" => firefox ? ("Qualcomm", g.Model) : ("Google Inc. (Qualcomm)", $"ANGLE (Qualcomm, {g.Model}, OpenGL ES 3.2)"),
                _ => firefox ? ("ARM", g.Model) : ("Google Inc. (ARM)", $"ANGLE (ARM, {g.Model}, OpenGL ES 3.2)"),
            };
        return g.Maker switch
        {
            "intel" => firefox ? ("Intel Inc.", g.Model) : ("Google Inc. (Intel Inc.)", $"ANGLE (Intel Inc., {g.Model}, OpenGL 4.1)"),
            "amd" => firefox ? ("ATI Technologies Inc.", g.Model) : ("Google Inc. (AMD)", $"ANGLE (AMD, {g.Model}, OpenGL 4.1)"),
            _ => firefox ? ("NVIDIA Corporation", g.Model) : ("Google Inc. (NVIDIA Corporation)", $"ANGLE (NVIDIA Corporation, {g.Model}, OpenGL 4.1)"),
        };
    }

    static List<Gpu> BuildMac()
    {
        static Gpu I(string m, string arch) => new(DeviceOs.Mac, "intel", m, "", arch);
        static Gpu A(string m, string arch) => new(DeviceOs.Mac, "amd", $"AMD Radeon {m} OpenGL Engine", "", arch);
        static Gpu N(string m, string arch) => new(DeviceOs.Mac, "nvidia", $"NVIDIA GeForce {m} OpenGL Engine", "", arch);
        return
        [
            I("Intel(R) HD Graphics 3000", "gen-6"), I("Intel(R) HD Graphics 4000", "gen-7"),
            I("Intel(R) HD Graphics 5000", "gen-7"), I("Intel(R) Iris(TM) Graphics 5100", "gen-7"),
            I("Intel(R) Iris(TM) Pro Graphics 5200", "gen-7"), I("Intel(R) HD Graphics 6000", "gen-8"),
            I("Intel(R) Iris(TM) Graphics 6100", "gen-8"), I("Intel(R) Iris(TM) Pro Graphics 6200", "gen-8"),
            I("Intel(R) HD Graphics 515", "gen-9"), I("Intel(R) Iris(TM) Graphics 540", "gen-9"),
            I("Intel(R) Iris(TM) Plus Graphics 640", "gen-9"), I("Intel(R) Iris(TM) Plus Graphics 655", "gen-9"),
            I("Intel(R) UHD Graphics 617", "gen-9"), I("Intel(R) UHD Graphics 630", "gen-9"),
            A("Pro 450", "gcn-4"), A("Pro 455", "gcn-4"), A("Pro 555", "gcn-4"), A("Pro 560", "gcn-4"),
            A("Pro 560X", "gcn-4"), A("Pro 570X", "gcn-4"), A("R9 M370X", "gcn-1"), A("HD 6770M", "terascale-2"),
            A("Pro Vega 20", "gcn-5"),
            N("GT 330M", "tesla"), N("GT 640M", "kepler"), N("GT 650M", "kepler"), N("GT 750M", "kepler"),
        ];
    }

    // iOS browsers all show "Apple GPU"; the model only feeds the WebGPU adapter description.
    static List<Gpu> BuildIos()
    {
        static Gpu P(string m, string arch) => new(DeviceOs.Ios, "apple", $"Apple {m} GPU", "", arch);
        return
        [
            P("A11", "common-2"), P("A12", "common-2"), P("A13", "common-3"), P("A14", "common-3"),
            P("A15", "common-3"), P("A16", "common-3"), P("A17 Pro", "metal-3"),
        ];
    }

    static List<Gpu> BuildAndroid()
    {
        static Gpu Q(string m, string arch) => new(DeviceOs.Android, "qualcomm", $"Adreno (TM) {m}", "", arch);
        static Gpu M(string m, string arch) => new(DeviceOs.Android, "arm", $"Mali-{m}", "", arch);
        return
        [
            Q("505", "adreno-5"), Q("506", "adreno-5"), Q("508", "adreno-5"), Q("509", "adreno-5"), Q("512", "adreno-5"),
            Q("530", "adreno-5"), Q("540", "adreno-5"), Q("610", "adreno-6"), Q("612", "adreno-6"), Q("616", "adreno-6"),
            Q("618", "adreno-6"), Q("619", "adreno-6"), Q("620", "adreno-6"), Q("630", "adreno-6"), Q("640", "adreno-6"),
            Q("642L", "adreno-6"), Q("650", "adreno-6"), Q("660", "adreno-6"),
            M("T830 MP2", "midgard"), M("T860 MP2", "midgard"), M("T880 MP4", "midgard"), M("G31 MP2", "bifrost"),
            M("G51", "bifrost"), M("G52 MC2", "bifrost"), M("G71 MP8", "bifrost"), M("G72 MP3", "bifrost"),
            M("G76 MC4", "bifrost"), M("G57 MC2", "valhall"), M("G77 MC9", "valhall"), M("G78 MP14", "valhall"),
        ];
    }
}

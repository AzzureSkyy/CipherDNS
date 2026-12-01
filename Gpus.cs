using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace CipherDNS;

enum GpuOs { Mac, Linux, ChromeOs }

/// <param name="Maker">intel, amd or nvidia.</param>
/// <param name="Model">The name as the driver reports it, without vendor decoration.</param>
/// <param name="Detail">Driver-specific suffix, e.g. the Mesa chip code.</param>
/// <param name="Arch">Architecture name reported by WebGPU.</param>
sealed record Gpu(GpuOs Os, string Maker, string Model, string Detail, string Arch);

/// <summary>
/// Older GPU models (roughly 2010-2018) that pages see instead of the real one. Each OS has more than 25 models matching
/// the OS of the current browser identity. They are handed out as a shuffled sequence: one after the other, every model
/// used once before any repeats, and the order is reshuffled from a cryptographic RNG each time the sequence runs out.
/// A site keeps the same GPU for the whole session (changing it between page loads would look broken); each new site
/// gets the next one in the sequence.
/// </summary>
static class Gpus
{
    static readonly object gate = new();
    static readonly ConcurrentDictionary<string, Gpu> bySite = new(StringComparer.OrdinalIgnoreCase);
    static readonly Dictionary<GpuOs, ShuffleDeck> decks = [];

    public static IReadOnlyList<Gpu> MacPool { get; } = BuildMac();
    public static IReadOnlyList<Gpu> LinuxPool { get; } = BuildLinux();
    public static IReadOnlyList<Gpu> ChromeOsPool { get; } = BuildChromeOs();

    public static GpuOs OsOf(Identity id) =>
        id.Name.EndsWith("macOS", StringComparison.Ordinal) ? GpuOs.Mac
        : id.Name.EndsWith("ChromeOS", StringComparison.Ordinal) ? GpuOs.ChromeOs
        : GpuOs.Linux;

    static IReadOnlyList<Gpu> PoolOf(GpuOs os) => os switch { GpuOs.Mac => MacPool, GpuOs.ChromeOs => ChromeOsPool, _ => LinuxPool };

    /// <summary>Starts a new session: every OS gets a fresh random sequence.</summary>
    public static void NewSession()
    {
        lock (gate)
        {
            bySite.Clear();
            decks.Clear();
        }
    }

    /// <summary>The GPU for a site: an older model matching the OS of the identity that site sees, next in that OS's shuffled sequence.</summary>
    public static Gpu ForHost(string host)
    {
        var key = SiteKey(host);
        if (bySite.TryGetValue(key, out var known)) return known;
        lock (gate)
        {
            if (bySite.TryGetValue(key, out known)) return known;
            var os = OsOf(Identities.ForHost(host));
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
        if (id.Name.StartsWith("Safari", StringComparison.Ordinal)) return ("Apple Inc.", "Apple GPU");
        var firefox = id.Name.StartsWith("Firefox", StringComparison.Ordinal);
        switch (g.Os)
        {
            case GpuOs.Mac:
                return g.Maker switch
                {
                    "intel" => firefox ? ("Intel Inc.", g.Model) : ("Google Inc. (Intel Inc.)", $"ANGLE (Intel Inc., {g.Model}, OpenGL 4.1)"),
                    "amd" => firefox ? ("ATI Technologies Inc.", g.Model) : ("Google Inc. (AMD)", $"ANGLE (AMD, {g.Model}, OpenGL 4.1)"),
                    _ => firefox ? ("NVIDIA Corporation", g.Model) : ("Google Inc. (NVIDIA Corporation)", $"ANGLE (NVIDIA Corporation, {g.Model}, OpenGL 4.1)"),
                };
            default:
                var gl = g.Arch is "gen-6" or "gen-7" ? "4.2" : "4.6";
                var mesa = g.Os == GpuOs.ChromeOs ? "OpenGL ES 3.2 Mesa 23.0.4" : $"OpenGL {gl} (Core Profile) Mesa 22.3.6";
                return g.Maker switch
                {
                    "intel" => firefox ? ("Intel", $"Mesa {g.Model}") : ("Google Inc. (Intel)", $"ANGLE (Intel, Mesa {g.Model}, {mesa})"),
                    "amd" => firefox ? ("AMD", g.Model + g.Detail) : ("Google Inc. (AMD)", $"ANGLE (AMD, {g.Model}{g.Detail}, {mesa})"),
                    _ => firefox ? ("NVIDIA Corporation", g.Model) : ("Google Inc. (NVIDIA Corporation)", $"ANGLE (NVIDIA Corporation, {g.Model}, OpenGL 4.5.0 NVIDIA 470.256.02)"),
                };
        }
    }

    static List<Gpu> BuildMac()
    {
        static Gpu I(string m, string arch) => new(GpuOs.Mac, "intel", m, "", arch);
        static Gpu A(string m, string arch) => new(GpuOs.Mac, "amd", $"AMD Radeon {m} OpenGL Engine", "", arch);
        static Gpu N(string m, string arch) => new(GpuOs.Mac, "nvidia", $"NVIDIA GeForce {m} OpenGL Engine", "", arch);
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

    static List<Gpu> BuildLinux()
    {
        static Gpu N(string m, string arch) => new(GpuOs.Linux, "nvidia", $"NVIDIA GeForce {m}/PCIe/SSE2", "", arch);
        static Gpu A(string m, string chip, string arch) =>
            new(GpuOs.Linux, "amd", $"AMD Radeon {m}", $" ({chip}, LLVM 15.0.6, DRM 3.49, 6.1.0-23-amd64)", arch);
        static Gpu I(string m, string chip, string arch) => new(GpuOs.Linux, "intel", $"Intel(R) {m} ({chip})", "", arch);
        return
        [
            N("GTX 560 Ti", "fermi"), N("GTX 650", "kepler"), N("GTX 660", "kepler"), N("GTX 750 Ti", "maxwell"),
            N("GTX 760", "kepler"), N("GTX 960", "maxwell"), N("GTX 970", "maxwell"), N("GT 710", "kepler"),
            N("GT 1030", "pascal"), N("GTX 1050", "pascal"), N("GTX 1050 Ti", "pascal"), N("GTX 1060 6GB", "pascal"),
            N("GTX 1070", "pascal"), N("GTX 1080", "pascal"),
            A("HD 7770 Series", "verde", "gcn-1"), A("HD 7850 Series", "pitcairn", "gcn-1"),
            A("R7 250 Series", "oland", "gcn-1"), A("R7 260X Series", "bonaire", "gcn-2"),
            A("R9 270X Series", "curacao", "gcn-1"), A("R9 380 Series", "tonga", "gcn-3"),
            A("RX 460 Graphics", "polaris11", "gcn-4"), A("RX 470 Graphics", "polaris10", "gcn-4"),
            A("RX 550 Series", "polaris12", "gcn-4"), A("RX 580 Series", "polaris10", "gcn-4"),
            I("HD Graphics 4000", "IVB GT2", "gen-7"), I("HD Graphics 4600", "HSW GT2", "gen-7"),
            I("HD Graphics 5500", "BDW GT2", "gen-8"), I("HD Graphics 520", "SKL GT2", "gen-9"),
            I("HD Graphics 530", "SKL GT2", "gen-9"), I("UHD Graphics 620", "KBL GT2", "gen-9"),
            I("HD Graphics 630", "KBL GT2", "gen-9"), I("UHD Graphics 630", "CFL GT2", "gen-9"),
        ];
    }

    static List<Gpu> BuildChromeOs()
    {
        static Gpu I(string m, string chip, string arch = "gen-9") => new(GpuOs.ChromeOs, "intel", $"Intel(R) {m} ({chip})", "", arch);
        static Gpu A(string m, string chip) =>
            new(GpuOs.ChromeOs, "amd", $"AMD Radeon {m}", $" ({chip}, LLVM 15.0.7, DRM 3.54, 5.15.0)", "gcn-3");
        return
        [
            I("HD Graphics 2000", "SNB GT1", "gen-6"), I("HD Graphics 3000", "SNB GT2", "gen-6"),
            I("HD Graphics 4000", "IVB GT2", "gen-7"), I("HD Graphics 4400", "HSW GT2", "gen-7"),
            I("HD Graphics", "BYT", "gen-7"), I("HD Graphics 5300", "BDW GT1", "gen-8"),
            I("HD Graphics 5500", "BDW GT2", "gen-8"), I("HD Graphics 400", "BSW"), I("HD Graphics 405", "BSW"),
            I("HD Graphics 500", "APL 3"), I("HD Graphics 505", "APL 18"), I("HD Graphics 510", "SKL GT1"),
            I("HD Graphics 515", "SKL GT2"), I("HD Graphics 520", "SKL GT2"), I("HD Graphics 530", "SKL GT2"),
            I("HD Graphics 610", "KBL GT1"), I("HD Graphics 615", "KBL GT2"), I("HD Graphics 620", "KBL GT2"),
            I("UHD Graphics 600", "GLK 2"), I("UHD Graphics 605", "GLK"), I("UHD Graphics 617", "AML GT2"),
            I("UHD Graphics 620", "KBL GT2"), I("UHD Graphics 610", "CFL GT1"),
            A("R2 Graphics", "stoney"), A("R4 Graphics", "stoney"), A("R5 Graphics", "stoney"),
        ];
    }
}

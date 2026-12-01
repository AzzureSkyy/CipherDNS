using System.Security.Cryptography;

namespace CipherDNS;

sealed record Identity(string Name, string UserAgent, string AcceptLanguage);

/// <summary>
/// 25 self-consistent desktop browser identities (UA + Accept-Language). One is picked at random for each connection
/// session and then kept for the whole session, because changing it per request breaks logins and looks like a bot.
/// Windows and mobile identities are left out: not the real OS, and mobile would switch sites to mobile layouts.
/// </summary>
static class Identities
{
    public static IReadOnlyList<Identity> All { get; } = Build();
    public static Identity Current { get; private set; } = All[0];

    public static Identity Randomize() => Current = All[RandomNumberGenerator.GetInt32(All.Count)];

    static List<Identity> Build()
    {
        const string mac = "Macintosh; Intel Mac OS X 10_15_7";
        const string macFx = "Macintosh; Intel Mac OS X 10.15";
        const string linux = "X11; Linux x86_64";
        const string cros = "X11; CrOS x86_64 14541.0.0";

        static string Chrome(string os, int v) => $"Mozilla/5.0 ({os}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v}.0.0.0 Safari/537.36";
        static string Safari(string v) => $"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{v} Safari/605.1.15";
        static string Firefox(string os, int v) => $"Mozilla/5.0 ({os}; rv:{v}.0) Gecko/20100101 Firefox/{v}.0";
        static string Edge(string os, int v) => Chrome(os, v) + $" Edg/{v}.0.0.0";
        static string Opera(string os, int v, int c) => Chrome(os, c) + $" OPR/{v}.0.0.0";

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
            new("Safari 17.6 / macOS", Safari("17.6"), Lang("en-US", false)),
            new("Safari 17.5 / macOS", Safari("17.5"), Lang("en-GB", false)),
            new("Safari 17.4 / macOS", Safari("17.4"), Lang("en-CA", false)),
            new("Chrome 130 / macOS", Chrome(mac, 130), Lang("en-US", false)),
            new("Chrome 129 / macOS", Chrome(mac, 129), Lang("en-GB", false)),
            new("Chrome 128 / macOS", Chrome(mac, 128), Lang("en-AU", false)),
            new("Firefox 128 / macOS", Firefox(macFx, 128), Lang("en-US", true)),
            new("Firefox 131 / macOS", Firefox(macFx, 131), Lang("en-CA", true)),
            new("Edge 130 / macOS", Edge(mac, 130), Lang("en-US", false)),
            new("Edge 129 / macOS", Edge(mac, 129), Lang("en-GB", false)),
            new("Opera 114 / macOS", Opera(mac, 114, 128), Lang("en-AU", false)),
            new("Firefox 128 / Linux", Firefox(linux, 128), Lang("en-US", true)),
            new("Firefox 131 / Linux", Firefox(linux, 131), Lang("en-GB", true)),
            new("Firefox 115 ESR / Linux", Firefox(linux, 115), Lang("en-AU", true)),
            new("Firefox 128 / Ubuntu", Firefox("X11; Ubuntu; Linux x86_64", 128), Lang("en-US", true)),
            new("Firefox 128 / Fedora", Firefox("X11; Fedora; Linux x86_64", 128), Lang("en-CA", true)),
            new("Firefox 128 / FreeBSD", Firefox("X11; FreeBSD amd64", 128), Lang("en-US", true)),
            new("Chrome 130 / Linux", Chrome(linux, 130), Lang("en-US", false)),
            new("Chrome 129 / Linux", Chrome(linux, 129), Lang("en-GB", false)),
            new("Chrome 128 / Linux", Chrome(linux, 128), Lang("en-CA", false)),
            new("Edge 130 / Linux", Edge(linux, 130), Lang("en-US", false)),
            new("Opera 113 / Linux", Opera(linux, 113, 127), Lang("en-GB", false)),
            new("Chrome 130 / ChromeOS", Chrome(cros, 130), Lang("en-US", false)),
            new("Chrome 129 / ChromeOS", Chrome(cros, 129), Lang("en-GB", false)),
            new("Firefox 130 / Linux", Firefox("X11; Linux x86_64", 130), Lang("en-US", true)),
        ];
    }
}

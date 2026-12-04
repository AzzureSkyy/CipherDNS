using System.Diagnostics;
using Microsoft.Win32;

namespace CipherDNS;

/// <summary>
/// Microsoft Store apps (such as the Apple TV app) run in a sandbox that Windows stops from reaching a proxy on 127.0.0.1, so with
/// the local proxy on they cannot connect at all. Streaming Store apps are therefore exempted from that loopback block while
/// connected; the proxy then passes their traffic through untouched. Only exemptions added here are removed again.
/// </summary>
static class StoreApps
{
    // Package-name fragments of streaming, music and call apps.
    static readonly string[] Patterns =
    [
        "apple", "netflix", "spotify", "disney", "primevideo", "amazonvideo", "hulu", "plex", "hbomax", "warnermedia",
        "peacock", "paramount", "crunchyroll", "twitch", "tubi", "pluto", "vimeo", "zoom", "webex.",
    ];

    const string Mappings = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings";
    static readonly string AddedPath = Path.Combine(Path.GetTempPath(), "CipherDNS", "loopback-exempt.txt");

    /// <summary>Installed Store apps (package family names) that look like streaming apps.</summary>
    internal static List<string> Find()
    {
        var found = new List<string>();
        try
        {
            using var root = Registry.CurrentUser.OpenSubKey(Mappings);
            if (root == null) return found;
            foreach (var sid in root.GetSubKeyNames())
            {
                using var k = root.OpenSubKey(sid);
                if (k?.GetValue("Moniker") is not string family) continue;
                var f = family.ToLowerInvariant();
                if (Patterns.Any(f.Contains) && !found.Contains(family, StringComparer.OrdinalIgnoreCase)) found.Add(family);
            }
        }
        catch { }
        return found;
    }

    public static void Apply(Action<string>? log)
    {
        try
        {
            var apps = Find();
            if (apps.Count == 0) return;
            var existing = Run("LoopbackExempt -s") ?? "";
            var added = File.Exists(AddedPath) ? File.ReadAllLines(AddedPath).ToList() : [];
            foreach (var family in apps)
            {
                if (added.Contains(family, StringComparer.OrdinalIgnoreCase)) continue;
                if (existing.Contains(family, StringComparison.OrdinalIgnoreCase)) continue; // already exempt before us: leave it that way
                if (Run($"LoopbackExempt -a -n={family}") == null) continue;
                added.Add(family);
                log?.Invoke($"Store app '{family.Split('_')[0]}' can now reach the local proxy (it is passed through, not scrubbed).");
            }
            if (added.Count > 0)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(AddedPath)!);
                File.WriteAllLines(AddedPath, added);
            }
        }
        catch { }
    }

    /// <summary>Removes the exemptions this app added.</summary>
    public static void Remove()
    {
        try
        {
            if (!File.Exists(AddedPath)) return;
            foreach (var family in File.ReadAllLines(AddedPath).Where(l => l.Length > 0))
                Run($"LoopbackExempt -d -n={family}");
            File.Delete(AddedPath);
        }
        catch { }
    }

    static string? Run(string args)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo("CheckNetIsolation.exe", args)
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
            });
            if (p == null) return null;
            var output = p.StandardOutput.ReadToEndAsync();
            if (!p.WaitForExit(15000)) { try { p.Kill(); } catch { } return null; }
            return p.ExitCode == 0 ? output.Result : null;
        }
        catch { return null; }
    }
}

namespace CipherDNS;

/// <summary>
/// Changes the parts of Windows' TCP/IP fingerprint (as seen by p0f-style sites) that can be changed without a driver:
/// the initial TTL / hop limit (Windows 128 -> 64, like Linux/macOS/Android) and TCP timestamps (off -> on).
/// The original values are kept in %TEMP% and restored on disconnect, or on next launch after a crash.
/// </summary>
static class TcpStack
{
    public const int MaskedHopLimit = 64;
    static readonly string BackupPath = Path.Combine(Path.GetTempPath(), "CipherDNS", "tcp-backup.txt");

    public static bool IsApplied => File.Exists(BackupPath);

    public static void Apply(Action<string>? log)
    {
        // Keep the first backup so a re-apply never records our own values as the originals.
        if (!File.Exists(BackupPath))
        {
            var hop4 = ReadInt("(Get-NetIPv4Protocol).DefaultHopLimit");
            var hop6 = ReadInt("(Get-NetIPv6Protocol).DefaultHopLimit");
            // Get-NetTCPSetting returns the same enum names on every Windows language (netsh's text is localized).
            var ts = Engine.RunPs("(Get-NetTCPSetting -SettingName Internet).Timestamps").Trim().ToLowerInvariant();
            Directory.CreateDirectory(Path.GetDirectoryName(BackupPath)!);
            File.WriteAllLines(BackupPath, [$"hop4={hop4}", $"hop6={hop6}", $"ts={ts}"]);
        }

        Engine.RunPs($"Set-NetIPv4Protocol -DefaultHopLimit {MaskedHopLimit}; Set-NetIPv6Protocol -DefaultHopLimit {MaskedHopLimit}");
        var ok = ReadInt("(Get-NetIPv4Protocol).DefaultHopLimit") == MaskedHopLimit;
        // Only touch timestamps if the original value could be read, so a non-English netsh can't leave it in a wrong state.
        if (ReadBackup().GetValueOrDefault("ts") is "enabled" or "disabled")
            Engine.RunPs("netsh int tcp set global timestamps=enabled");
        log?.Invoke(ok
            ? $"TCP/IP fingerprint masked: TTL {MaskedHopLimit} (not Windows' 128) and TCP timestamps on."
            : "Could not change the TCP/IP hop limit.");
    }

    public static void Restore(Action<string>? log = null)
    {
        if (!File.Exists(BackupPath)) return;
        var b = ReadBackup();
        if (int.TryParse(b.GetValueOrDefault("hop4"), out var h4) && h4 is > 0 and <= 255)
            Engine.RunPs($"Set-NetIPv4Protocol -DefaultHopLimit {h4}");
        if (int.TryParse(b.GetValueOrDefault("hop6"), out var h6) && h6 is > 0 and <= 255)
            Engine.RunPs($"Set-NetIPv6Protocol -DefaultHopLimit {h6}");
        if (b.GetValueOrDefault("ts") is "enabled" or "disabled")
            Engine.RunPs($"netsh int tcp set global timestamps={b["ts"]}");
        File.Delete(BackupPath);
        log?.Invoke("TCP/IP fingerprint settings restored.");
    }

    static Dictionary<string, string> ReadBackup() =>
        File.ReadAllLines(BackupPath).Select(l => l.Split('=', 2)).Where(p => p.Length == 2)
            .ToDictionary(p => p[0], p => p[1].Trim());

    static int ReadInt(string expr) =>
        int.TryParse(Engine.RunPs(expr).Trim(), out var v) ? v : 0;
}

namespace CipherDNS;

/// <summary>
/// Restores the legacy TTL/timestamp changes made by older CipherDNS builds. A Windows TCP stack cannot reliably
/// impersonate macOS or iOS without a packet driver or an Apple-based remote exit; the old TTL-64 approximation was
/// ambiguous and could be classified as Android/Linux by p0f-style detectors.
/// </summary>
static class TcpStack
{
    static readonly string BackupPath = Path.Combine(Path.GetTempPath(), "CipherDNS", "tcp-backup.txt");

    public static bool IsApplied => File.Exists(BackupPath);

    public static void Apply(Action<string>? log)
    {
        Restore();
        log?.Invoke("TCP/IP stack left unchanged: the browser identity is macOS/iOS, but Windows TCP cannot safely imitate Apple without a packet driver or remote Apple exit.");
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

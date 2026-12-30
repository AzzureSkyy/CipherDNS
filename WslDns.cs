using System.Diagnostics;
using System.Text;

namespace CipherDNS;

internal static class WslDns
{
    internal sealed record Result(bool Success, string Message);

    public static async Task<Result> TestAsync()
    {
        var exe = Path.Combine(Environment.SystemDirectory, "wsl.exe");
        if (!File.Exists(exe)) return new(true, "WSL is not installed.");
        try
        {
            var running = await RunAsync(exe, "--list", "--running", "--quiet");
            if (running.ExitCode != 0) return new(false, "WSL check failed: " + running.Error.Trim());
            var distros = running.Output.Replace("\0", "").Split(['\r', '\n'],
                StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (distros.Length == 0) return new(true, "WSL: no running distributions (stopped distributions were not started).");
            var lines = new List<string>();
            bool success = true;
            foreach (var distro in distros)
            {
                var config = await RunAsync(exe, "--distribution", distro, "--exec", "cat", "/etc/resolv.conf");
                var lookup = await RunAsync(exe, "--distribution", distro, "--exec", "getent", "ahostsv4", "example.com");
                if (config.ExitCode != 0 || lookup.ExitCode != 0 || string.IsNullOrWhiteSpace(lookup.Output))
                {
                    success = false;
                    var error = (config.Error + " " + lookup.Error).Trim();
                    lines.Add($"WSL {distro}: DNS check failed (resolv.conf exit {config.ExitCode}, lookup exit {lookup.ExitCode}). {error}");
                    continue;
                }
                var servers = config.Output.Split('\n').Select(line => line.Trim())
                    .Where(line => line.StartsWith("nameserver ", StringComparison.Ordinal) || line.StartsWith("nameserver\t", StringComparison.Ordinal));
                lines.Add($"WSL {distro}: example.com resolved; {string.Join(", ", servers)}. Use WSL DNS tunneling to inherit Windows/CipherDNS DNS; a successful lookup alone does not prove encrypted routing.");
            }
            return new(success, string.Join(Environment.NewLine, lines));
        }
        catch (Exception e) when (e is IOException or System.ComponentModel.Win32Exception or TimeoutException)
        {
            return new(false, "WSL check failed: " + e.Message);
        }
    }

    static async Task<(int ExitCode, string Output, string Error)> RunAsync(string exe, params string[] args)
    {
        var start = new ProcessStartInfo(exe)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = args[0] == "--list" ? Encoding.Unicode : Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var arg in args) start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new IOException("Could not start WSL diagnostics.");
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        try { await process.WaitForExitAsync(timeout.Token); }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync();
            throw new TimeoutException("WSL diagnostics timed out after 15 seconds.");
        }
        return (process.ExitCode, await output, await error);
    }
}

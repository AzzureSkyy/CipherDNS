namespace CipherDNS;

static class Program
{
    [STAThread]
    static int Main(string[] args)
    {
        if (args.Contains("--test-wsl"))
        {
            var result = WslDns.TestAsync().GetAwaiter().GetResult();
            Console.WriteLine(result.Message);
            return result.Success ? 0 : 1;
        }

        // Installer / uninstaller helpers for the permanent local root certificate (exit code 0 = ok).
        if (args.Contains("--install-ca")) return MitmCa.InstallPermanent();
        if (args.Contains("--remove-ca")) { MitmCa.RemovePermanent(); return 0; }
        if (args.Contains("--check-ca")) return MitmCa.IsPermanentInstalled() ? 0 : 1;

        // Used by the installer / uninstaller: stop any running copy and put Windows back the way it was.
        if (args.Contains("--cleanup"))
        {
            Cleanup(removeStartup: args.Contains("--remove-startup"));
            return 0;
        }

        if (args.Contains("--enable-startup"))
        {
            Startup.Set(true);
            return 0;
        }

        // Watches the main app; if it dies without cleaning up (crash, End Task, power loss of the process), put Windows back.
        var g = Array.IndexOf(args, "--guard");
        if (g >= 0 && g + 1 < args.Length && int.TryParse(args[g + 1], out var parent))
            return Guard(parent, g + 2 < args.Length && int.TryParse(args[g + 2], out var n) ? n : 0);

        var cr = Array.IndexOf(args, "--crash-restarts");
        if (cr >= 0 && cr + 1 < args.Length && int.TryParse(args[cr + 1], out var restarts)) crashRestarts = restarts;

        using var single = new Mutex(true, "CipherDNS.SingleInstance", out var first);
        if (!first)
        {
            MessageBox.Show("CipherDNS is already running (check the tray).", "CipherDNS");
            return 0;
        }
        ApplicationConfiguration.Initialize();
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.Run(new MainForm(args.Contains("--tray")));
        return 0;
    }

    static int crashRestarts;
    const int MaxCrashRestarts = 5;

    static int Guard(int parentPid, int restarts)
    {
        int? exitCode = null;
        try
        {
            using var parent = System.Diagnostics.Process.GetProcessById(parentPid);
            parent.WaitForExit();
            exitCode = parent.ExitCode;
        }
        catch { } // already gone
        Thread.Sleep(1500);
        // A clean exit already restored everything (nothing to do). A newly started copy repairs leftovers itself on launch.
        if (Mutex.TryOpenExisting("CipherDNS.SingleInstance", out var other)) { other.Dispose(); return 0; }
        Cleanup(removeStartup: false, killOthers: false);
        // 0 = normal quit; 1 / -1 = ended on purpose (Task Manager, installer, Kill). Anything else is a crash: start again, fresh.
        if (exitCode is not (null or 0 or 1 or -1) && restarts < MaxCrashRestarts && Environment.ProcessPath is { } exe)
        {
            try
            {
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(exe, $"--tray --crash-restarts {restarts + 1}")
                { UseShellExecute = false })?.Dispose();
            }
            catch { }
        }
        return 0;
    }

    static bool guardStarted;

    /// <summary>Starts the guard for this process, once. It is launched through cmd so it is not a child of the app and survives "end process tree".</summary>
    public static void StartGuard()
    {
        if (guardStarted || Environment.ProcessPath is not { } exe) return;
        guardStarted = true;
        try
        {
            var cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe");
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(cmd,
                $"/c start \"\" /b \"{exe}\" --guard {Environment.ProcessId} {crashRestarts}")
            { UseShellExecute = false, CreateNoWindow = true })?.Dispose();
        }
        catch { guardStarted = false; }
    }

    static void Cleanup(bool removeStartup, bool killOthers = true)
    {
        var self = Environment.ProcessId;
        var exe = Environment.ProcessPath;
        foreach (var p in killOthers ? System.Diagnostics.Process.GetProcessesByName("CipherDNS") : [])
        {
            try
            {
                // Only the copy being replaced or removed, never a different install of the app.
                if (p.Id != self && string.Equals(p.MainModule?.FileName, exe, StringComparison.OrdinalIgnoreCase))
                { p.Kill(entireProcessTree: true); p.WaitForExit(5000); }
            }
            catch { }
            finally { p.Dispose(); }
        }
        try
        {
            using var engine = new Engine();
            engine.RestoreWindowsDns();
            engine.CleanupStale();
        }
        catch { }
        try { NetTune.Restore(null); } catch { }
        if (removeStartup) { try { Startup.Set(false); } catch { } }
    }
}

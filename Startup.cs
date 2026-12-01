using System.Diagnostics;

namespace CipherDNS;

// A Run-key entry can't launch a requireAdministrator app without a UAC prompt,
// so startup uses a logon scheduled task with highest privileges instead.
static class Startup
{
    const string TaskName = "CipherDNS";

    public static bool IsEnabled() => Schtasks($"/Query /TN \"{TaskName}\"") == 0;

    public static bool Set(bool enable)
    {
        if (!enable) return Schtasks($"/Delete /TN \"{TaskName}\" /F") == 0;
        var exe = Environment.ProcessPath!;
        return Schtasks($"/Create /TN \"{TaskName}\" /TR \"\\\"{exe}\\\" --tray\" /SC ONLOGON /RL HIGHEST /F") == 0;
    }

    static int Schtasks(string args)
    {
        using var p = Process.Start(new ProcessStartInfo("schtasks.exe", args)
        {
            CreateNoWindow = true, UseShellExecute = false,
            RedirectStandardOutput = true, RedirectStandardError = true,
        })!;
        p.StandardOutput.ReadToEnd();
        p.StandardError.ReadToEnd();
        p.WaitForExit();
        return p.ExitCode;
    }
}

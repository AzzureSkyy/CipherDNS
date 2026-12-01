using System.Diagnostics;
using System.Text;

namespace CipherDNS;

// A Run-key entry can't launch a requireAdministrator app without a UAC prompt,
// so startup uses a logon scheduled task with highest privileges instead.
// schtasks.exe creates tasks in legacy Vista/2008 compatibility mode that refuse to start on battery
// and get stopped after 3 days, which is what made auto-start silently stop working. The task is
// therefore registered through the ScheduledTasks module with modern settings.
static class Startup
{
    const string TaskName = "CipherDNS";

    public static bool IsEnabled() => Schtasks($"/Query /TN \"{TaskName}\"").Code == 0;

    public static bool Set(bool enable)
    {
        if (!enable) return Schtasks($"/Delete /TN \"{TaskName}\" /F").Code == 0;
        return Register(Environment.ProcessPath!);
    }

    /// <summary>Re-registers a startup task made by an older version (legacy settings) if it points at this exe.</summary>
    public static void UpgradeIfNeeded()
    {
        var exe = Environment.ProcessPath!;
        var (code, xml) = Schtasks($"/Query /TN \"{TaskName}\" /XML");
        if (code != 0 || !xml.Contains(exe, StringComparison.OrdinalIgnoreCase)) return;
        if (!xml.Contains("<DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>", StringComparison.Ordinal)) return;
        Register(exe);
    }

    static bool Register(string exe)
    {
        var user = $"{Environment.UserDomainName}\\{Environment.UserName}".Replace("'", "''");
        var script = $"""
            $ErrorActionPreference = 'Stop'
            $action = New-ScheduledTaskAction -Execute '{exe.Replace("'", "''")}' -Argument '--tray'
            $trigger = New-ScheduledTaskTrigger -AtLogOn -User '{user}'
            $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
            $settings.Compatibility = 'Win8'
            $principal = New-ScheduledTaskPrincipal -UserId '{user}' -LogonType Interactive -RunLevel Highest
            Register-ScheduledTask -TaskName '{TaskName}' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
            """;
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        using var p = Process.Start(new ProcessStartInfo("powershell.exe", $"-NoProfile -NonInteractive -EncodedCommand {encoded}")
        {
            CreateNoWindow = true, UseShellExecute = false,
            RedirectStandardOutput = true, RedirectStandardError = true,
        })!;
        var (code, _) = Run(p);
        return code == 0;
    }

    // A hung child process must never freeze the app: read output in the background and give up after a minute.
    static (int Code, string Output) Run(Process p)
    {
        var output = p.StandardOutput.ReadToEndAsync();
        _ = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(60_000))
        {
            try { p.Kill(entireProcessTree: true); } catch { }
            return (-1, "");
        }
        p.WaitForExit(); // flush the redirected streams
        return (p.ExitCode, output.Result);
    }

    static (int Code, string Output) Schtasks(string args)
    {
        using var p = Process.Start(new ProcessStartInfo("schtasks.exe", args)
        {
            CreateNoWindow = true, UseShellExecute = false,
            RedirectStandardOutput = true, RedirectStandardError = true,
        })!;
        return Run(p);
    }
}

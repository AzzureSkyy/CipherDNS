using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Text;

namespace CipherDNS;

/// <summary>The on/off options of a session. They can be changed while connected (see <see cref="Engine.Apply"/>).</summary>
public sealed record Options(bool BlockIpv6, bool LockDns, bool MaskTcp, bool ScrubHttp, bool DecryptHttps, bool SpoofGpu, bool BlockTelemetry, bool SmartApps = true, bool ObfuscateBrowserLocation = true);

/// <summary>Runs the bundled dnscrypt-proxy engine and points Windows DNS at it.</summary>
public sealed class Engine : IDisposable
{
    readonly string engineDir = Path.Combine(AppContext.BaseDirectory, "engine");
    // Everything the app writes lives in %TEMP% and is removed on disconnect; nothing is kept in AppData.
    readonly string tempDir = Path.Combine(Path.GetTempPath(), "CipherDNS");
    readonly object gate = new();
    Process? process;
    bool ready;
    // True while the engine process is being swapped for one with a new config, so the app doesn't look disconnected.
    bool reloading;
    // Changes whenever a session starts or stops, so a background change that began earlier can tell it is stale.
    int generation;
    Options opts = new(true, true, false, true, false, true, true, true, true);
    readonly object applyLock = new();
    System.Threading.Timer? watchdog;

    public event Action<string>? Log;
    /// <summary>Engine is answering and Windows DNS points at it.</summary>
    public event Action? Ready;
    /// <summary>Engine exited on its own (argument: whether it had been ready).</summary>
    public event Action<bool>? Died;
    public bool Running => reloading || process is { HasExited: false };
    public bool IsReady => ready && Running;
    public Provider? Current { get; private set; }

    string RunDir => Path.Combine(tempDir, "run");
    string ConfigPath => Path.Combine(RunDir, "dnscrypt-proxy.toml");
    string BackupPath => Path.Combine(tempDir, "dns-backup.txt");

    public Engine()
    {
        MigrateLegacyData();
        // Older builds changed TTL/timestamps and could be classified as Android/Linux. Restore that legacy state on launch.
        try { TcpStack.Restore(); } catch { }
        // A VPN connecting or reconnecting changes adapters and DNS; re-apply right away instead of waiting for the next check.
        NetworkChange.NetworkAddressChanged += OnNetworkChanged;
    }

    void OnNetworkChanged(object? sender, EventArgs e) =>
        _ = Task.Run(async () => { await Task.Delay(700); Watchdog(); });

    // Older versions kept state in %AppData%\CipherDNS. Keep its DNS backup so DNS can still be restored, then remove the folder.
    void MigrateLegacyData()
    {
        try
        {
            var legacy = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "CipherDNS");
            if (!Directory.Exists(legacy)) return;
            var old = Path.Combine(legacy, "dns-backup.txt");
            if (File.Exists(old) && !File.Exists(BackupPath))
            {
                Directory.CreateDirectory(tempDir);
                File.Copy(old, BackupPath);
            }
            Directory.Delete(legacy, recursive: true);
        }
        catch { }
    }

    // A crashed session can leave an engine holding port 53, which makes every later start fail.
    void KillOrphanEngines()
    {
        var exe = Path.GetFullPath(Path.Combine(engineDir, "dnscrypt-proxy.exe"));
        foreach (var p in Process.GetProcessesByName("dnscrypt-proxy"))
        {
            try
            {
                if (string.Equals(p.MainModule?.FileName, exe, StringComparison.OrdinalIgnoreCase))
                {
                    p.Kill(entireProcessTree: true);
                    p.WaitForExit(3000);
                }
            }
            catch { }
            finally { p.Dispose(); }
        }
    }

    void ResetRunDir()
    {
        try { if (Directory.Exists(RunDir)) Directory.Delete(RunDir, recursive: true); } catch { }
        Directory.CreateDirectory(RunDir);
    }

    void DeleteTempData()
    {
        try { if (Directory.Exists(RunDir)) Directory.Delete(RunDir, recursive: true); } catch { }
        try
        {
            if (Directory.Exists(tempDir) && !Directory.EnumerateFileSystemEntries(tempDir).Any())
                Directory.Delete(tempDir);
        }
        catch { }
    }

    public void Start(Provider provider, Options options)
    {
        Stop(restoreDns: false);
        lock (gate) opts = options;
        KillOrphanEngines();
        Preflight();
        ResetRunDir();
        var proc = CreateEngineProcess(provider, options);
        SeedResolverList();
        lock (gate)
        {
            ready = false;
            process = proc;
            Current = provider;
        }
        proc.Start();
        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();
        _ = Task.Run(() => WaitUntilServing(proc));
    }

    // Writes the config for these options and returns the (not yet started) engine process.
    Process CreateEngineProcess(Provider provider, Options o)
    {
        File.WriteAllText(ConfigPath, BuildConfig(provider, o.BlockIpv6, o.BlockTelemetry));
        if (o.BlockTelemetry)
        {
            File.WriteAllText(Path.Combine(RunDir, Telemetry.BlockedNamesFile), Telemetry.BlockedNames());
            Log?.Invoke($"Blocking non-essential telemetry and ad / device targeting domains ({Telemetry.BlockedCount} rules; Windows Update, driver downloads and sign-in are not affected).");
        }
        var psi = new ProcessStartInfo(Path.Combine(engineDir, "dnscrypt-proxy.exe"),
            $"-config \"{ConfigPath}\"")
        {
            WorkingDirectory = RunDir,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
        proc.OutputDataReceived += (_, e) => OnEngineLine(proc, e.Data);
        proc.ErrorDataReceived += (_, e) => OnEngineLine(proc, e.Data);
        proc.Exited += (_, _) => OnEngineExited(proc);
        return proc;
    }

    /// <summary>
    /// Applies changed options to a running session without disconnecting: DNS lock, TCP masking, the header proxy and its
    /// HTTPS / spoofing / telemetry modes are switched on the spot. IPv6 blocking and the telemetry blocklist live in the engine's
    /// config, so the engine process is swapped for one with the new config (Windows DNS stays pointed at it; lookups pause for a second or two).
    /// When nothing is connected the options are simply remembered for the next connect.
    /// </summary>
    public void Apply(Options n)
    {
        lock (applyLock)
        {
            Options old; bool up; Provider? prov; int g;
            lock (gate)
            {
                old = opts; opts = n; g = generation;
                up = process is { HasExited: false }; prov = Current;
            }
            if (old == n || !up || prov == null) return;

            if (old.BlockIpv6 != n.BlockIpv6 || old.BlockTelemetry != n.BlockTelemetry)
                ReloadEngine(prov, n, g);

            if (!IsReady || Stale(g)) { FinishStale(g); return; }
            try
            {
                if (old.LockDns != n.LockDns)
                {
                    if (n.LockDns) AddDnsLock();
                    else { RemoveDnsLock(); Log?.Invoke("DNS lock removed; VPN or adapter DNS settings can be used again."); }
                }
                if (old.MaskTcp != n.MaskTcp)
                {
                    if (n.MaskTcp) TcpStack.Apply(Log); else TcpStack.Restore(Log);
                }
                ApplyProxyChange(old, n);
            }
            catch (Exception e) { Log?.Invoke("Could not apply the change: " + e.Message); }
            FinishStale(g);
        }
    }

    bool Stale(int g) { lock (gate) return generation != g; }

    // The session was stopped while a change was being applied: make sure nothing it just switched on is left behind.
    void FinishStale(int g)
    {
        bool stoppedAndIdle;
        lock (gate) stoppedAndIdle = generation != g && process == null && !reloading;
        if (stoppedAndIdle) { try { RestoreWindowsDns(); } catch { } }
    }

    void ApplyProxyChange(Options old, Options n)
    {
        if (!n.ScrubHttp)
        {
            if (old.ScrubHttp) HeaderProxy.Stop(Log);
            return;
        }
        if (!old.ScrubHttp || old.DecryptHttps != n.DecryptHttps)
        {
            HeaderProxy.Stop(null);
            HeaderProxy.Start(Log, n.DecryptHttps, n.SpoofGpu, n.BlockTelemetry, n.SmartApps, n.ObfuscateBrowserLocation);
            return;
        }
        if (old.SpoofGpu != n.SpoofGpu || old.BlockTelemetry != n.BlockTelemetry || old.SmartApps != n.SmartApps || old.ObfuscateBrowserLocation != n.ObfuscateBrowserLocation)
            HeaderProxy.SetOptions(Log, n.SpoofGpu, n.BlockTelemetry, n.SmartApps, n.ObfuscateBrowserLocation);
    }

    void ReloadEngine(Provider prov, Options n, int g)
    {
        Process? oldp;
        lock (gate)
        {
            if (generation != g || process == null) return;
            oldp = process;
            process = null;
            reloading = true;
        }
        Log?.Invoke("Reloading the DNS engine with the new settings...");
        try { oldp.Kill(entireProcessTree: true); oldp.WaitForExit(3000); } catch { }
        oldp.Dispose();
        Process? newp = null;
        try
        {
            newp = CreateEngineProcess(prov, n);
            newp.Start();
            bool abandoned;
            lock (gate)
            {
                abandoned = generation != g;
                if (!abandoned) { process = newp; reloading = false; }
            }
            if (abandoned)
            {
                try { newp.Kill(entireProcessTree: true); } catch { }
                newp.Dispose();
                return;
            }
            newp.BeginOutputReadLine();
            newp.BeginErrorReadLine();
            if (newp.HasExited) { OnEngineExited(newp); return; }
            var serving = WaitUntilServing(newp);
            if (serving.Wait(20_000)) Log?.Invoke("DNS engine reloaded.");
            else Log?.Invoke("The DNS engine is taking a while to answer after the reload.");
        }
        catch (Exception ex)
        {
            try { newp?.Kill(entireProcessTree: true); } catch { }
            newp?.Dispose();
            bool mine;
            lock (gate)
            {
                reloading = false;
                mine = generation == g && process == null;
                if (mine)
                {
                    ready = false; Current = null;
                    watchdog?.Dispose(); watchdog = null;
                }
            }
            if (!mine) return;
            try { RestoreWindowsDns(); } catch { }
            DeleteTempData();
            Log?.Invoke("The DNS engine could not be reloaded (" + ex.Message + "); Windows DNS restored.");
            Died?.Invoke(true);
        }
    }

    // Sends a real lookup to the engine; Windows DNS is only redirected once it answers, otherwise DNS would go dead.
    async Task WaitUntilServing(Process proc)
    {
        var query = new byte[] { 0x43, 0x49, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
            7, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e', 3, (byte)'c', (byte)'o', (byte)'m', 0, 0, 1, 0, 1 };
        while (process == proc)
        {
            try
            {
                using var udp = new System.Net.Sockets.UdpClient();
                udp.Connect(IPAddress.Loopback, 53);
                await udp.SendAsync(query);
                using var cts = new CancellationTokenSource(2000);
                var reply = (await udp.ReceiveAsync(cts.Token)).Buffer;
                // NOERROR with at least one answer record.
                if (reply.Length > 12 && (reply[3] & 0x0F) == 0 && (reply[6] | reply[7]) != 0)
                {
                    MarkReady(proc);
                    return;
                }
            }
            catch { }
            await Task.Delay(1000);
        }
    }

    void MarkReady(Process proc)
    {
        lock (gate)
        {
            if (process != proc || ready) return;
            try { PointWindowsDnsHere(); }
            catch (Exception e) { Log?.Invoke("Could not change Windows DNS: " + e.Message); return; }
            ready = true;
            watchdog = new System.Threading.Timer(_ => Watchdog(), null, 4000, 4000);
        }
        Ready?.Invoke();
    }

    // Starts with a bundled copy of the signed resolver list (if present) so connecting doesn't depend on a download.
    void SeedResolverList()
    {
        foreach (var name in new[] { "public-resolvers.md", "public-resolvers.md.minisig" })
        {
            var src = Path.Combine(engineDir, name);
            if (File.Exists(src)) File.Copy(src, Path.Combine(RunDir, name), overwrite: true);
        }
    }

    void OnEngineLine(Process proc, string? line)
    {
        if (line == null) return;
        // Informational only: the config is rewritten on every connect, so hot reload is never needed.
        if (line.Contains("Hot reload is disabled", StringComparison.OrdinalIgnoreCase)) return;
        Log?.Invoke(line);
    }

    void OnEngineExited(Process proc)
    {
        bool wasReady;
        lock (gate)
        {
            if (process != proc) return; // stopped on purpose
            wasReady = ready;
            ready = false;
            process = null;
            Current = null;
            watchdog?.Dispose();
            watchdog = null;
            try { RestoreWindowsDns(); } catch { }
            DeleteTempData();
        }
        proc.Dispose();
        Log?.Invoke(wasReady ? "Engine stopped unexpectedly; Windows DNS restored." : "Engine exited before it was ready.");
        Died?.Invoke(wasReady);
    }

    public void Stop(bool restoreDns = true)
    {
        Process? p;
        lock (gate)
        {
            p = process;
            process = null;
            ready = false;
            reloading = false;
            generation++;
            Current = null;
            watchdog?.Dispose();
            watchdog = null;
        }
        if (p is { HasExited: false })
        {
            try { p.Kill(entireProcessTree: true); p.WaitForExit(3000); } catch { }
        }
        p?.Dispose();
        if (restoreDns)
        {
            RestoreWindowsDns();
            DeleteTempData();
        }
        else { RemoveDnsLock(); FlushDnsCache(); }
    }

    static string BuildConfig(Provider provider, bool blockIpv6, bool blockTelemetry)
    {
        var sb = new StringBuilder();
        if (provider.ResolverNames.Length > 0)
            sb.AppendLine("server_names = [" +
                string.Join(", ", provider.ResolverNames.Select(n => $"'{n}'")) + "]");
        sb.AppendLine("listen_addresses = ['127.0.0.1:53'" + (HasIpv6Loopback ? ", '[::1]:53'" : "") + "]");
        sb.AppendLine("""
            max_clients = 250
            ipv4_servers = true
            ipv6_servers = false
            dnscrypt_servers = true
            doh_servers = false
            odoh_servers = false
            require_dnssec = false
            require_nolog = false
            require_nofilter = false
            force_tcp = false
            timeout = 5000
            keepalive = 30
            lb_strategy = 'p2'
            cert_refresh_delay = 240
            bootstrap_resolvers = ['9.9.9.11:53', '1.1.1.1:53', '8.8.8.8:53']
            ignore_system_dns = true
            netprobe_timeout = 60
            netprobe_address = '9.9.9.9:53'
            log_level = 2
            cache = true
            cache_size = 4096
            cache_min_ttl = 2400
            cache_max_ttl = 86400
            cache_neg_min_ttl = 60
            cache_neg_max_ttl = 600
            """);
        sb.AppendLine($"block_ipv6 = {(blockIpv6 ? "true" : "false")}");
        sb.AppendLine("""

            [sources]
              [sources.public-resolvers]
                urls = ['https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/public-resolvers.md', 'https://download.dnscrypt.info/resolvers-list/v3/public-resolvers.md']
                cache_file = 'public-resolvers.md'
                minisign_key = 'RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3'
                refresh_delay = 73
            """);
        if (blockTelemetry)
            sb.AppendLine($"\n[blocked_names]\n  blocked_names_file = '{Telemetry.BlockedNamesFile}'");
        if (provider.ResolverNames.Length == 0)
        {
            // Automatic mode: only no-log, DNSSEC-capable DNSCrypt servers.
            return sb.ToString()
                .Replace("require_dnssec = false", "require_dnssec = true")
                .Replace("require_nolog = false", "require_nolog = true");
        }
        return sb.ToString();
    }

    // Vendor-neutral: any adapter that is up, has IPv4 and either routes traffic or has its own DNS servers
    // (physical NICs, Norton/Proton/Mullvad/OpenVPN/WireGuard adapters, ...). Idle virtual switches are skipped.
    static IEnumerable<NetworkInterface> ActiveAdapters() =>
        NetworkInterface.GetAllNetworkInterfaces().Where(n =>
        {
            if (n.OperationalStatus != OperationalStatus.Up || n.NetworkInterfaceType == NetworkInterfaceType.Loopback) return false;
            var props = n.GetIPProperties();
            bool hasIpv4 = props.UnicastAddresses.Any(u =>
                u.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                !u.Address.ToString().StartsWith("169.254."));
            if (!hasIpv4) return false;
            bool hasDns = props.DnsAddresses.Any(d =>
                d.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && !IPAddress.IsLoopback(d));
            return props.GatewayAddresses.Count > 0 || hasDns;
        });

    // Anything that isn't a plain Ethernet/Wi-Fi NIC (tunnel, PPP, proxy-virtual) or is named like a VPN adapter.
    static bool IsVpnAdapter(NetworkInterface n) =>
        n.NetworkInterfaceType is not (NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211
            or NetworkInterfaceType.GigabitEthernet or NetworkInterfaceType.FastEthernetT or NetworkInterfaceType.Loopback) ||
        System.Text.RegularExpressions.Regex.IsMatch(n.Description + " " + n.Name,
            "VPN|WireGuard|Wintun|TAP-|OpenVPN|Tailscale|ZeroTier|Proton|Mullvad",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    /// <summary>Name of the active VPN adapter, if any.</summary>
    public static string? ActiveVpnName() =>
        NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n =>
            n.OperationalStatus == OperationalStatus.Up && IsVpnAdapter(n) &&
            n.GetIPProperties().UnicastAddresses.Any(u =>
                u.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                !u.Address.ToString().StartsWith("169.254.")))?.Name;

    const string LockRule = "CipherDNS DNS lock";
    const string PolicyComment = "CipherDNS";

    // Locks DNS to this PC regardless of what any VPN pushes onto its adapter:
    // 1) a catch-all name-resolution policy makes Windows send every lookup to the engine only;
    // 2) a firewall rule blocks plain DNS to other servers (best effort: third-party firewalls can disable Windows' rules).
    void AddDnsLock()
    {
        RunPs($"Get-DnsClientNrptRule | Where-Object Comment -eq '{PolicyComment}' | Remove-DnsClientNrptRule -Force; " +
              $"Add-DnsClientNrptRule -Namespace '.' -NameServers '127.0.0.1' -Comment '{PolicyComment}'");
        Log?.Invoke("All Windows lookups are forced to CipherDNS (name-resolution policy), whatever a VPN sets.");

        const string remote = "'0.0.0.0-126.255.255.255','128.0.0.0-255.255.255.255','::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'";
        var status = RunPs($"Remove-NetFirewallRule -DisplayName '{LockRule}' -ErrorAction SilentlyContinue; " +
              $"foreach ($p in 'UDP','TCP') {{ New-NetFirewallRule -DisplayName '{LockRule}' -Direction Outbound -Action Block " +
              $"-Protocol $p -RemotePort 53 -RemoteAddress {remote} -Profile Any | Out-Null }}; " +
              $"(Get-NetFirewallRule -DisplayName '{LockRule}' -PolicyStore ActiveStore | Select-Object -First 1).PrimaryStatus");
        Log?.Invoke(status.Trim() == "OK"
            ? "Plain DNS to other servers is blocked by the firewall."
            : "The firewall rule isn't being enforced on this PC (Windows Firewall is off or managed by another product); relying on the DNS policy.");
    }

    static void RemoveDnsLock()
    {
        RunPs($"Get-DnsClientNrptRule | Where-Object Comment -eq '{PolicyComment}' | Remove-DnsClientNrptRule -Force; " +
              $"Remove-NetFirewallRule -DisplayName '{LockRule}' -ErrorAction SilentlyContinue");
    }

    // Points every active adapter (including VPN adapters that appear later) at the engine, and re-applies it if something changes it back.
    void EnforceDns()
    {
        bool changed = false;
        foreach (var a in ActiveAdapters())
        {
            var dns = a.GetIPProperties().DnsAddresses
                .Where(d => d.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork).ToArray();
            if (dns.Length > 0 && dns.All(IPAddress.IsLoopback)) continue;

            var known = File.Exists(BackupPath) &&
                File.ReadAllLines(BackupPath).Any(l => l.StartsWith(a.Name + "\t", StringComparison.Ordinal));
            if (!known)
            {
                // Remember the adapter's DNS: "dhcp" or a static list, so Stop can restore it.
                var original = dns.Where(d => !IPAddress.IsLoopback(d)).ToArray();
                var dhcp = original.Length == 0 || IsDhcpDns(a.Name);
                Directory.CreateDirectory(tempDir);
                File.AppendAllLines(BackupPath,
                    [$"{a.Name}\t{(dhcp ? "dhcp" : string.Join(",", original.Select(d => d.ToString())))}"]);
            }
            RunPs($"Set-DnsClientServerAddress -InterfaceAlias '{Q(a.Name)}' -ServerAddresses ({DnsTargets})");
            Log?.Invoke($"DNS for '{a.Name}' set to CipherDNS.");
            changed = true;
        }
        if (changed) FlushDnsCache();
    }

    void PointWindowsDnsHere()
    {
        Program.StartGuard();
        EnforceDns();
        var o = opts;
        if (o.LockDns) AddDnsLock();
        if (o.MaskTcp) TcpStack.Apply(Log);
        if (o.ScrubHttp) HeaderProxy.Start(Log, o.DecryptHttps, o.SpoofGpu, o.BlockTelemetry, o.SmartApps, o.ObfuscateBrowserLocation);
    }

    void Watchdog()
    {
        lock (gate)
        {
            if (!ready || process is not { HasExited: false }) return;
            try { EnforceDns(); } catch { }
            if (opts.ScrubHttp) HeaderProxy.EnsureApplied();
        }
    }

    /// <summary>Removes an orphaned engine and temp files left by a crashed session.</summary>
    public void CleanupStale()
    {
        KillOrphanEngines();
        DeleteTempData();
    }

    public void RestoreWindowsDns()
    {
        TcpStack.Restore(Log);
        HeaderProxy.Stop(Log);
        RemoveDnsLock();
        if (!File.Exists(BackupPath)) { ResetLeftoverLoopbackDns(); FlushDnsCache(); return; }
        foreach (var line in File.ReadAllLines(BackupPath))
        {
            var parts = line.Split('\t');
            if (parts.Length != 2) continue;
            var servers = parts[1].Split(',', StringSplitOptions.RemoveEmptyEntries)
                .Where(s => IPAddress.TryParse(s, out var ip) && !IPAddress.IsLoopback(ip)).ToArray();
            var cmd = parts[1] == "dhcp" || servers.Length == 0
                ? $"Set-DnsClientServerAddress -InterfaceAlias '{Q(parts[0])}' -ResetServerAddresses"
                : $"Set-DnsClientServerAddress -InterfaceAlias '{Q(parts[0])}' -ServerAddresses ({string.Join(",", servers.Select(s => $"'{s}'"))})";
            RunPs(cmd);
            Log?.Invoke($"DNS for '{parts[0]}' restored.");
        }
                    File.Delete(BackupPath);
                    ResetLeftoverLoopbackDns();
                    FlushDnsCache();
                }

                // Safety net for a lost backup (for example a different user's temp folder): an adapter whose DNS is only this PC
                // can't work once the engine is gone, so give it back to DHCP.
                void ResetLeftoverLoopbackDns()
                {
                    if (Running) return;
                    try
                    {
                        foreach (var a in NetworkInterface.GetAllNetworkInterfaces())
                        {
                            if (a.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
                            var dns = a.GetIPProperties().DnsAddresses
                                .Where(d => d.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork).ToArray();
                            if (dns.Length == 0 || !dns.All(IPAddress.IsLoopback)) continue;
                            RunPs($"Set-DnsClientServerAddress -InterfaceAlias '{Q(a.Name)}' -ResetServerAddresses");
                            Log?.Invoke($"DNS for '{a.Name}' was still pointing at this PC; reset to automatic.");
                        }
                    }
                    catch { }
                }

    static bool IsDhcpDns(string alias)
    {
        // Static DNS is stored in the NameServer registry value; DHCP DNS leaves it empty.
        var guid = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n => n.Name == alias)?.Id;
        if (guid == null) return true;
        using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
            $@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid}");
        var servers = (key?.GetValue("NameServer") as string ?? "")
            .Split(new[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries);
        return servers.All(s => IPAddress.TryParse(s, out var ip) && IPAddress.IsLoopback(ip));
    }

    internal static string RunPs(string command, int timeoutMs = 30_000)
    {
        // Encoded command + absolute path: no quoting problems with odd adapter names and no dependence on PATH.
        var exe = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(command));
        var psi = new ProcessStartInfo(File.Exists(exe) ? exe : "powershell.exe",
            $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}")
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
        };
        using var p = Process.Start(psi)!;
        // Read asynchronously and enforce the timeout: a hung PowerShell must never freeze the app (this runs on the UI thread at startup).
        var output = p.StandardOutput.ReadToEndAsync();
        _ = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(timeoutMs))
        {
            try { p.Kill(entireProcessTree: true); } catch { }
            return "";
        }
        p.WaitForExit(); // flush the redirected streams
        return output.Result;
    }

    /// <summary>Drops Windows' cached DNS answers so nothing answered by the old resolver (or before the VPN lock) is reused.</summary>
    internal static void FlushDnsCache()
    {
        try
        {
            var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "ipconfig.exe"), "/flushdns")
            { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
            using var p = Process.Start(psi);
            if (p == null) return;
            _ = p.StandardOutput.ReadToEndAsync();
            _ = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(10_000)) p.Kill(entireProcessTree: true);
        }
        catch { }
    }

    static string Q(string s) => s.Replace("'", "''");

    // Machines with IPv6 disabled can't listen on [::1]; including it would stop the engine from starting.
    static readonly bool HasIpv6Loopback = CheckIpv6Loopback();

    static bool CheckIpv6Loopback()
    {
        try
        {
            if (!System.Net.Sockets.Socket.OSSupportsIPv6) return false;
            using var s = new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.InterNetworkV6,
                System.Net.Sockets.SocketType.Dgram, System.Net.Sockets.ProtocolType.Udp);
            s.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));
            return true;
        }
        catch { return false; }
    }

    static string DnsTargets => HasIpv6Loopback ? "'127.0.0.1','::1'" : "'127.0.0.1'";

    // Fails early with a readable reason instead of the engine dying silently.
    void Preflight()
    {
        var exe = Path.Combine(engineDir, "dnscrypt-proxy.exe");
        if (!File.Exists(exe))
            throw new FileNotFoundException(
                "The DNS engine is missing. Run get-engine.ps1 (or rebuild the project) to download it into the 'engine' folder.");
        try
        {
            using var udp = new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.InterNetwork,
                System.Net.Sockets.SocketType.Dgram, System.Net.Sockets.ProtocolType.Udp);
            udp.Bind(new IPEndPoint(IPAddress.Loopback, 53));
            var tcp = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 53);
            tcp.Start();
            tcp.Stop();
        }
        catch (System.Net.Sockets.SocketException)
        {
            var owner = RunPs("Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue | " +
                "ForEach-Object { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName } | Select-Object -Unique")
                .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            throw new InvalidOperationException("Port 53 on this PC is already in use" +
                (owner.Length > 0 ? $" by {string.Join(", ", owner)}" : "") +
                ". Stop that program (or its DNS service) and connect again.");
        }
    }

    /// <summary>Resolves a name through the local engine to confirm it is answering.</summary>
    public static async Task<string> TestAsync()
    {
        try
        {
            var sw = Stopwatch.StartNew();
            var addresses = await Dns.GetHostAddressesAsync("example.com");
            var windows = $"example.com -> {addresses.FirstOrDefault()} in {sw.ElapsedMilliseconds} ms";
            var wsl = await WslDns.TestAsync();
            return windows + Environment.NewLine + wsl.Message;
        }
        catch (Exception e) { return "Lookup failed: " + e.Message; }
    }

    public void Dispose()
    {
        NetworkChange.NetworkAddressChanged -= OnNetworkChanged;
        Stop();
    }
}

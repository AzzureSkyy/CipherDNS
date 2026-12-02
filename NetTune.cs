namespace CipherDNS;

/// <summary>
/// Network speed tuning, based on the nettune scripts (AzzureSkyy/nettune) but not tied to one adapter: it works on any
/// physical Wi-Fi or Ethernet adapter and skips anything the adapter's driver doesn't offer.
/// Every value it changes is recorded first in %TEMP% and put back when the switch is turned off, the app quits,
/// or (after a crash) on the next launch.
/// </summary>
static class NetTune
{
    static readonly string BackupPath = Path.Combine(Path.GetTempPath(), "CipherDNS", "nettune-backup.txt");
    const int TimeoutMs = 120_000;

    public static bool IsApplied => File.Exists(BackupPath);

    /// <summary>Applies the tuning; only values that differ are changed. Returns the log lines (changes and skips).</summary>
    public static void Apply(Action<string>? log, bool announceNoChange)
    {
        var lines = Run(ApplyScript, dryRun: false);
        if (lines.Count == 0)
        {
            if (announceNoChange) log?.Invoke("Network tuning is already in place.");
            return;
        }
        Program.StartGuard();
        foreach (var l in lines) log?.Invoke(l);
        if (announceNoChange) log?.Invoke("Network tuning done: only the settings listed above needed changing; every other tuned setting was already in place.");
    }

    public static void Restore(Action<string>? log)
    {
        if (!File.Exists(BackupPath)) return;
        var lines = Run(RestoreScript, dryRun: false);
        foreach (var l in lines) log?.Invoke(l);
    }

    /// <summary>Read-only: what Apply would change on this PC.</summary>
    public static List<string> Preview() => Run(ApplyScript, dryRun: true);

    static List<string> Run(string script, bool dryRun)
    {
        var text = script
            .Replace("@@BK@@", BackupPath.Replace("'", "''"))
            .Replace("@@DRY@@", dryRun ? "$true" : "$false");
        var output = Engine.RunPs(text, TimeoutMs);
        var result = new List<string>();
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim();
            if (line.StartsWith("LOG ", StringComparison.Ordinal)) result.Add(line[4..]);
        }
        return result;
    }

    // Rules are matched by the driver's registry keyword first (language independent) and by the display name second
    // (other vendors). The value is picked from what the driver says is valid, so an unsupported option is just skipped.
    const string ApplyScript = """
        $ErrorActionPreference = 'Stop'
        $bkPath = '@@BK@@'
        $dry = @@DRY@@
        $bk = [ordered]@{}
        if (Test-Path -LiteralPath $bkPath) {
            foreach ($l in Get-Content -LiteralPath $bkPath) { $p = $l -split "`t", 2; if ($p.Count -eq 2) { $bk[$p[0]] = $p[1] } }
        }
        function Say($m) { Write-Output "LOG $m" }
        function Save {
            if ($dry) { return }
            New-Item -ItemType Directory -Force (Split-Path $bkPath) | Out-Null
            $out = foreach ($k in $bk.Keys) { "$k`t$($bk[$k])" }
            Set-Content -LiteralPath $bkPath -Value $out -Encoding UTF8
        }
        # The first recorded value is the original; a re-apply never records our own values.
        function Remember($key, $val) { if (-not $bk.Contains($key)) { $bk[$key] = [string]$val; Save } }

        try {
            $t = Get-NetTCPSetting -SettingName Internet
            if ([string]$t.AutoTuningLevelLocal -ne 'Normal' -or [string]$t.ScalingHeuristics -ne 'Disabled') {
                Remember 'tcp|auto' $t.AutoTuningLevelLocal
                Remember 'tcp|heur' $t.ScalingHeuristics
                if (-not $dry) { Set-NetTCPSetting -SettingName Internet -AutoTuningLevelLocal Normal -ScalingHeuristics Disabled }
                Say 'TCP: receive auto-tuning normal, window-scaling heuristics off.'
            }
            $o = Get-NetOffloadGlobalSetting
            if ([string]$o.ReceiveSegmentCoalescing -ne 'Enabled') {
                Remember 'tcp|rsc' $o.ReceiveSegmentCoalescing
                if (-not $dry) { Set-NetOffloadGlobalSetting -ReceiveSegmentCoalescing Enabled }
                Say 'TCP: receive segment coalescing on.'
            }
        } catch { Say "TCP settings skipped: $($_.Exception.Message)" }

        $rules = @(
            @{ Kw = '^MIMOPowerSaveMode$';        Name = 'MIMO Power Save';           Disp = @('No SMPS', '^(Disabled|Off)'); Reg = '3'; Wifi = $true;  What = 'MIMO power save off' },
            @{ Kw = '^RoamingPreferredBandType$'; Name = 'Preferred Band';            Disp = @('6\s?GHz', '5\s?GHz');         Reg = '3'; Wifi = $true;  What = 'prefer the fastest band' },
            @{ Kw = '^ThroughputBoosterEnabled$'; Name = 'Throughput Booster';        Disp = @('^(Enabled|On)$');             Reg = '1'; Wifi = $true;  What = 'throughput booster on' },
            @{ Kw = '^RoamAggressiveness$';       Name = 'Roaming Aggressiveness';    Disp = @('Lowest');                     Reg = '0'; Wifi = $true;  What = 'lowest roaming aggressiveness' },
            @{ Kw = '^IbssTxPower$';              Name = '^Transmit Power';           Disp = @('Highest|Maximum');            Reg = '100'; Wifi = $true; What = 'highest transmit power' },
            @{ Kw = '^IEEE11nMode$';              Name = '^802\.11n/ac';              Disp = @('802\.11be', '802\.11ax', '802\.11ac'); Reg = '4'; Wifi = $true; What = 'newest Wi-Fi standard allowed' },
            @{ Kw = '^ChannelWidth52$';           Name = 'Channel Width for 5\s?GHz'; Disp = @('^Auto');                      Reg = '1'; Wifi = $true;  What = '5 GHz channel width auto' },
            @{ Kw = '^ChannelWidth6$';            Name = 'Channel Width for 6\s?GHz'; Disp = @('^Auto');                      Reg = '1'; Wifi = $true;  What = '6 GHz channel width auto' },
            @{ Kw = '^\*EEE$';                    Name = '^Energy Efficient Ethernet'; Disp = @('^(Off|Disabled)');           Reg = '0'; Wifi = $false; What = 'energy-efficient Ethernet off' },
            @{ Kw = '^\*SelectiveSuspend$';       Name = 'Selective Suspend';         Disp = @('^(Off|Disabled)');            Reg = '0'; Wifi = $false; What = 'selective suspend off' }
        )

        $ads = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })
        if ($ads.Count -eq 0) { Say 'No connected physical network adapter found; adapter settings skipped.' }
        foreach ($ad in $ads) {
            $wifi = [string]$ad.PhysicalMediaType -match '802\.11'
            $pnp = $ad.PnPDeviceID
            try {
                $props = @(Get-NetAdapterAdvancedProperty -Name $ad.Name -ErrorAction Stop)
                foreach ($r in $rules) {
                    if ($r.Wifi -and -not $wifi) { continue }
                    $p = $props | Where-Object { $_.RegistryKeyword -match $r.Kw -or $_.DisplayName -match $r.Name } | Select-Object -First 1
                    if (-not $p) { continue }
                    $vd = @($p.ValidDisplayValues); $vr = @($p.ValidRegistryValues)
                    $want = $null
                    if ($vd.Count -gt 0 -and $vd.Count -eq $vr.Count) {
                        foreach ($d in $r.Disp) {
                            for ($i = 0; $i -lt $vd.Count; $i++) { if ($vd[$i] -match $d) { $want = [string]$vr[$i]; break } }
                            if ($null -ne $want) { break }
                        }
                    }
                    # Registry value as a fallback when the display text is translated.
                    if ($null -eq $want -and $vr -contains $r.Reg -and $p.RegistryKeyword -match $r.Kw) { $want = $r.Reg }
                    if ($null -eq $want) { continue }
                    $cur = (@($p.RegistryValue) -join ',')
                    if ($cur -eq $want) { continue }
                    Remember "prop|$pnp|$($p.RegistryKeyword)" $cur
                    if (-not $dry) { Set-NetAdapterAdvancedProperty -Name $ad.Name -RegistryKeyword $p.RegistryKeyword -RegistryValue $want -NoRestart }
                    Say "$($ad.Name): $($r.What) ($($p.DisplayName))."
                }
            } catch { Say "$($ad.Name): advanced settings skipped ($($_.Exception.Message))" }
            try {
                Get-CimInstance -Namespace root\wmi -ClassName MSPower_DeviceEnable -ErrorAction Stop |
                    Where-Object { $_.InstanceName -and $_.InstanceName.StartsWith($pnp, [StringComparison]::OrdinalIgnoreCase) } |
                    ForEach-Object {
                        if ($_.Enable) {
                            Remember "pm|$pnp" 'True'
                            if (-not $dry) { Set-CimInstance -InputObject $_ -Property @{ Enable = $false } }
                            Say "$($ad.Name): adapter power saving off."
                        }
                    }
            } catch { }
        }

        # Wireless adapter power saving = Maximum Performance in the active power plan (only exists where the PC has Wi-Fi).
        try {
            $sub = '19cbb8fa-5279-450e-9fac-8a3d5fedd0c1'; $set = '12bbebe6-58d6-4636-95bb-3217ef867c1a'
            $m = [regex]::Match((& powercfg /getactivescheme | Out-String), '[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}')
            if ($m.Success) {
                $g = $m.Value
                $q = (& powercfg /query $g $sub $set 2>&1 | Out-String)
                $hex = [regex]::Matches($q, '0x[0-9a-fA-F]{8}')
                if ($hex.Count -ge 2) {
                    $ac = [Convert]::ToInt32($hex[$hex.Count - 2].Value.Substring(2), 16)
                    $dc = [Convert]::ToInt32($hex[$hex.Count - 1].Value.Substring(2), 16)
                    if ($ac -ne 0 -or $dc -ne 0) {
                        Remember "plan|$g|ac" $ac
                        Remember "plan|$g|dc" $dc
                        if (-not $dry) {
                            & powercfg /setacvalueindex $g $sub $set 0
                            & powercfg /setdcvalueindex $g $sub $set 0
                            & powercfg /setactive $g
                        }
                        Say 'Power plan: wireless adapter set to Maximum Performance.'
                    }
                }
            }
        } catch { Say "Power plan skipped: $($_.Exception.Message)" }
        """;

    const string RestoreScript = """
        $ErrorActionPreference = 'Stop'
        $bkPath = '@@BK@@'
        function Say($m) { Write-Output "LOG $m" }
        $failed = $false
        $items = @()
        foreach ($l in Get-Content -LiteralPath $bkPath) { $p = $l -split "`t", 2; if ($p.Count -eq 2) { $items += ,@($p[0], $p[1]) } }
        $tcp = @{}
        foreach ($i in $items) { if ($i[0] -like 'tcp|*') { $tcp[$i[0].Substring(4)] = $i[1] } }
        try {
            if ($tcp.ContainsKey('auto') -and $tcp.ContainsKey('heur')) {
                Set-NetTCPSetting -SettingName Internet -AutoTuningLevelLocal $tcp['auto'] -ScalingHeuristics $tcp['heur']
            }
            if ($tcp.ContainsKey('rsc')) { Set-NetOffloadGlobalSetting -ReceiveSegmentCoalescing $tcp['rsc'] }
        } catch { $failed = $true; Say "TCP restore failed: $($_.Exception.Message)" }

        $ads = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Sort-Object { $_.Status -ne 'Up' })
        foreach ($i in $items) {
            $k = $i[0] -split '\|'
            try {
                if ($k[0] -eq 'prop') {
                    $ad = $ads | Where-Object { $_.PnPDeviceID -eq $k[1] } | Select-Object -First 1
                    if ($ad) { Set-NetAdapterAdvancedProperty -Name $ad.Name -RegistryKeyword $k[2] -RegistryValue ($i[1] -split ',') -NoRestart }
                } elseif ($k[0] -eq 'pm') {
                    Get-CimInstance -Namespace root\wmi -ClassName MSPower_DeviceEnable -ErrorAction Stop |
                        Where-Object { $_.InstanceName -and $_.InstanceName.StartsWith($k[1], [StringComparison]::OrdinalIgnoreCase) } |
                        ForEach-Object { Set-CimInstance -InputObject $_ -Property @{ Enable = ($i[1] -eq 'True') } }
                } elseif ($k[0] -eq 'plan') {
                    $sub = '19cbb8fa-5279-450e-9fac-8a3d5fedd0c1'; $set = '12bbebe6-58d6-4636-95bb-3217ef867c1a'
                    $cmd = if ($k[2] -eq 'ac') { '/setacvalueindex' } else { '/setdcvalueindex' }
                    & powercfg $cmd $k[1] $sub $set ([int]$i[1])
                }
            } catch { $failed = $true; Say "Could not restore $($i[0]): $($_.Exception.Message)" }
        }
        $active = [regex]::Match((& powercfg /getactivescheme | Out-String), '[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}').Value
        if ($active) { & powercfg /setactive $active }
        # Kept when something failed, so the next launch tries again.
        if (-not $failed) { Remove-Item -LiteralPath $bkPath -Force; Say 'Network tuning removed; original settings restored.' }
        """;
}

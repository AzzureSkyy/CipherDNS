namespace CipherDNS;

public sealed class MainForm : Form
{
    readonly Engine engine = new();
    readonly ListView list = new BufferedListView()
    {
        View = View.Details, FullRowSelect = true, MultiSelect = false, Dock = DockStyle.Fill,
        HideSelection = false, OwnerDraw = true, BorderStyle = BorderStyle.None,
        BackColor = Theme.Input, ForeColor = Theme.Text, Font = new Font("Segoe UI", 9.5f),
    };
    readonly TextBox log = new()
    {
        Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Fill,
        BorderStyle = BorderStyle.None, BackColor = Theme.Input, ForeColor = Theme.Muted,
        Font = new Font("Consolas", 9f),
    };
    readonly Label status = new() { AutoSize = true, Font = new Font("Segoe UI Semibold", 12f), Margin = new Padding(0) };
    readonly Label subtitle = new() { AutoSize = true, ForeColor = Theme.Muted, Font = new Font("Segoe UI", 9f), Margin = new Padding(0, 2, 0, 0) };
    readonly PictureBox badge = new() { SizeMode = PictureBoxSizeMode.Zoom, Size = new Size(44, 44), Margin = new Padding(0, 0, 12, 0) };
    readonly Button connect = Theme.MakeButton("Connect", primary: true);
    readonly Button disconnect = Theme.MakeButton("Disconnect");
    readonly Button test = Theme.MakeButton("Test");
    readonly Button newIdentities = Theme.MakeButton("New identities");
    readonly Button appRules = Theme.MakeButton("App exceptions...");
    static ToggleSwitch Sw(string text, bool on) => new() { Text = text, Checked = on };
    readonly ToggleSwitch blockIpv6 = Sw("Block IPv6 lookups (AAAA)", true);
    readonly ToggleSwitch lockDns = Sw("Lock DNS (override VPN DNS)", true);
    readonly ToggleSwitch scrubHttp = Sw("Scrub HTTP headers (plain HTTP only)", true);
    readonly ToggleSwitch decryptHttps = Sw(MitmCa.IsPermanentInstalled()
        ? "Also scrub HTTPS (uses the local root certificate)"
        : "Also scrub HTTPS (trusts a temporary local certificate)", MitmCa.IsPermanentInstalled());
    readonly ToggleSwitch spoofGpu = Sw("Spoof GPU and screen details (OS stays macOS / iOS)", true);
    readonly ToggleSwitch obfuscateBrowserLocation = Sw("Obfuscate browser location (browser only)", true);
    readonly ToggleSwitch smartApps = Sw("Smart apps: only browsers scrubbed, streaming left alone", true);
    readonly ToggleSwitch blockTelemetry = Sw("Block telemetry / ad targeting, randomize device IDs", true);
    readonly ToggleSwitch tuneNet = Sw("Network speed tuning (nettune)", false);
    readonly NotifyIcon tray = new() { Text = "CipherDNS", Visible = true };
    readonly Icon iconOn = AppIcon.Create(true), iconOff = AppIcon.Create(false);
    readonly ToggleSwitch runAtStartup = Sw("Run at Windows startup", false);
    readonly ToolTip tips = new() { InitialDelay = 400, AutoPopDelay = 12000 };
    readonly bool startHidden;
    bool quitting;

    public MainForm(bool startHidden = false)
    {
        this.startHidden = startHidden;
        Text = "CipherDNS";
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScaleDimensions = new SizeF(96f, 96f);
        BackColor = Theme.Back;
        ForeColor = Theme.Text;
        Font = new Font("Segoe UI", 9.5f);
        ClientSize = new Size(900, 780);
        MinimumSize = new Size(720, 560);
        var work = Screen.FromPoint(Cursor.Position).WorkingArea;
        if (Height > work.Height) Height = work.Height;
        if (Width > work.Width) Width = work.Width;
        StartPosition = FormStartPosition.CenterScreen;
        Icon = iconOn;

        var titles = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        titles.Controls.AddRange([status, subtitle]);
        var header = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = false, Margin = new Padding(0, 0, 0, 12) };
        header.Controls.AddRange([badge, titles]);

        list.Columns.Add("Service", 230);
        list.Columns.Add("Type", 100);
        list.Columns.Add("Description", 420);
        foreach (var p in Providers.All)
            list.Items.Add(new ListViewItem([p.Name, p.Category, p.Description]) { Tag = p });
        list.Items[0].Selected = true;
        list.DoubleClick += (_, _) => Connect();
        list.DrawColumnHeader += DrawHeader;
        list.DrawSubItem += DrawRow;
        list.Resize += (_, _) => FitLastColumn();
        list.ColumnWidthChanging += (_, e) => { e.Cancel = true; e.NewWidth = list.Columns[e.ColumnIndex].Width; };

        var buttons = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true, Margin = new Padding(0, 14, 0, 10) };
        buttons.Controls.AddRange([connect, disconnect, test, newIdentities, appRules]);

        // Two columns of on/off switches; labels that don't fit are cut short and shown in full as a tooltip.
        var switches = new TableLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 2, Margin = new Padding(0, 0, 0, 14), BackColor = Theme.Back };
        switches.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        switches.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        foreach (var s in new[] { blockIpv6, lockDns, scrubHttp, decryptHttps, smartApps, spoofGpu, obfuscateBrowserLocation, blockTelemetry, tuneNet, runAtStartup })
        {
            s.Dock = DockStyle.Fill;
            tips.SetToolTip(s, s.Text);
            switches.Controls.Add(s);
        }
        tips.SetToolTip(obfuscateBrowserLocation, "Changes only the standard browser geolocation API for scrubbed pages. It does not change Windows Location Services, adapters, DNS, GPS, IP geolocation or local computer data.");
        tips.SetToolTip(spoofGpu, "GPU and screen details rotate per site. The scrubbed browser identity is always macOS or iOS, even when this switch is off.");
        tips.SetToolTip(smartApps, "On: only web browsers are scrubbed (headers, HTTPS decryption, GPU / screen / OS spoofing). Other programs such as the Apple TV app, " +
            "games and launchers, and known streaming sites (Apple, Netflix, YouTube, Disney+, Prime Video, Spotify ...) are passed through untouched so they keep working. " +
            "Off: every program that uses the system proxy is scrubbed, except those on your App exceptions list.");
        tips.SetToolTip(appRules, "Choose programs that are never scrubbed (for example a streaming or video-call app that stops working).");
        appRules.Click += (_, _) =>
        {
            using var dlg = new AppRulesForm();
            if (dlg.ShowDialog(this) == DialogResult.OK) Append("App exceptions updated: " + (AppRules.LeaveAlone.Count == 0 ? "none." : string.Join(", ", AppRules.LeaveAlone.OrderBy(n => n)) + "."));
        };
        // Every option takes effect immediately on a live connection; nothing needs a disconnect or reconnect.
        foreach (var s in new[] { blockIpv6, lockDns, scrubHttp, decryptHttps, smartApps, spoofGpu, obfuscateBrowserLocation, blockTelemetry })
            s.CheckedChanged += (_, _) => QueueEngineApply();
        tips.SetToolTip(tuneNet, "Applies the nettune performance settings to your network adapters (Wi-Fi and Ethernet, any brand; options a driver doesn't have are skipped): " +
            "TCP auto-tuning and receive coalescing, fastest Wi-Fi band and standard, highest transmit power, no adapter power saving, " +
            "wireless Maximum Performance power plan. Re-applied every 30 minutes and on network changes; your original values are put back when you switch it off or quit.");
        runAtStartup.Checked = Startup.IsEnabled();
        _ = Task.Run(Startup.UpgradeIfNeeded);
        runAtStartup.CheckedChanged += (_, _) =>
        {
            if (Startup.Set(runAtStartup.Checked))
                Append(runAtStartup.Checked ? "Will start at Windows logon, auto-connect to the fastest server and apply network tuning." : "Removed from Windows startup.");
            else
                Append("Could not change the startup setting.");
        };
        tuneNet.CheckedChanged += (_, _) =>
        {
            var on = tuneNet.Checked;
            Append(on ? "Applying network tuning..." : "Removing network tuning...");
            QueueTune(on, announce: true);
            if (on) tuneTimer.Start(); else tuneTimer.Stop();
        };
        tuneTimer.Tick += (_, _) => QueueTune(true, announce: false);
        netChangeTimer.Tick += (_, _) => { netChangeTimer.Stop(); if (tuneNet.Checked) QueueTune(true, announce: false); };
        System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged += (_, _) => Ui(() => { netChangeTimer.Stop(); netChangeTimer.Start(); });
        // Leftovers from a crashed session are put back first; the logon (--tray) start then tunes again.
        if (NetTune.IsApplied) tuneChain = Task.Run(() => NetTune.Restore(line => Ui(() => Append(line))));
        if (startHidden) tuneNet.Checked = true;
        connect.Click += (_, _) => Connect();
        disconnect.Click += (_, _) => Disconnect();
        test.Click += async (_, _) => Append(await Engine.TestAsync());
        tips.SetToolTip(newIdentities, "Deals every site a fresh browser identity (device, GPU and screen) on its next page load. " +
            $"This also happens by itself for any site you have not used for {Identities.IdleTimeout.TotalMinutes:0} minutes. May sign you out of some sites.");
        newIdentities.Click += (_, _) => RotateIdentities();

        var logLabel = new Label { Text = "ACTIVITY", AutoSize = true, ForeColor = Theme.Muted, Font = new Font("Segoe UI Semibold", 8.5f), Margin = new Padding(0, 0, 0, 4) };

        // Rows size to their content; only the list and log stretch, so nothing gets clipped.
        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 6, Padding = new Padding(18, 14, 18, 16), BackColor = Theme.Back,
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 55));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 45));
        layout.Controls.Add(header, 0, 0);
        var listFrame = Framed(list); listFrame.MinimumSize = new Size(0, 130);
        var logFrame = Framed(log); logFrame.MinimumSize = new Size(0, 110);
        layout.Controls.Add(listFrame, 0, 1);
        layout.Controls.Add(buttons, 0, 2);
        layout.Controls.Add(switches, 0, 3);
        layout.Controls.Add(logLabel, 0, 4);
        layout.Controls.Add(logFrame, 0, 5);
        // On a small screen the page scrolls instead of clipping the bottom row.
        var host = new Panel { Dock = DockStyle.Fill, AutoScroll = true, BackColor = Theme.Back, AutoScrollMinSize = new Size(0, 640) };
        host.Controls.Add(layout);
        Controls.Add(host);

        var menu = new ContextMenuStrip { Renderer = new DarkMenuRenderer(), ShowImageMargin = false };
        menu.Items.Add("Open", null, (_, _) => ShowWindow());
        menu.Items.Add("New identities", null, (_, _) => RotateIdentities());
        menu.Items.Add("Disconnect", null, (_, _) => Disconnect());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Quit (restore DNS)", null, (_, _) => { quitting = true; Close(); });
        tray.ContextMenuStrip = menu;
        tray.DoubleClick += (_, _) => ShowWindow();

        engine.Log += line => Ui(() => Append(line));
        engine.Ready += () => Ui(() =>
        {
            readyAt = DateTime.UtcNow;
            UpdateStatus();
            if (engine.Current is { } p) Toast.Show("CipherDNS protected", $"Encrypted DNS via {p.Name}", true);
        });
        engine.Died += wasReady => Ui(() =>
        {
            UpdateStatus();
            if (wasReady && DateTime.UtcNow - readyAt > TimeSpan.FromMinutes(2)) restartAttempts = 0;
            ScheduleRestart(wasReady ? "Engine stopped" : "Engine failed to start");
        });
        retryTimer.Tick += (_, _) => { retryTimer.Stop(); FreshReconnect(); };
        // An unexpected error in the window must not leave the app half-working: reconnect from scratch instead of a crash dialog.
        Application.ThreadException += (_, e) => Ui(() =>
        {
            Append("Error: " + e.Exception.Message);
            ScheduleRestart("Unexpected error");
        });
        vpnTimer.Tick += (_, _) =>
        {
            var vpn = Engine.ActiveVpnName();
            if (vpn == lastVpn) return;
            lastVpn = vpn;
            UpdateStatus();
        };
        vpnTimer.Start();
        // A crash last time could leave Windows pointed at 127.0.0.1 with nothing listening.
        engine.RestoreWindowsDns();
        engine.CleanupStale();
        UpdateStatus();
    }

    void Ui(Action action)
    {
        if (IsDisposed || !IsHandleCreated) return;
        try { BeginInvoke(action); } catch (InvalidOperationException) { }
    }

    readonly System.Windows.Forms.Timer retryTimer = new() { Interval = 10_000 };
    readonly System.Windows.Forms.Timer tuneTimer = new() { Interval = 30 * 60_000 };
    readonly System.Windows.Forms.Timer netChangeTimer = new() { Interval = 6_000 };
    // Tuning changes run one after another in the background so the window never waits for PowerShell and quick toggles stay in order.
    Task tuneChain = Task.CompletedTask;
    // Option changes are applied to the live connection in order, off the UI thread (they run PowerShell and can take a few seconds).
    Task engineChain = Task.CompletedTask;

    Options Snapshot() => new(blockIpv6.Checked, lockDns.Checked, false, scrubHttp.Checked,
        decryptHttps.Checked, spoofGpu.Checked, blockTelemetry.Checked, smartApps.Checked, obfuscateBrowserLocation.Checked);

    void QueueEngineApply()
    {
        var o = Snapshot();
        engineChain = engineChain.ContinueWith(_ =>
        {
            try { engine.Apply(o); }
            catch (Exception e) { Ui(() => Append("Could not apply the change: " + e.Message)); }
        }, TaskScheduler.Default);
    }

    void QueueTune(bool on, bool announce)
    {
        void Log(string line) => Ui(() => Append(line));
        tuneChain = tuneChain.ContinueWith(_ =>
        {
            try { if (on) NetTune.Apply(Log, announce); else NetTune.Restore(Log); }
            catch (Exception e) { Log("Network tuning error: " + e.Message); }
        }, TaskScheduler.Default);
    }
    readonly System.Windows.Forms.Timer vpnTimer = new() { Interval = 3_000 };
    string? lastVpn;
    // True from Connect until the user disconnects or quits; while set, any failure triggers an automatic fresh reconnect.
    bool wantConnected;
    Provider? lastProvider;
    int restartAttempts;
    DateTime readyAt;

    void ScheduleRestart(string reason)
    {
        if (!wantConnected || quitting || lastProvider is null) return;
        var seconds = Math.Min(3 * (1 << Math.Min(restartAttempts, 5)), 60);
        restartAttempts++;
        Append($"{reason}; restarting with a clean state in {seconds} seconds...");
        retryTimer.Stop();
        retryTimer.Interval = seconds * 1000;
        retryTimer.Start();
    }

    // Stops everything, clears the temp data and starts the same service again.
    void FreshReconnect()
    {
        if (!wantConnected || quitting || lastProvider is null) return;
        try { engine.Stop(); engine.CleanupStale(); } catch { }
        StartEngine(lastProvider);
    }

    protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            Theme.DarkTitleBar(this);
            Theme.DarkScrollbars(list);
            Theme.DarkScrollbars(log);
        }

        protected override void SetVisibleCore(bool value)
        {
            if (startHidden && !IsHandleCreated)
            {
                CreateHandle();
                value = false;
                AutoReconnect();
            }
            base.SetVisibleCore(value);
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            FitLastColumn();
            if (!startHidden) AutoReconnect();
        }

        bool reconnectTried;

        void AutoReconnect()
        {
            if (reconnectTried || engine.Running) return;
            reconnectTried = true;
            // Nothing is remembered between runs; only the logon (--tray) start connects, using the engine's fastest no-log DNSSEC server.
            if (startHidden) ConnectAuto();
        }

        void ConnectAuto()
        {
            if (engine.Running) return;
            var item = list.Items.Cast<ListViewItem>().FirstOrDefault(i => ((Provider)i.Tag!).Category == "Auto");
            if (item is null) return;
            list.SelectedItems.Clear();
            item.Selected = true;
            Connect();
        }

        static Panel Framed(Control inner)
        {
            var frame = new Panel { Dock = DockStyle.Fill, Padding = new Padding(1), BackColor = Theme.Border, Margin = new Padding(0) };
            var pad = new Panel { Dock = DockStyle.Fill, Padding = new Padding(6, 4, 4, 4), BackColor = Theme.Input };
            pad.Controls.Add(inner);
            frame.Controls.Add(pad);
            return frame;
        }

        void FitLastColumn()
        {
            if (list.Columns.Count < 3) return;
            int width = list.ClientSize.Width;
            if (width <= 0) return;
            // Columns scale with the window; the description takes whatever is left.
            int service = Math.Clamp((int)(width * 0.28), 150, 320);
            int type = Math.Clamp((int)(width * 0.12), 80, 140);
            list.BeginUpdate();
            list.Columns[0].Width = service;
            list.Columns[1].Width = type;
            list.Columns[2].Width = Math.Max(120, width - service - type);
            list.EndUpdate();
            list.Invalidate();
        }

        static readonly Font headerFont = new("Segoe UI Semibold", 9f);

        void DrawHeader(object? sender, DrawListViewColumnHeaderEventArgs e)
        {
            using var back = new SolidBrush(Theme.Panel);
            e.Graphics.FillRectangle(back, e.Bounds);
            using var line = new Pen(Theme.Border);
            e.Graphics.DrawLine(line, e.Bounds.Left, e.Bounds.Bottom - 1, e.Bounds.Right, e.Bounds.Bottom - 1);
            var text = e.Bounds; text.Inflate(-6, 0);
            TextRenderer.DrawText(e.Graphics, e.Header!.Text, headerFont, text, Theme.Muted,
                TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.EndEllipsis);
        }

        void DrawRow(object? sender, DrawListViewSubItemEventArgs e)
        {
            bool selected = e.Item!.Selected;
            bool active = engine.IsReady && e.Item.Tag is Provider p && p == engine.Current;
            using var back = new SolidBrush(selected ? Theme.Selected : Theme.Input);
            e.Graphics.FillRectangle(back, e.Bounds);
            var color = e.ColumnIndex == 0 ? (active ? Theme.Accent : Theme.Text) : (selected ? Theme.Text : Theme.Muted);
            var text = e.Bounds; text.Inflate(-6, 0);
            var label = e.ColumnIndex == 0 && active ? "● " + e.SubItem!.Text : e.SubItem!.Text;
            TextRenderer.DrawText(e.Graphics, label, list.Font, text, color,
                TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.EndEllipsis);
        }

        void Connect()
        {
            if (list.SelectedItems.Count == 0) return;
            var provider = (Provider)list.SelectedItems[0].Tag!;
            wantConnected = true;
            restartAttempts = 0;
            StartEngine(provider);
        }

        void StartEngine(Provider provider)
        {
            lastProvider = provider;
            try
            {
                Append($"Starting DNSCrypt with {provider.Name}...");
                engine.Start(provider, Snapshot());
            }
            catch (Exception e)
            {
                Append("Failed to start: " + e.Message);
                engine.Stop();
                ScheduleRestart("Start failed");
            }
            UpdateStatus();
        }

        void Disconnect()
        {
            wantConnected = false;
            retryTimer.Stop();
            engine.Stop();
            Append("Disconnected; Windows DNS restored.");
            UpdateStatus();
        }

        void RotateIdentities()
        {
            if (!HeaderProxy.IsRunning)
            {
                Append("Browser identities are only used while connected with HTTP header scrubbing on.");
                return;
            }
            Identities.NewSession();
            Append($"New identities: every site gets the next of {Identities.All.Count} browser identities on its next page load, in a fresh random order.");
        }

        void UpdateStatus()
        {
            var on = engine.IsReady;
            var starting = engine.Running && !on;
            status.Text = on ? "Protected" : starting ? "Connecting..." : "Not protected";
            status.ForeColor = on ? Theme.Accent : starting ? Theme.Muted : Theme.Danger;
            subtitle.Text = on ? $"Encrypted DNS via {engine.Current!.Name}"
                : starting ? "Starting the engine; Windows DNS is unchanged until it is ready."
                : "Using normal Windows DNS. Pick a service and press Connect.";
            lastVpn = Engine.ActiveVpnName();
            if (lastVpn != null) subtitle.Text += $"  |  VPN: {lastVpn}";
            badge.Image?.Dispose();
            badge.Image = (on ? iconOn : iconOff).ToBitmap();
            tray.Icon = on ? iconOn : iconOff;
            var tip = on ? $"CipherDNS: {engine.Current!.Name}" : "CipherDNS: off";
            tray.Text = tip.Length > 63 ? tip[..63] : tip;
            disconnect.Enabled = engine.Running;
            test.Enabled = on;
            list.Invalidate();
        }

        void Append(string line)
        {
            log.AppendText($"{DateTime.Now:HH:mm:ss}  {line}{Environment.NewLine}");
            // Keep the in-memory log short; nothing is written to disk.
            if (log.Lines.Length > 500) log.Lines = log.Lines[^300..];
        }

        void ShowWindow() { Show(); WindowState = FormWindowState.Normal; Activate(); }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (!quitting && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                Hide();
                Toast.Show("CipherDNS", "Still running in the tray.", engine.Running);
                return;
            }
            wantConnected = false;
            retryTimer.Stop();
            tuneTimer.Stop();
            netChangeTimer.Stop();
            // Windows gives us only a few seconds at shutdown / restart. The proxy setting is a registry write, so undo it first:
            // if we are cut short, the PC never boots with Windows pointed at a proxy that no longer exists.
            var shuttingDown = e.CloseReason == CloseReason.WindowsShutDown;
            if (shuttingDown) ShutdownBlock.Begin(Handle, "Restoring network and proxy settings...");
            try { HeaderProxy.Stop(null); } catch { }
            // Put the network settings back before leaving (nothing is left tuned once the app is closed).
            try { tuneChain.Wait(60_000); NetTune.Restore(null); } catch { }
            try { engineChain.Wait(20_000); } catch { }
            vpnTimer.Stop();
            engine.Dispose();
            tray.Visible = false;
            if (shuttingDown) ShutdownBlock.End(Handle);
            base.OnFormClosing(e);
        }
    }

    // Shows a reason on the "this app is preventing shutdown" screen instead of a blank entry while the clean-up runs.
    static class ShutdownBlock
    {
        [System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        static extern bool ShutdownBlockReasonCreate(IntPtr hWnd, string reason);

        [System.Runtime.InteropServices.DllImport("user32.dll")]
        static extern bool ShutdownBlockReasonDestroy(IntPtr hWnd);

        public static void Begin(IntPtr hwnd, string reason) { try { ShutdownBlockReasonCreate(hwnd, reason); } catch { } }
        public static void End(IntPtr hwnd) { try { ShutdownBlockReasonDestroy(hwnd); } catch { } }
    }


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
    readonly CheckBox blockIpv6 = new()
    {
        Text = "Block IPv6 lookups (AAAA)", AutoSize = true, Checked = true,
        ForeColor = Theme.Text, Font = new Font("Segoe UI", 9.5f), Margin = new Padding(8, 6, 0, 0),
    };
    readonly CheckBox lockDns = new()
    {
        Text = "Lock DNS (override VPN DNS)", AutoSize = true, Checked = true,
        ForeColor = Theme.Text, Font = new Font("Segoe UI", 9.5f), Margin = new Padding(12, 6, 0, 0),
    };
    readonly CheckBox maskTcp = new()
    {
        Text = "Mask TCP/IP fingerprint (TTL, timestamps)", AutoSize = true, Checked = true,
        ForeColor = Theme.Text, Font = new Font("Segoe UI", 9.5f), Margin = new Padding(12, 6, 0, 0),
    };
    readonly CheckBox scrubHttp = new()
    {
        Text = "Scrub HTTP headers (plain HTTP only)", AutoSize = true, Checked = true,
        ForeColor = Theme.Text, Font = new Font("Segoe UI", 9.5f), Margin = new Padding(12, 6, 0, 0),
    };
    readonly CheckBox decryptHttps = new()
    {
        Text = MitmCa.IsPermanentInstalled()
            ? "Also scrub HTTPS (uses the local root certificate from setup)"
            : "Also scrub HTTPS (trusts a temporary local certificate)",
        AutoSize = true, Checked = MitmCa.IsPermanentInstalled(),
        ForeColor = Theme.Text, Font = new Font("Segoe UI", 9.5f), Margin = new Padding(12, 6, 0, 0),
    };
    readonly CheckBox spoofGpu = new()
    {
        Text = "Spoof GPU, screen and OS details (rotating)", AutoSize = true, Checked = true,
        ForeColor = Theme.Text, Font = new Font("Segoe UI", 9.5f), Margin = new Padding(12, 6, 0, 0),
    };
    readonly CheckBox blockTelemetry = new()
    {
        Text = "Block telemetry / ad targeting and randomize device IDs", AutoSize = true, Checked = true,
        ForeColor = Theme.Text, Font = new Font("Segoe UI", 9.5f), Margin = new Padding(12, 6, 0, 0),
    };
    readonly NotifyIcon tray = new() { Text = "CipherDNS", Visible = true };
    readonly Icon iconOn = AppIcon.Create(true), iconOff = AppIcon.Create(false);
    readonly CheckBox runAtStartup = new()
    {
        Text = "Run at Windows startup", AutoSize = true,
        ForeColor = Theme.Text, Font = new Font("Segoe UI", 9.5f), Margin = new Padding(12, 6, 0, 0),
    };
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
        ClientSize = new Size(880, 620);
        MinimumSize = new Size(640, 480);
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

        var buttons = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true, Margin = new Padding(0, 12, 0, 12) };
        buttons.Controls.AddRange([connect, disconnect, test, blockIpv6, lockDns, maskTcp, scrubHttp, decryptHttps, spoofGpu, blockTelemetry, runAtStartup]);
                runAtStartup.Checked = Startup.IsEnabled();
                _ = Task.Run(Startup.UpgradeIfNeeded);
                runAtStartup.CheckedChanged += (_, _) =>
                {
                    if (Startup.Set(runAtStartup.Checked))
                        Append(runAtStartup.Checked ? "Will start at Windows logon and auto-connect to the fastest server." : "Removed from Windows startup.");
                    else
                        Append("Could not change the startup setting.");
                };
        connect.Click += (_, _) => Connect();
        disconnect.Click += (_, _) => Disconnect();
        test.Click += async (_, _) => Append(await Engine.TestAsync());

        var logLabel = new Label { Text = "ACTIVITY", AutoSize = true, ForeColor = Theme.Muted, Font = new Font("Segoe UI Semibold", 8.5f), Margin = new Padding(0, 0, 0, 4) };

        // Rows size to their content; only the list and log stretch, so nothing gets clipped.
        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 5, Padding = new Padding(18, 14, 18, 16), BackColor = Theme.Back,
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 62));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 38));
        layout.Controls.Add(header, 0, 0);
        layout.Controls.Add(Framed(list), 0, 1);
        layout.Controls.Add(buttons, 0, 2);
        layout.Controls.Add(logLabel, 0, 3);
        layout.Controls.Add(Framed(log), 0, 4);
        Controls.Add(layout);

        var menu = new ContextMenuStrip { Renderer = new DarkMenuRenderer(), ShowImageMargin = false };
        menu.Items.Add("Open", null, (_, _) => ShowWindow());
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
                engine.Start(provider, blockIpv6.Checked, lockDns.Checked, maskTcp.Checked, scrubHttp.Checked, decryptHttps.Checked, spoofGpu.Checked, blockTelemetry.Checked);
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
            vpnTimer.Stop();
            engine.Dispose();
            tray.Visible = false;
            base.OnFormClosing(e);
        }
    }


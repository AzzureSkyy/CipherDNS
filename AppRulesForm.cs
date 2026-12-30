using System.Diagnostics;

namespace CipherDNS;

/// <summary>Lets the user pick programs that are never scrubbed (they keep their own headers, certificates and device details).</summary>
sealed class AppRulesForm : Form
{
    readonly ListView programs = new()
    {
        View = View.Details, CheckBoxes = true, FullRowSelect = true, HeaderStyle = ColumnHeaderStyle.Nonclickable,
        BackColor = Theme.Input, ForeColor = Theme.Text, BorderStyle = BorderStyle.None, Dock = DockStyle.Fill, MultiSelect = false,
    };
    readonly TextBox name = new() { BackColor = Theme.Input, ForeColor = Theme.Text, BorderStyle = BorderStyle.FixedSingle, Dock = DockStyle.Fill, PlaceholderText = "program name, e.g. appletv" };

    public AppRulesForm()
    {
        Text = "App exceptions";
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScaleDimensions = new SizeF(96f, 96f);
        BackColor = Theme.Back;
        ForeColor = Theme.Text;
        Font = new Font("Segoe UI", 9.5f);
        FormBorderStyle = FormBorderStyle.Sizable;
        MaximizeBox = true;
        MinimizeBox = false;
        ShowInTaskbar = false;
        ShowIcon = false;
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(900, 700);
        MinimumSize = new Size(760, 560);

        var intro = new Label
        {
            Text = "Tick the programs that must never be scrubbed: header changes, HTTPS decryption and GPU / screen / OS spoofing are skipped " +
                   "for them. Use this for an app that stops working (for example a streaming or video-call app). Programs that don't use the " +
                   "Windows proxy aren't affected either way. Changes apply immediately.",
            AutoSize = true, ForeColor = Theme.Muted, Margin = new Padding(0, 0, 0, 10),
        };

        programs.Columns.Add("Program", 230);
        programs.Columns.Add("Status", 250);
        programs.Resize += (_, _) => { if (programs.Columns.Count == 2) programs.Columns[1].Width = Math.Max(120, programs.ClientSize.Width - programs.Columns[0].Width); };
        var frame = new Panel { Dock = DockStyle.Fill, Padding = new Padding(1), BackColor = Theme.Border, Margin = new Padding(0) };
        frame.Controls.Add(programs);

        var add = Theme.MakeButton("Add");
        add.Margin = new Padding(8, 0, 0, 0);
        add.Click += (_, _) => AddTyped();
        name.KeyDown += (_, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; AddTyped(); } };
        var addRow = new TableLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 2, Margin = new Padding(0, 10, 0, 10) };
        addRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        addRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        addRow.Controls.Add(name, 0, 0);
        addRow.Controls.Add(add, 1, 0);

        var ok = Theme.MakeButton("OK", primary: true);
        var cancel = Theme.MakeButton("Cancel");
        ok.Click += (_, _) => Save();
        cancel.Click += (_, _) => DialogResult = DialogResult.Cancel;
        AcceptButton = ok;
        CancelButton = cancel;
        var buttons = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.RightToLeft, AutoSize = true, Margin = new Padding(0) };
        buttons.Controls.AddRange([cancel, ok]);

        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4, Padding = new Padding(15) };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        // The text wraps to the dialog's real width (at any DPI), and the rows below it size to their content so OK is never cut off.
        layout.SizeChanged += (_, _) => intro.MaximumSize = new Size(Math.Max(100, layout.ClientSize.Width - layout.Padding.Horizontal), 0);
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.Controls.Add(intro, 0, 0);
        layout.Controls.Add(frame, 0, 1);
        layout.Controls.Add(addRow, 0, 2);
        layout.Controls.Add(buttons, 0, 3);
        Controls.Add(layout);

        Fill();
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        Theme.DarkTitleBar(this);
        Theme.DarkScrollbars(programs);
    }

    void Fill()
    {
        var rows = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var kv in AppRules.Seen)
            rows[kv.Key] = kv.Value switch
            {
                Handling.Passthrough => "Used the proxy; left alone",
                Handling.ScrubHttp => "Used the proxy; plain HTTP scrubbed",
                _ => "Used the proxy; scrubbed",
            };
        try
        {
            foreach (var p in Process.GetProcesses())
            {
                using (p)
                {
                    try
                    {
                        if (p.MainWindowHandle == IntPtr.Zero) continue;
                        var n = p.ProcessName.ToLowerInvariant();
                        if (n is "cipherdns" or "explorer" or "applicationframehost" or "textinputhost" or "searchhost" or "startmenuexperiencehost") continue;
                        rows.TryAdd(n, AppRules.IsBrowser(n) ? "Web browser (scrubbed)" : "Running");
                    }
                    catch { }
                }
            }
        }
        catch { }
        foreach (var n in AppRules.LeaveAlone) rows.TryAdd(n, "Not running");

        programs.BeginUpdate();
        foreach (var (n, status) in rows)
            programs.Items.Add(new ListViewItem([n, status]) { Checked = AppRules.LeaveAlone.Contains(n) });
        programs.EndUpdate();
    }

    void AddTyped()
    {
        var n = AppRules.Normalize(name.Text);
        if (n.Length == 0) return;
        var existing = programs.Items.Cast<ListViewItem>().FirstOrDefault(i => i.Text.Equals(n, StringComparison.OrdinalIgnoreCase));
        if (existing == null)
        {
            existing = new ListViewItem([n, "Added by you"]);
            programs.Items.Add(existing);
        }
        existing.Checked = true;
        existing.EnsureVisible();
        name.Clear();
    }

    void Save()
    {
        AppRules.SetLeaveAlone(programs.Items.Cast<ListViewItem>().Where(i => i.Checked).Select(i => i.Text));
        DialogResult = DialogResult.OK;
    }
}

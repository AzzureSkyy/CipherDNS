namespace CipherDNS;

/// <summary>An on/off switch drawn in the app's dark theme. It is a CheckBox underneath, so Checked, CheckedChanged,
/// the space key and screen readers all behave as before.</summary>
public sealed class ToggleSwitch : CheckBox
{
    bool hot;

    public ToggleSwitch()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer
            | ControlStyles.ResizeRedraw, true);
        AutoSize = false;
        Size = new Size(400, 36);
        Cursor = Cursors.Hand;
        BackColor = Theme.Back;
        ForeColor = Theme.Text;
        Font = new Font("Segoe UI", 9.5f);
        Margin = new Padding(0, 2, 16, 2);
    }

    protected override void OnMouseEnter(EventArgs e) { hot = true; Invalidate(); base.OnMouseEnter(e); }
    protected override void OnMouseLeave(EventArgs e) { hot = false; Invalidate(); base.OnMouseLeave(e); }
    protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
    protected override void OnLostFocus(EventArgs e) { Invalidate(); base.OnLostFocus(e); }
    protected override void OnEnabledChanged(EventArgs e) { Invalidate(); base.OnEnabledChanged(e); }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.Clear(BackColor);
        g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;

        int trackH = Math.Max(14, (int)(Height * 0.66));
        int trackW = trackH * 2 - trackH / 6;
        var track = new Rectangle(1, (Height - trackH) / 2, trackW, trackH);

        Color fill = !Enabled ? Theme.Border
            : Checked ? (hot ? Color.FromArgb(0, 225, 175) : Theme.Accent)
            : (hot ? Color.FromArgb(78, 82, 88) : Color.FromArgb(62, 65, 70));
        using (var path = Pill(track))
        using (var brush = new SolidBrush(fill))
            g.FillPath(brush, path);

        int pad = Math.Max(2, trackH / 8);
        int d = trackH - pad * 2;
        int x = Checked ? track.Right - pad - d : track.Left + pad;
        using (var thumb = new SolidBrush(Checked ? Color.FromArgb(15, 20, 18) : Theme.Text))
            g.FillEllipse(thumb, x, track.Top + pad, d, d);

        if (Focused && ShowFocusCues)
        {
            using var pen = new Pen(Theme.Accent, 1.5f);
            using var ring = Pill(Rectangle.Inflate(track, 2, 2));
            g.DrawPath(pen, ring);
        }

        var textRect = new Rectangle(track.Right + 10, 0, Math.Max(0, Width - track.Right - 10), Height);
        TextRenderer.DrawText(g, Text, Font, textRect, Enabled ? ForeColor : Theme.Muted,
            TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
    }

    static System.Drawing.Drawing2D.GraphicsPath Pill(Rectangle r)
    {
        var p = new System.Drawing.Drawing2D.GraphicsPath();
        int d = r.Height;
        p.AddArc(r.Left, r.Top, d, d, 90, 180);
        p.AddArc(r.Right - d, r.Top, d, d, 270, 180);
        p.CloseFigure();
        return p;
    }
}

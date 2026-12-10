using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace WhyCantIDelete.Services;

/// <summary>
/// Dark, rounded renderer for the notification-area menu. Colours follow Themes/Colors.xaml
/// (bg #121826, border #1E2633, hover #1D2638, text #E8EDF6, accent #38BDF8).
/// </summary>
internal sealed class TrayMenuRenderer : ToolStripProfessionalRenderer
{
    internal static readonly Color Surface = Color.FromArgb(0x12, 0x18, 0x26);
    internal static readonly Color SurfaceHover = Color.FromArgb(0x1D, 0x26, 0x38);
    internal static readonly Color Border = Color.FromArgb(0x1E, 0x26, 0x33);
    internal static readonly Color BorderStrong = Color.FromArgb(0x2D, 0x36, 0x46);
    internal static readonly Color TextPrimary = Color.FromArgb(0xE8, 0xED, 0xF6);
    internal static readonly Color TextSecondary = Color.FromArgb(0xA3, 0xAF, 0xC4);
    internal static readonly Color Accent = Color.FromArgb(0x38, 0xBD, 0xF8);
    internal static readonly Color AccentText = Color.FromArgb(0x67, 0xE8, 0xF9);
    internal static readonly Color RoseText = Color.FromArgb(0xFC, 0xA5, 0xA5);
    internal static readonly Color Separator = Color.FromArgb(0x25, 0x2C, 0x38);

    internal const int CornerRadius = 10;

    public TrayMenuRenderer()
        : base(new TrayMenuColorTable())
    {
        RoundedEdges = false;
    }

    /// <summary>Clip the drop-down to rounded corners.</summary>
    internal static void ApplyRoundedRegion(Control control)
    {
        if (control.Width <= 0 || control.Height <= 0)
        {
            return;
        }

        using var path = new GraphicsPath();
        int d = CornerRadius * 2;
        var r = new Rectangle(0, 0, control.Width, control.Height);

        path.AddArc(r.Left, r.Top, d, d, 180, 90);
        path.AddArc(r.Right - d - 1, r.Top, d, d, 270, 90);
        path.AddArc(r.Right - d - 1, r.Bottom - d - 1, d, d, 0, 90);
        path.AddArc(r.Left, r.Bottom - d - 1, d, d, 90, 90);
        path.CloseFigure();

        var previous = control.Region;
        control.Region = new Region(path);
        previous?.Dispose();
    }

    protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e)
    {
        e.Graphics.Clear(Surface);
    }

    protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
    {
        var bounds = new Rectangle(0, 0, e.ToolStrip.Width - 1, e.ToolStrip.Height - 1);

        using var path = new GraphicsPath();
        int d = CornerRadius * 2;
        path.AddArc(bounds.Left, bounds.Top, d, d, 180, 90);
        path.AddArc(bounds.Right - d, bounds.Top, d, d, 270, 90);
        path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
        path.AddArc(bounds.Left, bounds.Bottom - d, d, d, 90, 90);
        path.CloseFigure();

        using var pen = new Pen(BorderStrong, 1f);
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        e.Graphics.DrawPath(pen, path);
    }

    protected override void OnRenderMenuItemBackground(ToolStripItemRenderEventArgs e)
    {
        var bounds = new Rectangle(3, 1, e.Item.Width - 6, e.Item.Height - 2);

        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;

        using (var background = new SolidBrush(Surface))
        {
            e.Graphics.FillRectangle(background, new Rectangle(0, 0, e.Item.Width, e.Item.Height));
        }

        if (!e.Item.Selected || !e.Item.Enabled)
        {
            return;
        }

        using var path = RoundedRect(bounds, 7);
        using var brush = new SolidBrush(SurfaceHover);
        e.Graphics.FillPath(brush, path);

        // Accent rail marks the focused row.
        using var rail = new SolidBrush(Accent);
        using var railPath = RoundedRect(new Rectangle(3, bounds.Top + 4, 2, bounds.Height - 8), 1);
        e.Graphics.FillPath(rail, railPath);
    }

    protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
    {
        if (!string.IsNullOrEmpty(e.Text) && e.TextColor != RoseText)
        {
            e.TextColor = e.Item.Enabled
                ? (e.Item.Selected ? Color.White : TextPrimary)
                : TextSecondary;
        }

        base.OnRenderItemText(e);
    }

    protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs e)
    {
        int y = e.Item.Height / 2;
        using var pen = new Pen(Separator, 1f);
        e.Graphics.DrawLine(pen, 10, y, e.Item.Width - 10, y);
    }

    protected override void OnRenderItemCheck(ToolStripItemImageRenderEventArgs e)
    {
        var box = e.ImageRectangle;
        int size = 15;
        var target = new Rectangle(
            box.Left + (box.Width - size) / 2,
            box.Top + (box.Height - size) / 2,
            size,
            size);

        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;

        using var path = RoundedRect(target, 4);
        using var fill = new SolidBrush(Accent);
        e.Graphics.FillPath(fill, path);

        using var tick = new Pen(Color.FromArgb(0x04, 0x1C, 0x2A), 1.9f)
        {
            StartCap = LineCap.Round,
            EndCap = LineCap.Round
        };

        e.Graphics.DrawLines(tick, new[]
        {
            new PointF(target.Left + 3.6f, target.Top + 7.6f),
            new PointF(target.Left + 6.2f, target.Top + 10.4f),
            new PointF(target.Left + 11.4f, target.Top + 4.8f)
        });
    }

    private static GraphicsPath RoundedRect(Rectangle bounds, int radius)
    {
        var path = new GraphicsPath();
        int d = radius * 2;
        path.AddArc(bounds.Left, bounds.Top, d, d, 180, 90);
        path.AddArc(bounds.Right - d, bounds.Top, d, d, 270, 90);
        path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
        path.AddArc(bounds.Left, bounds.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }

    private sealed class TrayMenuColorTable : ProfessionalColorTable
    {
        public override Color ToolStripDropDownBackground => Surface;

        public override Color ImageMarginGradientBegin => Surface;

        public override Color ImageMarginGradientMiddle => Surface;

        public override Color ImageMarginGradientEnd => Surface;

        public override Color MenuBorder => BorderStrong;

        public override Color MenuItemBorder => SurfaceHover;

        public override Color MenuItemSelected => SurfaceHover;

        public override Color MenuItemSelectedGradientBegin => SurfaceHover;

        public override Color MenuItemSelectedGradientEnd => SurfaceHover;

        public override Color MenuItemPressedGradientBegin => SurfaceHover;

        public override Color MenuItemPressedGradientEnd => SurfaceHover;

        public override Color SeparatorDark => Separator;

        public override Color SeparatorLight => Separator;

        public override Color CheckBackground => Accent;

        public override Color CheckSelectedBackground => Accent;

        public override Color CheckPressedBackground => Accent;
    }
}

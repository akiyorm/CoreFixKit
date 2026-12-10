using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace WhyCantIDelete.Services;

/// <summary>
/// Notification-area presence for the crash sentinel. The tray icon comes from
/// icon/PNG/tray-icon.png and the menu uses the dark palette from Themes/Colors.xaml.
/// </summary>
public sealed class TrayService : IDisposable
{
    private readonly NotifyIcon _icon;
    private readonly ToolStripMenuItem _watchingItem;
    private readonly ToolStripMenuItem _startupItem;

    private bool _suppressEvents;
    private bool _disposed;

    public TrayService(bool watching, bool startWithWindows)
    {
        var menu = new ContextMenuStrip
        {
            Renderer = new TrayMenuRenderer(),
            ShowImageMargin = false,
            ShowCheckMargin = true,
            DropShadowEnabled = true,
            BackColor = TrayMenuRenderer.Surface,
            ForeColor = TrayMenuRenderer.TextPrimary,
            Font = CreateMenuFont(9.75f, FontStyle.Regular),
            Padding = new Padding(5, 6, 5, 6),
            ImageScalingSize = new Size(18, 18)
        };

        menu.HandleCreated += (_, _) => TrayMenuRenderer.ApplyRoundedRegion(menu);
        menu.Opening += (_, _) => TrayMenuRenderer.ApplyRoundedRegion(menu);

        var openItem = CreateItem("Open CoreFixKit", CreateMenuFont(9.75f, FontStyle.Bold));
        openItem.Click += (_, _) => OpenRequested?.Invoke();

        var diaryItem = CreateItem("Crash diary");
        diaryItem.Click += (_, _) => DiaryRequested?.Invoke();

        _watchingItem = CreateItem("Watch for crashes", checkOnClick: true, isChecked: watching);
        _watchingItem.CheckedChanged += (_, _) =>
        {
            if (!_suppressEvents)
            {
                WatchingChanged?.Invoke(_watchingItem.Checked);
            }
        };

        _startupItem = CreateItem("Start with Windows", checkOnClick: true, isChecked: startWithWindows);
        _startupItem.CheckedChanged += (_, _) =>
        {
            if (!_suppressEvents)
            {
                StartupChanged?.Invoke(_startupItem.Checked);
            }
        };

        var exitItem = CreateItem("Exit CoreFixKit");
        exitItem.ForeColor = TrayMenuRenderer.RoseText;
        exitItem.Click += (_, _) => ExitRequested?.Invoke();

        menu.Items.Add(openItem);
        menu.Items.Add(diaryItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(_watchingItem);
        menu.Items.Add(_startupItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(exitItem);

        _icon = new NotifyIcon
        {
            Icon = CreateTrayIcon(),
            Text = "CoreFixKit — crash sentinel",
            Visible = true,
            ContextMenuStrip = menu
        };

        _icon.DoubleClick += (_, _) => OpenRequested?.Invoke();
        _icon.BalloonTipClicked += (_, _) => NotificationClicked?.Invoke();
    }

    public event Action? OpenRequested;

    public event Action? DiaryRequested;

    public event Action? NotificationClicked;

    public event Action? ExitRequested;

    public event Action<bool>? WatchingChanged;

    public event Action<bool>? StartupChanged;

    /// <summary>Shows one balloon per newly recorded crash. Never blocks.</summary>
    public void ShowCrashNotification(string title, string text)
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            _icon.BalloonTipTitle = Truncate(title, 63);
            _icon.BalloonTipText = Truncate(text, 255);
            _icon.BalloonTipIcon = ToolTipIcon.Warning;
            _icon.ShowBalloonTip(8000);
        }
        catch
        {
            // Notifications are best effort; the crash diary still holds the record.
        }
    }

    /// <summary>Shows a short-lived hint, used when the window is hidden to the tray.</summary>
    public void ShowHint(string title, string text)
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            _icon.BalloonTipTitle = Truncate(title, 63);
            _icon.BalloonTipText = Truncate(text, 255);
            _icon.BalloonTipIcon = ToolTipIcon.Info;
            _icon.ShowBalloonTip(4000);
        }
        catch
        {
            // Ignore.
        }
    }

    public void SetVisible(bool visible)
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            _icon.Visible = visible;
        }
        catch
        {
            // Ignore a vanished notification area.
        }
    }

    public void UpdateWatching(bool watching) => SetChecked(_watchingItem, watching);

    public void UpdateStartup(bool startWithWindows) => SetChecked(_startupItem, startWithWindows);

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;

        try
        {
            _icon.Visible = false;
            _icon.ContextMenuStrip?.Dispose();
            _icon.Dispose();
        }
        catch
        {
            // Shutdown must never be blocked.
        }
    }

    private static ToolStripMenuItem CreateItem(
        string text,
        Font? font = null,
        bool checkOnClick = false,
        bool isChecked = false)
    {
        return new ToolStripMenuItem(text)
        {
            Font = font,
            ForeColor = TrayMenuRenderer.TextPrimary,
            CheckOnClick = checkOnClick,
            Checked = isChecked,
            Padding = new Padding(4, 7, 10, 7),
            Margin = new Padding(0, 1, 0, 1)
        };
    }

    private static Font CreateMenuFont(float size, FontStyle style)
    {
        foreach (string name in new[] { "Segoe UI Variable Text", "Segoe UI" })
        {
            try
            {
                using var family = new FontFamily(name);
                return new Font(family, size, style, GraphicsUnit.Point);
            }
            catch (ArgumentException)
            {
                // Family not installed; try the next one.
            }
        }

        return new Font(FontFamily.GenericSansSerif, size, style, GraphicsUnit.Point);
    }

    private void SetChecked(ToolStripMenuItem item, bool value)
    {
        if (item.Checked == value)
        {
            return;
        }

        _suppressEvents = true;
        try
        {
            item.Checked = value;
        }
        finally
        {
            _suppressEvents = false;
        }
    }

    private static string Truncate(string value, int max)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        return value.Length <= max ? value : value.Substring(0, max - 1) + "…";
    }

    /// <summary>Builds a multi-size icon from icon/PNG/tray-icon.png for the notification area.</summary>
    private static Icon CreateTrayIcon()
    {
        int[] sizes = { 16, 20, 24, 32, 48 };

        try
        {
            var uri = new Uri("pack://application:,,,/icon/PNG/tray-icon.png");
            System.Windows.Resources.StreamResourceInfo? resource = System.Windows.Application.GetResourceStream(uri);
            if (resource is null)
            {
                return CreateFallbackIcon();
            }

            using Stream stream = resource.Stream;
            using var source = new Bitmap(stream);

            var payloads = new List<byte[]>(sizes.Length);
            foreach (int size in sizes)
            {
                payloads.Add(RenderPng(source, size));
            }

            using var buffer = new MemoryStream();
            using (var writer = new BinaryWriter(buffer, System.Text.Encoding.UTF8, leaveOpen: true))
            {
                writer.Write((ushort)0);           // reserved
                writer.Write((ushort)1);           // type: icon
                writer.Write((ushort)sizes.Length);

                int offset = 6 + (16 * sizes.Length);
                for (int i = 0; i < sizes.Length; i++)
                {
                    byte dimension = sizes[i] >= 256 ? (byte)0 : (byte)sizes[i];
                    writer.Write(dimension);       // width
                    writer.Write(dimension);       // height
                    writer.Write((byte)0);         // palette
                    writer.Write((byte)0);         // reserved
                    writer.Write((ushort)1);       // colour planes
                    writer.Write((ushort)32);      // bits per pixel
                    writer.Write((uint)payloads[i].Length);
                    writer.Write((uint)offset);
                    offset += payloads[i].Length;
                }

                foreach (byte[] payload in payloads)
                {
                    writer.Write(payload);
                }
            }

            buffer.Position = 0;
            using var icon = new Icon(buffer);
            return (Icon)icon.Clone();
        }
        catch
        {
            return CreateFallbackIcon();
        }
    }

    private static byte[] RenderPng(Image source, int size)
    {
        using var bitmap = new Bitmap(size, size);
        using (Graphics graphics = Graphics.FromImage(bitmap))
        {
            graphics.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.HighQualityBicubic;
            graphics.PixelOffsetMode = System.Drawing.Drawing2D.PixelOffsetMode.HighQuality;
            graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.HighQuality;
            graphics.DrawImage(source, 0, 0, size, size);
        }

        using var stream = new MemoryStream();
        bitmap.Save(stream, ImageFormat.Png);
        return stream.ToArray();
    }

    /// <summary>Drawn stand-in if the PNG resource cannot be read.</summary>
    private static Icon CreateFallbackIcon()
    {
        using var bitmap = new Bitmap(32, 32);
        using (Graphics graphics = Graphics.FromImage(bitmap))
        {
            graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            graphics.Clear(Color.Transparent);

            using var tile = new System.Drawing.Drawing2D.GraphicsPath();
            const float radius = 8f;
            var bounds = new RectangleF(1, 1, 30, 30);
            tile.AddArc(bounds.Left, bounds.Top, radius, radius, 180, 90);
            tile.AddArc(bounds.Right - radius, bounds.Top, radius, radius, 270, 90);
            tile.AddArc(bounds.Right - radius, bounds.Bottom - radius, radius, radius, 0, 90);
            tile.AddArc(bounds.Left, bounds.Bottom - radius, radius, radius, 90, 90);
            tile.CloseFigure();

            using var tileBrush = new SolidBrush(Color.FromArgb(11, 15, 20));
            graphics.FillPath(tileBrush, tile);

            using var ring = new Pen(Color.FromArgb(34, 211, 238), 2.4f);
            graphics.DrawArc(ring, 7f, 7f, 18f, 18f, -60f, 260f);

            using var dot = new SolidBrush(Color.FromArgb(244, 63, 94));
            graphics.FillEllipse(dot, 13f, 13f, 6f, 6f);
        }

        // Copy to an icon that owns its handle so the bitmap can be freed.
        IntPtr handle = bitmap.GetHicon();
        try
        {
            using var temp = Icon.FromHandle(handle);
            return (Icon)temp.Clone();
        }
        finally
        {
            DestroyIcon(handle);
        }
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);
}

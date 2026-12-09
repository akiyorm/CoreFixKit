using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace WhyCantIDelete.Services;

/// <summary>
/// Notification-area presence for the crash sentinel. The icon is drawn at runtime so the
/// project needs no embedded binary asset; the menu exposes the always-on toggles and Exit.
/// </summary>
public sealed class TrayService : IDisposable
{
    private readonly NotifyIcon _icon;
    private readonly ToolStripMenuItem _watchingItem;
    private readonly ToolStripMenuItem _startupItem;
    private readonly Icon _iconImage;
    private readonly IntPtr _iconHandle;

    private bool _suppressEvents;
    private bool _disposed;

    public TrayService(bool watching, bool startWithWindows)
    {
        _iconImage = CreateIcon(out _iconHandle);

        var menu = new ContextMenuStrip
        {
            ShowImageMargin = false,
            RenderMode = ToolStripRenderMode.System
        };

        var openItem = new ToolStripMenuItem("Open CoreFixKit")
        {
            Font = new Font(menu.Font, FontStyle.Bold)
        };
        openItem.Click += (_, _) => OpenRequested?.Invoke();

        var diaryItem = new ToolStripMenuItem("Crash diary");
        diaryItem.Click += (_, _) => DiaryRequested?.Invoke();

        _watchingItem = new ToolStripMenuItem("Watch for crashes")
        {
            CheckOnClick = true,
            Checked = watching
        };
        _watchingItem.CheckedChanged += (_, _) =>
        {
            if (!_suppressEvents)
            {
                WatchingChanged?.Invoke(_watchingItem.Checked);
            }
        };

        _startupItem = new ToolStripMenuItem("Start with Windows")
        {
            CheckOnClick = true,
            Checked = startWithWindows
        };
        _startupItem.CheckedChanged += (_, _) =>
        {
            if (!_suppressEvents)
            {
                StartupChanged?.Invoke(_startupItem.Checked);
            }
        };

        var exitItem = new ToolStripMenuItem("Exit CoreFixKit");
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
            Icon = _iconImage,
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

        if (_iconHandle != IntPtr.Zero)
        {
            DestroyIcon(_iconHandle);
        }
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

    /// <summary>Draws the 32 px tray icon: dark tile, cyan ring, rose fault dot.</summary>
    private static Icon CreateIcon(out IntPtr handle)
    {
        using var bitmap = new Bitmap(32, 32);
        using (Graphics graphics = Graphics.FromImage(bitmap))
        {
            graphics.SmoothingMode = SmoothingMode.AntiAlias;
            graphics.Clear(Color.Transparent);

            using var tile = new GraphicsPath();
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

        handle = bitmap.GetHicon();
        return Icon.FromHandle(handle);
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);
}

using System.ComponentModel;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using System.Text;
using System.Runtime.InteropServices;
using WhyCantIDelete.Dialogs;
using WhyCantIDelete.Interop;
using WhyCantIDelete.Models;
using WhyCantIDelete.Models.CoreFix;
using WhyCantIDelete.Services;
using WhyCantIDelete.Services.CoreFix;
using WhyCantIDelete.ViewModels;

namespace WhyCantIDelete;

public partial class MainWindow : Window
{
    private enum StatusKind
    {
        Info,
        Success,
        Warning,
        Error
    }

    private readonly FileLockDetector _detector = new();
    private readonly HandleCloser _handleCloser = new();
    private readonly UpdateService _updateService = new();
    private readonly DependencyAuditService _coreAudit = new();
    private readonly CrashMonitorService _crashMonitor = new();
    private readonly AppSettings _settings;
    private readonly MainViewModel _viewModel;
    private readonly Dictionary<AppPage, FrameworkElement> _pages = new();

    private Storyboard? _orbCalmPulse;
    private Storyboard? _orbScanPulse;
    private Storyboard? _orbSweep;
    private Storyboard? _orbBreathe;
    private Storyboard? _coreRadarOuter;
    private Storyboard? _coreRadarInner;
    private Storyboard? _coreRadarHalo;
    private Storyboard? _coreEmblemIdle;
    private Storyboard? _particleAmbient;

    private const double ParticlePeriod = 480d;
    private const double ParticleFlowSeconds = 110d;

    private CancellationTokenSource? _scanCts;
    private bool _initialized;
    private bool _navigating;
    private int _toastVersion;
    private DependencyAuditResult? _coreResult;
    private AppPage _previousPrimaryPage = AppPage.CoreFixLib;
    private HwndSource? _hwndSource;
    private readonly DispatcherTimer _adminDragTimer = new(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(40) };
    private bool _adminDropCompleted;
    private NativeMethods.LowLevelMouseProc? _mouseHookCallback;
    private IntPtr _mouseHookHandle;
    private int _globalLeftButtonDown;
    private NativeMethods.POINT _leftDownPoint;
    private int _hasLeftDownPoint;
    private DispatcherTimer? _userModeBannerTimer;
    private bool _userModeBannerReady;
    private bool _userModeBannerDismissed;
    private bool _userModeBannerShown;

    public MainWindow()
    {
        InitializeComponent();
        PreviewMouseLeftButtonDown += MainWindow_PreviewMouseLeftButtonDown;

        _settings = AppSettings.Load();
        _viewModel = new MainViewModel(_settings);
        DataContext = _viewModel;

        _pages[AppPage.Home] = PageHome;
        _pages[AppPage.Results] = PageResults;
        _pages[AppPage.Inspector] = PageInspector;
        _pages[AppPage.Settings] = PageSettings;
        _pages[AppPage.CoreFixLib] = PageCoreFix;
        _pages[AppPage.Updates] = PageUpdates;

        PageHome.Visibility = Visibility.Collapsed;
        PageCoreFix.Visibility = Visibility.Visible;
        CoreIdleHero.Visibility = Visibility.Visible;
        CoreResultsScroll.Visibility = Visibility.Collapsed;
        _viewModel.CurrentPage = AppPage.CoreFixLib;

        _orbCalmPulse = (Storyboard)FindResource("OrbCalmPulse");
        _orbScanPulse = (Storyboard)FindResource("OrbScanPulse");
        _orbSweep = (Storyboard)FindResource("OrbSweep");
        _orbBreathe = (Storyboard)FindResource("OrbCoreBreathe");
        _coreRadarOuter = (Storyboard)FindResource("CoreRadarOuter");
        _coreRadarInner = (Storyboard)FindResource("CoreRadarInner");
        _coreRadarHalo = (Storyboard)FindResource("CoreRadarHalo");
        _coreEmblemIdle = (Storyboard)FindResource("CoreEmblemIdle");
        _particleAmbient = (Storyboard)FindResource("ParticleAmbient");
        StartCoreRadar();
        _coreEmblemIdle.Begin(this, true);
        _particleAmbient.Begin(this, true);
        BuildParticleBrush();
        StartParticleFlow(0, 1);
        _adminDragTimer.Tick += AdminDragTimer_Tick;

        UpdatePrimaryDock();
    }

    // ------------------------------------------------------------------ window lifecycle

    private void Window_SourceInitialized(object? sender, EventArgs e)
    {
        try
        {
            IntPtr handle = new WindowInteropHelper(this).Handle;
            _hwndSource = HwndSource.FromHwnd(handle);
            _hwndSource?.AddHook(WindowMessageHook);
            ReconfigureElevatedDropTarget();
            InstallAdminMouseHook();
            int enabled = 1;
            int result = NativeMethods.DwmSetWindowAttribute(
                handle,
                NativeMethods.DWMWA_USE_IMMERSIVE_DARK_MODE,
                ref enabled,
                sizeof(int));

            if (result != 0)
            {
                NativeMethods.DwmSetWindowAttribute(handle, 19, ref enabled, sizeof(int));
            }
        }
        catch
        {
            // Older Windows builds may not support immersive dark window attributes.
        }
    }

    private void ReconfigureElevatedDropTarget()
    {
        if (!ProcessInspector.IsAdministrator)
        {
            return;
        }

        IntPtr hwnd = new WindowInteropHelper(this).Handle;
        NativeMethods.RevokeDragDrop(hwnd);
        NativeMethods.ChangeWindowMessageFilterEx(hwnd, NativeMethods.WM_DROPFILES, NativeMethods.MSGFLT_ALLOW, IntPtr.Zero);
        NativeMethods.ChangeWindowMessageFilterEx(hwnd, NativeMethods.WM_COPYDATA, NativeMethods.MSGFLT_ALLOW, IntPtr.Zero);
        NativeMethods.ChangeWindowMessageFilterEx(hwnd, NativeMethods.WM_COPYGLOBALDATA, NativeMethods.MSGFLT_ALLOW, IntPtr.Zero);
        NativeMethods.DragAcceptFiles(hwnd, true);
    }

    private void InstallAdminMouseHook()
    {
        if (!ProcessInspector.IsAdministrator || _mouseHookHandle != IntPtr.Zero)
        {
            return;
        }

        _mouseHookCallback = AdminMouseHookCallback;
        _mouseHookHandle = NativeMethods.SetWindowsHookEx(
            NativeMethods.WH_MOUSE_LL,
            _mouseHookCallback,
            NativeMethods.GetModuleHandle(null),
            0);
    }

    private IntPtr AdminMouseHookCallback(int code, IntPtr wParam, IntPtr lParam)
    {
        if (code >= 0)
        {
            int message = unchecked((int)wParam.ToInt64());
            if (message == NativeMethods.WM_LBUTTONDOWN)
            {
                // A new press always starts a fresh drag session. Without this,
                // the "drop finished" latch from the previous drop could survive
                // and suppress the overlay on the second and later drags.
                _adminDropCompleted = false;

                // Remember where the press started. A press outside this window
                // that is followed by a hover here is an external file drag; a
                // press inside the window is a normal click and must not raise
                // the drop overlay.
                _leftDownPoint = Marshal.PtrToStructure<NativeMethods.MSLLHOOKSTRUCT>(lParam).pt;
                Volatile.Write(ref _hasLeftDownPoint, 1);
                Volatile.Write(ref _globalLeftButtonDown, 1);
            }
            else if (message == NativeMethods.WM_LBUTTONUP)
            {
                _adminDropCompleted = false;
                Volatile.Write(ref _globalLeftButtonDown, 0);
                Volatile.Write(ref _hasLeftDownPoint, 0);
            }
        }

        return NativeMethods.CallNextHookEx(_mouseHookHandle, code, wParam, lParam);
    }

    private async void Window_Loaded(object sender, RoutedEventArgs e)
    {
        if (_initialized)
        {
            return;
        }

        _initialized = true;

        UpdatePrivilegeUi();
        ReconfigureElevatedDropTarget();
        InstallAdminMouseHook();
        UpdateChrome();
        StartUserModeBannerTimer();

        ApplyOrbState(
            OrbVisualState.Idle,
            "Drop a file or folder here",
            "or choose a target below to inspect locks");

        if (!string.IsNullOrWhiteSpace(App.StartupPath))
        {
            await ScanPathAsync(App.StartupPath);
        }
        else
        {
            _viewModel.StatusText = "Ready. Choose a file or folder to inspect.";
        }
    }

    private void Window_Closing(object? sender, CancelEventArgs e)
    {
        try
        {
            _scanCts?.Cancel();
            _scanCts?.Dispose();
            _scanCts = null;
            if (_hwndSource is not null)
            {
                _hwndSource.RemoveHook(WindowMessageHook);
                _hwndSource = null;
            }
            _adminDragTimer.Stop();
            _userModeBannerTimer?.Stop();
            if (_mouseHookHandle != IntPtr.Zero)
            {
                NativeMethods.UnhookWindowsHookEx(_mouseHookHandle);
                _mouseHookHandle = IntPtr.Zero;
            }
        }
        catch
        {
            // Shutdown must never be blocked.
        }
    }

    private void MainWindow_PreviewMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
        => TryBeginTitleBarDrag(e);

    private void TitleBarDragSurface_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
        => TryBeginTitleBarDrag(e);

    private void TryBeginTitleBarDrag(MouseButtonEventArgs e)
    {
        if (e.Handled || e.ChangedButton != MouseButton.Left || e.ButtonState != MouseButtonState.Pressed)
        {
            return;
        }

        Point posInTitleBar = e.GetPosition(TitleBarContainer);
        if (posInTitleBar.X < 0 || posInTitleBar.Y < 0 ||
            posInTitleBar.X > TitleBarContainer.ActualWidth ||
            posInTitleBar.Y > TitleBarContainer.ActualHeight)
        {
            return;
        }

        // Exclude right-side interactive buttons panel by bounds AND visual tree
        if (HeaderButtonsPanel.IsVisible && HeaderButtonsPanel.ActualWidth > 0)
        {
            Point posInButtons = e.GetPosition(HeaderButtonsPanel);
            if (posInButtons.X >= 0 && posInButtons.Y >= 0 &&
                posInButtons.X <= HeaderButtonsPanel.ActualWidth &&
                posInButtons.Y <= HeaderButtonsPanel.ActualHeight)
            {
                return;
            }
        }

        if (BackButton.IsVisible && BackButton.ActualWidth > 0)
        {
            Point posInBack = e.GetPosition(BackButton);
            if (posInBack.X >= 0 && posInBack.Y >= 0 &&
                posInBack.X <= BackButton.ActualWidth &&
                posInBack.Y <= BackButton.ActualHeight)
            {
                return;
            }
        }

        DependencyObject? current = e.OriginalSource as DependencyObject;
        while (current != null)
        {
            if (current is System.Windows.Controls.Primitives.ButtonBase ||
                ReferenceEquals(current, HeaderButtonsPanel) ||
                ReferenceEquals(current, BackButton))
            {
                return;
            }

            current = current is Visual or System.Windows.Media.Media3D.Visual3D
                ? VisualTreeHelper.GetParent(current)
                : LogicalTreeHelper.GetParent(current);
        }

        e.Handled = true;
        try
        {
            DragMove();
        }
        catch (InvalidOperationException)
        {
            // Mouse button was released before DragMove started.
        }
    }

    private void Minimize_Click(object sender, RoutedEventArgs e)
        => WindowState = WindowState.Minimized;

    private void Close_Click(object sender, RoutedEventArgs e) => Close();

    private async void Window_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            ResetDragOverlay();
        }

        if (e.Key == Key.Escape)
        {
            if (_viewModel.IsSubPage)
            {
                e.Handled = true;
                await GoBackAsync();
            }

            return;
        }

        if (e.Key == Key.Delete &&
            Keyboard.Modifiers.HasFlag(ModifierKeys.Shift) &&
            _viewModel.IsHomePage &&
            _viewModel.OrbState == OrbVisualState.Unlocked)
        {
            e.Handled = true;
            await DeleteTargetAsync(permanent: true, askConfirmation: true);
        }
    }

    // ------------------------------------------------------------------ navigation

    private async Task NavigateAsync(AppPage page, bool animate = true)
    {
        if (_navigating)
        {
            return;
        }

        if (page == AppPage.Inspector && _viewModel.SelectedLock is null)
        {
            page = AppPage.Results;
        }

        if (page == AppPage.Results && !_viewModel.HasLocks)
        {
            page = AppPage.Home;
        }

        if (_viewModel.CurrentPage == page)
        {
            UpdateChrome();
            return;
        }

        FrameworkElement oldPage = _pages[_viewModel.CurrentPage];
        FrameworkElement newPage = _pages[page];

        _navigating = true;

        try
        {
            if (!animate)
            {
                oldPage.Visibility = Visibility.Collapsed;
                ResetVisual(oldPage);
                newPage.Visibility = Visibility.Visible;
                ResetVisual(newPage);
            }
            else
            {
                bool forward = (int)page > (int)_viewModel.CurrentPage;
                double direction = forward ? 1 : -1;

                AnimateParticles(direction);

                newPage.Visibility = Visibility.Visible;
                newPage.BeginAnimation(UIElement.OpacityProperty, null);
                newPage.Opacity = 0;

                var nextTransform = new TranslateTransform(direction * 24, 0);
                newPage.RenderTransform = nextTransform;

                var oldTransform = new TranslateTransform(0, 0);
                oldPage.RenderTransform = oldTransform;

                AnimateDouble(oldPage, UIElement.OpacityProperty, 1, 0, 150);
                AnimateDouble(oldTransform, TranslateTransform.XProperty, 0, -direction * 16, 150);
                AnimateDouble(newPage, UIElement.OpacityProperty, 0, 1, 200);
                AnimateDouble(nextTransform, TranslateTransform.XProperty, direction * 24, 0, 210);

                await Task.Delay(215);

                oldPage.Visibility = Visibility.Collapsed;
                ResetVisual(oldPage);
                ResetVisual(newPage);
            }

            _viewModel.CurrentPage = page;
            UpdateChrome();
        }
        finally
        {
            _navigating = false;
        }
    }

    private static void ResetVisual(FrameworkElement element)
    {
        element.BeginAnimation(UIElement.OpacityProperty, null);
        element.Opacity = 1;
        element.RenderTransform = Transform.Identity;
    }

    private static void AnimateDouble(
        IAnimatable target,
        DependencyProperty property,
        double from,
        double to,
        int durationMs)
    {
        var animation = new DoubleAnimation(from, to, TimeSpan.FromMilliseconds(durationMs))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut },
            FillBehavior = FillBehavior.HoldEnd
        };

        target.BeginAnimation(property, animation);
    }

    /// <summary>
    /// Converts the declared particle ellipses into a single tiled DrawingBrush.
    /// A repeating vector brush is cheaper than dozens of live elements and
    /// wraps seamlessly at the tile period.
    /// </summary>
    private void BuildParticleBrush()
    {
        if (ParticleLayer is null)
        {
            return;
        }

        var group = new DrawingGroup();
        var particles = new List<System.Windows.Shapes.Ellipse>();

        foreach (UIElement child in ParticleLayer.Children)
        {
            if (child is System.Windows.Shapes.Ellipse particle)
            {
                particles.Add(particle);
            }
        }

        foreach (System.Windows.Shapes.Ellipse particle in particles)
        {
            if (particle.Fill is not SolidColorBrush fill)
            {
                continue;
            }

            double left = Canvas.GetLeft(particle);
            double top = Canvas.GetTop(particle);

            if (double.IsNaN(left) || double.IsNaN(top))
            {
                continue;
            }

            double radiusX = particle.Width / 2d;
            double radiusY = particle.Height / 2d;
            Color color = fill.Color;
            byte alpha = (byte)Math.Round(color.A * particle.Opacity);

            var brush = new SolidColorBrush(Color.FromArgb(alpha, color.R, color.G, color.B));
            brush.Freeze();

            var geometry = new EllipseGeometry(
                new Point(left + radiusX, top + radiusY),
                radiusX,
                radiusY);
            geometry.Freeze();

            var drawing = new GeometryDrawing(brush, null, geometry);
            drawing.Freeze();
            group.Children.Add(drawing);
        }

        ParticleLayer.Children.Clear();

        var tile = new DrawingBrush(group)
        {
            TileMode = TileMode.Tile,
            Viewbox = new Rect(0, 0, ParticlePeriod, 900),
            ViewboxUnits = BrushMappingMode.Absolute,
            Viewport = new Rect(0, 0, ParticlePeriod, 900),
            ViewportUnits = BrushMappingMode.Absolute,
            Stretch = Stretch.Fill
        };

        tile.Freeze();
        ParticleLayer.Background = tile;
    }

    /// <summary>
    /// Continuous, seamless particle drift in the last navigation direction.
    /// The duplicated wraps make the modulo reset invisible.
    /// </summary>
    private void StartParticleFlow(double fromPhase, double direction)
    {
        if (ParticleFlow is null)
        {
            return;
        }

        var flow = new DoubleAnimation
        {
            From = fromPhase,
            To = fromPhase + direction * ParticlePeriod,
            Duration = TimeSpan.FromSeconds(ParticleFlowSeconds),
            RepeatBehavior = RepeatBehavior.Forever
        };

        ParticleFlow.BeginAnimation(TranslateTransform.XProperty, flow, HandoffBehavior.SnapshotAndReplace);
    }

    /// <summary>
    /// Strong directional whoosh on page changes. The whoosh offset is folded
    /// into the looping flow so the particles keep moving in that direction
    /// instead of bouncing back.
    /// </summary>
    private void AnimateParticles(double direction)
    {
        if (ParticleSlide is null || ParticleFlow is null)
        {
            return;
        }

        double carry = ParticleSlide.X;
        double phase = ParticleFlow.X + carry;

        if (double.IsNaN(phase))
        {
            phase = 0;
        }

        phase %= ParticlePeriod;

        if (phase > ParticlePeriod / 2d)
        {
            phase -= ParticlePeriod;
        }
        else if (phase < -ParticlePeriod / 2d)
        {
            phase += ParticlePeriod;
        }

        ParticleSlide.BeginAnimation(TranslateTransform.XProperty, null);
        ParticleSlide.X = 0;

        StartParticleFlow(phase, direction);

        var slide = new DoubleAnimation(
            direction * 98,
            TimeSpan.FromMilliseconds(260))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut },
            FillBehavior = FillBehavior.HoldEnd
        };

        ParticleSlide.BeginAnimation(TranslateTransform.XProperty, slide, HandoffBehavior.SnapshotAndReplace);
    }

    private void UpdateChrome()
    {
        bool showBack = _viewModel.IsResultsPage || _viewModel.IsInspectorPage || _viewModel.IsSettingsPage;

        if (showBack && BackButton.Visibility != Visibility.Visible)
        {
            BackButton.Visibility = Visibility.Visible;
            BackButton.BeginAnimation(
                UIElement.OpacityProperty,
                new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(170))
                {
                    EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
                });
        }
        else if (!showBack)
        {
            BackButton.BeginAnimation(UIElement.OpacityProperty, null);
            BackButton.Opacity = 1;
            BackButton.Visibility = Visibility.Collapsed;
        }

        BackButton.Visibility = Visibility.Collapsed;
        GearButton.Visibility = Visibility.Visible;
        GearButton.Foreground = _viewModel.IsSettingsPage
            ? (Brush)FindResource("AccentBlueBrush")
            : (Brush)FindResource("TextSecondaryBrush");
        AnimateGear(_viewModel.IsSettingsPage ? 45 : 0);
        UpdateDropOverlayText();
        UpdateAdminDragTimer();
        UpdateUserModeBanner();
        UpdatePrimaryDock();
    }

    private void UpdateAdminDragTimer()
    {
        if (ProcessInspector.IsAdministrator && IsDropEnabledPage() && WindowState != WindowState.Minimized)
        {
            if (!_adminDragTimer.IsEnabled)
            {
                _adminDragTimer.Start();
            }
        }
        else
        {
            ResetDragOverlay();
            _adminDragTimer.Stop();
        }
    }

    // ------------------------------------------------------------------ standard-user banner

    private void StartUserModeBannerTimer()
    {
        if (ProcessInspector.IsAdministrator || _userModeBannerDismissed)
        {
            return;
        }

        _userModeBannerTimer ??= new DispatcherTimer(DispatcherPriority.Background);
        _userModeBannerTimer.Interval = TimeSpan.FromSeconds(5);
        _userModeBannerTimer.Tick -= UserModeBannerTimer_Tick;
        _userModeBannerTimer.Tick += UserModeBannerTimer_Tick;
        _userModeBannerTimer.Start();
    }

    private void UserModeBannerTimer_Tick(object? sender, EventArgs e)
    {
        _userModeBannerTimer?.Stop();
        _userModeBannerReady = true;
        UpdateUserModeBanner();
    }

    private void UpdateUserModeBanner()
    {
        if (!_userModeBannerReady || _userModeBannerDismissed || ProcessInspector.IsAdministrator)
        {
            HideUserModeBanner();
            return;
        }

        // Settings and Updates are the two pages that stay clear of the notice.
        if (_viewModel.IsSettingsPage || _viewModel.CurrentPage == AppPage.Updates)
        {
            HideUserModeBanner();
            return;
        }

        ShowUserModeBanner();
    }

    private void ShowUserModeBanner()
    {
        if (_userModeBannerShown)
        {
            return;
        }

        _userModeBannerShown = true;
        UserModeBanner.Visibility = Visibility.Visible;

        UserModeBannerSlide.BeginAnimation(
            TranslateTransform.YProperty,
            new DoubleAnimation(-64, 0, TimeSpan.FromMilliseconds(320))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
            });

        UserModeBanner.BeginAnimation(
            UIElement.OpacityProperty,
            new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(220))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
            });
    }

    private void HideUserModeBanner()
    {
        if (!_userModeBannerShown)
        {
            if (UserModeBanner.Visibility != Visibility.Collapsed)
            {
                UserModeBanner.Visibility = Visibility.Collapsed;
            }

            return;
        }

        _userModeBannerShown = false;

        UserModeBannerSlide.BeginAnimation(
            TranslateTransform.YProperty,
            new DoubleAnimation(UserModeBannerSlide.Y, -64, TimeSpan.FromMilliseconds(110))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseIn }
            });

        var fade = new DoubleAnimation(UserModeBanner.Opacity, 0, TimeSpan.FromMilliseconds(100));
        fade.Completed += (_, _) =>
        {
            if (!_userModeBannerShown)
            {
                UserModeBanner.Visibility = Visibility.Collapsed;
            }
        };

        UserModeBanner.BeginAnimation(UIElement.OpacityProperty, fade);
    }

    private void UserModeBannerDismiss_Click(object sender, RoutedEventArgs e)
    {
        _userModeBannerDismissed = true;
        _userModeBannerTimer?.Stop();
        HideUserModeBanner();
    }

    private void UpdateDropOverlayText()
    {
        if (_viewModel.CurrentPage == AppPage.CoreFixLib)
        {
            DropOverlayHeadline.Text = "Drop to analyze binaries & runtimes";
            DropOverlaySubtitle.Text = ".exe, .dll, or application folder";
        }
        else if (_viewModel.IsSettingsPage || _viewModel.CurrentPage == AppPage.Updates)
        {
            DropOverlayHeadline.Text = "Drop .exe to diagnose or file to unlock";
            DropOverlaySubtitle.Text = "Automatically routes to CoreFixLib or DeleteFix";
        }
        else
        {
            DropOverlayHeadline.Text = "Drop to inspect locks";
            DropOverlaySubtitle.Text = "File or folder";
        }
    }

    private async void BackButton_Click(object sender, RoutedEventArgs e) => await GoBackAsync();

    private async Task GoBackAsync()
    {
        if (_viewModel.IsInspectorPage)
        {
            await NavigateAsync(_viewModel.HasLocks ? AppPage.Results : AppPage.Home);
            return;
        }

        if (_viewModel.IsSubPage)
        {
            await NavigateAsync(AppPage.Home);
        }
    }

    private async void Gear_Click(object sender, RoutedEventArgs e)
    {
        if (_viewModel.IsSettingsPage)
        {
            await NavigateAsync(_previousPrimaryPage);
            return;
        }

        _previousPrimaryPage = _viewModel.CurrentPage switch
        {
            AppPage.Results or AppPage.Inspector or AppPage.Home => AppPage.Home,
            AppPage.Updates => AppPage.Updates,
            _ => AppPage.CoreFixLib
        };
        await NavigateAsync(AppPage.Settings);
    }

    private void AnimateGear(double angle)
    {
        var animation = new DoubleAnimation(angle, TimeSpan.FromMilliseconds(180))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };
        GearRotate.BeginAnimation(RotateTransform.AngleProperty, animation);
    }

    private void StartCoreRadar()
    {
        _coreRadarOuter?.Begin(this, true);
        _coreRadarInner?.Begin(this, true);
        _coreRadarHalo?.Begin(this, true);
    }

    // ------------------------------------------------------------------ target selection

    private async void BrowseFile_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select a file to inspect",
            CheckFileExists = true,
            Multiselect = false,
            Filter = "All files (*.*)|*.*"
        };

        if (dialog.ShowDialog(this) == true)
        {
            await ScanPathAsync(dialog.FileName);
        }
    }

    private async void BrowseFolder_Click(object sender, RoutedEventArgs e)
    {
        using var dialog = new System.Windows.Forms.FolderBrowserDialog
        {
            Description = "Select a folder to inspect",
            UseDescriptionForTitle = true,
            ShowNewFolderButton = false,
            SelectedPath = Directory.Exists(_viewModel.TargetPath) ? _viewModel.TargetPath : string.Empty
        };

        if (dialog.ShowDialog() == System.Windows.Forms.DialogResult.OK)
        {
            await ScanPathAsync(dialog.SelectedPath);
        }
    }

    private IntPtr WindowMessageHook(IntPtr hwnd, int message, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if ((uint)message == NativeMethods.WM_NCHITTEST || (uint)message == NativeMethods.WM_SETCURSOR)
        {
            if (ProcessInspector.IsAdministrator && IsDropEnabledPage())
            {
                _adminDragTimer.Start();
            }
        }

        if ((uint)message != NativeMethods.WM_DROPFILES)
        {
            return IntPtr.Zero;
        }

        try
        {
            if (!IsDropEnabledPage())
            {
                handled = true;
                return IntPtr.Zero;
            }
            uint count = NativeMethods.DragQueryFileW(wParam, 0xFFFFFFFF, null!, 0);
            if (count > 0)
            {
                var buffer = new StringBuilder(32768);
                NativeMethods.DragQueryFileW(wParam, 0, buffer, buffer.Capacity);
                _adminDropCompleted = true;
                ResetDragOverlay();
                RouteDroppedPathAsync(buffer.ToString());
            }
        }
        finally
        {
            NativeMethods.DragFinish(wParam);
            handled = true;
        }
        return IntPtr.Zero;
    }

    private bool IsDropEnabledPage() => _viewModel.CurrentPage is AppPage.Home or AppPage.CoreFixLib;

    private void AdminDragTimer_Tick(object? sender, EventArgs e)
    {
        if (!ProcessInspector.IsAdministrator || !IsDropEnabledPage() || WindowState == WindowState.Minimized)
        {
            ResetDragOverlay();
            return;
        }

        bool leftDown = (NativeMethods.GetAsyncKeyState(NativeMethods.VK_LBUTTON) & 0x8000) != 0;

        if (!leftDown)
        {
            _adminDropCompleted = false;
            ResetDragOverlay();
            return;
        }

        if (_adminDropCompleted)
        {
            DropOverlay.Visibility = Visibility.Collapsed;
            return;
        }

        IntPtr hwnd = new WindowInteropHelper(this).Handle;

        if (!NativeMethods.GetCursorPos(out NativeMethods.POINT point) ||
            !NativeMethods.GetWindowRect(hwnd, out NativeMethods.RECT rect))
        {
            ResetDragOverlay();
            return;
        }

        // The press must have started outside this window. Otherwise it is a
        // normal click or an in-app drag and the overlay has to stay hidden.
        if (Volatile.Read(ref _hasLeftDownPoint) != 0)
        {
            NativeMethods.POINT down = _leftDownPoint;
            bool pressedInside = down.X >= rect.Left && down.X < rect.Right &&
                                 down.Y >= rect.Top && down.Y < rect.Bottom;

            if (pressedInside)
            {
                ResetDragOverlay();
                return;
            }
        }
        else if (NativeMethods.GetForegroundWindow() == hwnd)
        {
            // The hook did not see the press; an active window means the press
            // happened inside the app, so this is not an external file drag.
            ResetDragOverlay();
            return;
        }

        // Only cover the page area; the title bar and dock keep their normal look.
        Point pageTopLeft = PageHost.PointToScreen(new Point(0, 0));

        if (point.X < pageTopLeft.X || point.X >= pageTopLeft.X + PageHost.ActualWidth ||
            point.Y < pageTopLeft.Y || point.Y >= pageTopLeft.Y + PageHost.ActualHeight)
        {
            ResetDragOverlay();
            return;
        }

        UpdateDropOverlayText();
        DropOverlay.Visibility = Visibility.Visible;
    }

    private async void RouteDroppedPathAsync(string path)
    {
        if (!PathExists(path)) return;
        if (_viewModel.IsSettingsPage || _viewModel.CurrentPage == AppPage.Updates)
        {
            string extension = Path.GetExtension(path);
            if (extension.Equals(".exe", StringComparison.OrdinalIgnoreCase) || extension.Equals(".dll", StringComparison.OrdinalIgnoreCase))
            {
                await NavigateAsync(AppPage.CoreFixLib);
                await AuditCoreAsync(path);
            }
            else
            {
                await NavigateAsync(AppPage.Home);
                await ScanPathAsync(path);
            }
        }
        else if (_viewModel.CurrentPage == AppPage.CoreFixLib)
        {
            await AuditCoreAsync(path);
        }
        else
        {
            await ScanPathAsync(path);
        }
    }

    // ------------------------------------------------------------------ drag and drop

    private void Window_DragEnter(object sender, DragEventArgs e) => UpdateDragState(e);

    private void Window_DragOver(object sender, DragEventArgs e) => UpdateDragState(e);

    private void Window_DragLeave(object sender, DragEventArgs e)
    {
        Point position = e.GetPosition(this);
        bool outside = position.X < 0 || position.Y < 0 ||
                       position.X > ActualWidth || position.Y > ActualHeight;

        if (outside)
        {
            ResetDragOverlay();
        }
    }

    private void Window_MouseLeave(object sender, MouseEventArgs e) => ResetDragOverlay();

    private void Window_Deactivated(object? sender, EventArgs e) => ResetDragOverlay();

    private void Window_StateChanged(object? sender, EventArgs e)
    {
        UpdateAdminDragTimer();

        if (WindowState == WindowState.Minimized)
        {
            ResetDragOverlay();
        }
    }

    private void ResetDragOverlay()
    {
        DropOverlay.Visibility = Visibility.Collapsed;
    }

    private async void Window_Drop(object sender, DragEventArgs e)
    {
        ResetDragOverlay();

        if (!IsDropEnabledPage())
        {
            e.Effects = DragDropEffects.None;
            e.Handled = true;
            return;
        }

        if (!e.Data.GetDataPresent(DataFormats.FileDrop))
        {
            return;
        }

        if (e.Data.GetData(DataFormats.FileDrop) is not string[] dropped || dropped.Length == 0)
        {
            return;
        }

        if (dropped.Length > 1)
        {
            ShowToast("Multiple items were dropped; inspecting the first one.", StatusKind.Warning);
        }

        if (_viewModel.CurrentPage == AppPage.CoreFixLib)
        {
            await AuditCoreAsync(dropped[0]);
        }
        else
        {
            await ScanPathAsync(dropped[0]);
        }
    }

    private void UpdateDragState(DragEventArgs e)
    {
        if (!IsDropEnabledPage())
        {
            e.Effects = DragDropEffects.None;
            ResetDragOverlay();
            e.Handled = true;
            return;
        }

        if (e.Data.GetDataPresent(DataFormats.FileDrop))
        {
            e.Effects = DragDropEffects.Copy;
            DropOverlay.Visibility = Visibility.Visible;
        }
        else
        {
            e.Effects = DragDropEffects.None;
            DropOverlay.Visibility = Visibility.Collapsed;
        }

        e.Handled = true;
    }

    // ------------------------------------------------------------------ scanning

    private async Task ScanPathAsync(string path)
    {
        if (_viewModel.IsBusy)
        {
            return;
        }

        string target = (path ?? string.Empty).Trim().Trim('"');

        if (!PathExists(target))
        {
            ShowToast("The path does not exist: " + target, StatusKind.Error);
            return;
        }

        _scanCts?.Dispose();
        _scanCts = new CancellationTokenSource();
        CancellationToken token = _scanCts.Token;

        _viewModel.SetTarget(target);
        _viewModel.SelectedLock = null;
        _viewModel.LastResult = null;
        _viewModel.ClearLocks();
        _viewModel.ScanMetaText = string.Empty;
        _viewModel.IsBusy = true;
        _viewModel.IsScanning = true;
        _viewModel.StatusText = "Starting lock analysis...";

        await NavigateAsync(AppPage.Home);
        ApplyOrbState(OrbVisualState.Scanning, "Scanning for locks...", "Starting lock analysis...");

        try
        {
            var progress = new Progress<string>(message =>
            {
                _viewModel.StatusText = message;

                if (_viewModel.OrbState == OrbVisualState.Scanning)
                {
                    _viewModel.OrbSubtitle = message;
                }
            });

            ScanResult result = await _detector.ScanPathAsync(target, progress, token);

            if (token.IsCancellationRequested)
            {
                return;
            }

            _viewModel.LastResult = result;
            _viewModel.SetLocks(result.Processes);
            _viewModel.ScanMetaText = BuildScanMeta(result);

            if (result.HasLocks)
            {
                string noun = result.Processes.Count == 1 ? "process" : "processes";
                ApplyOrbState(
                    OrbVisualState.Locked,
                    $"{result.Processes.Count} {noun} locking this target",
                    "Choose a process to inspect, or unlock everything at once.");

                _viewModel.StatusText = $"{result.Processes.Count} lock owner(s) found.";
                await NavigateAsync(AppPage.Results);
            }
            else if (result.ProbeLocked)
            {
                ApplyOrbState(
                    OrbVisualState.Warning,
                    "A lock exists, but its owner is hidden",
                    "Restart as Administrator for kernel visibility, or schedule a reboot delete.");

                _viewModel.StatusText = "Sharing violation detected without a named owner.";
                ShowToast(_viewModel.StatusText, StatusKind.Warning);

                if (_viewModel.IsSubPage)
                {
                    await NavigateAsync(AppPage.Home);
                }
            }
            else
            {
                ApplyOrbState(
                    OrbVisualState.Unlocked,
                    "No active locks found",
                    "This target is free. You can delete it right now.");

                _viewModel.StatusText = "No locks found — the target is free.";
                ShowToast(_viewModel.StatusText, StatusKind.Success);

                if (_viewModel.IsSubPage)
                {
                    await NavigateAsync(AppPage.Home);
                }
            }
        }
        catch (OperationCanceledException)
        {
            _viewModel.StatusText = "Scan cancelled.";
            ApplyOrbState(OrbVisualState.Idle, "Scan cancelled", "Drop a file or folder to try again.");
        }
        catch (Exception ex)
        {
            _viewModel.StatusText = "Scan failed: " + ex.Message;
            ApplyOrbState(OrbVisualState.Warning, "Scan failed", ex.Message);
            ShowToast("Scan failed: " + ex.Message, StatusKind.Error);
        }
        finally
        {
            _viewModel.IsScanning = false;
            _viewModel.IsBusy = false;
        }
    }

    private static string BuildScanMeta(ScanResult result)
    {
        var parts = new List<string>
        {
            result.TargetIsDirectory ? $"{result.FilesScanned} files" : "1 file",
            $"{result.Duration.TotalSeconds:0.0}s"
        };

        if (result.DeepScanPerformed)
        {
            parts.Add("NT handles");
        }

        if (result.ModuleScanPerformed)
        {
            parts.Add("modules");
        }

        if (result.CwdScanPerformed)
        {
            parts.Add("CWD");
        }

        if (result.ServiceScanPerformed)
        {
            parts.Add("services");
        }

        return string.Join(" · ", parts);
    }

    // ------------------------------------------------------------------ orb

    private void ApplyOrbState(OrbVisualState state, string title, string subtitle)
    {
        _viewModel.OrbState = state;
        _viewModel.OrbTitle = title;
        _viewModel.OrbSubtitle = subtitle;

        StopOrbAnimations();

        Brush accent = state switch
        {
            OrbVisualState.Locked => (Brush)FindResource("AccentAmberBrush"),
            OrbVisualState.Unlocked => (Brush)FindResource("AccentEmeraldBrush"),
            OrbVisualState.Warning => (Brush)FindResource("AccentRoseBrush"),
            _ => (Brush)FindResource("AccentBlueBrush")
        };

        Color accentColor = accent is SolidColorBrush solid ? solid.Color : Colors.DodgerBlue;

        OrbRingOuter.Stroke = accent;
        OrbRingInner.Stroke = accent;
        OrbSweep.Stroke = accent;
        OrbHalo.Fill = CreateHalo(accentColor);
        OrbHalo.Opacity = state == OrbVisualState.Scanning ? 0.26 : 0.15;

        OrbIconLock.Visibility = state is OrbVisualState.Idle or OrbVisualState.Locked
            ? Visibility.Visible
            : Visibility.Collapsed;
        OrbIconCheck.Visibility = state == OrbVisualState.Unlocked ? Visibility.Visible : Visibility.Collapsed;
        OrbIconSearch.Visibility = state == OrbVisualState.Scanning ? Visibility.Visible : Visibility.Collapsed;
        OrbIconWarn.Visibility = state == OrbVisualState.Warning ? Visibility.Visible : Visibility.Collapsed;

        OrbIconLock.Fill = accent;
        OrbIconSearch.Stroke = accent;
        OrbIconWarn.Stroke = accent;

        bool canViewLocks = state == OrbVisualState.Locked && _viewModel.HasLocks;
        OrbViewLocksButton.Visibility = canViewLocks ? Visibility.Visible : Visibility.Collapsed;

        bool canDelete = state == OrbVisualState.Unlocked &&
                         _viewModel.HasTarget &&
                         PathExists(_viewModel.TargetPath);

        OrbDeleteButton.Visibility = canDelete ? Visibility.Visible : Visibility.Collapsed;
        OrbDeletePermButton.Visibility = canDelete ? Visibility.Visible : Visibility.Collapsed;

        if (state == OrbVisualState.Scanning)
        {
            OrbSweep.Visibility = Visibility.Visible;
            StartStoryboard(_orbScanPulse);
            StartStoryboard(_orbSweep);
        }
        else
        {
            OrbSweep.Visibility = Visibility.Collapsed;
            StartStoryboard(_orbCalmPulse);
            StartStoryboard(_orbBreathe);
        }
    }

    private void StopOrbAnimations()
    {
        _orbCalmPulse?.Stop(this);
        _orbScanPulse?.Stop(this);
        _orbSweep?.Stop(this);
        _orbBreathe?.Stop(this);
    }

    private void StartStoryboard(Storyboard? storyboard)
    {
        storyboard?.Begin(this, true);
    }

    private static RadialGradientBrush CreateHalo(Color color)
    {
        var brush = new RadialGradientBrush();
        brush.GradientStops.Add(new GradientStop(color, 0));
        brush.GradientStops.Add(new GradientStop(Color.FromArgb(0x66, color.R, color.G, color.B), 0.5));
        brush.GradientStops.Add(new GradientStop(Color.FromArgb(0x00, color.R, color.G, color.B), 1));
        brush.Freeze();
        return brush;
    }

    private async void OrbViewLocks_Click(object sender, RoutedEventArgs e)
        => await NavigateAsync(AppPage.Results);

    // ------------------------------------------------------------------ results actions

    private async void Rescan_Click(object sender, RoutedEventArgs e)
    {
        if (!_viewModel.IsBusy && PathExists(_viewModel.TargetPath))
        {
            await ScanPathAsync(_viewModel.TargetPath);
        }
    }

    private async void LockCard_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: LockedProcessInfo info })
        {
            _viewModel.SelectedLock = info;
            await NavigateAsync(AppPage.Inspector);
        }
    }

    private async void UnlockAll_Click(object sender, RoutedEventArgs e)
    {
        if (_viewModel.IsBusy)
        {
            return;
        }

        string path = _viewModel.TargetPath;

        if (!PathExists(path))
        {
            ShowToast("Choose an existing file or folder first.", StatusKind.Warning);
            return;
        }

        List<LockedProcessInfo> locks = _viewModel.Locks.ToList();

        if (locks.Count == 0)
        {
            await DeleteTargetAsync(permanent: false, askConfirmation: !_settings.SendToRecycleBin);
            return;
        }

        _viewModel.IsBusy = true;
        bool removed = false;

        try
        {
            List<LockedProcessInfo> closable = locks.Where(info => info.CanCloseHandle).ToList();

            if (closable.Count > 0)
            {
                foreach (LockedProcessInfo info in closable)
                {
                    _viewModel.StatusText = $"Closing file handles inside {info.DisplayName}...";
                    OperationOutcome closeOutcome = await _handleCloser.CloseSpecificHandlesAsync(info);
                    _viewModel.StatusText = closeOutcome.Message;
                }

                await Task.Delay(220);
            }

            OperationOutcome deleteOutcome = await DeleteWithSettingsAsync(path);

            if (deleteOutcome.Success)
            {
                removed = true;
                HandleTargetRemoved(deleteOutcome.Message);
                return;
            }

            LockedProcessInfo? serviceOwner = locks.FirstOrDefault(info => info.CanStopService);
            ServiceInfo? service = serviceOwner?.SingleStoppableService;

            if (serviceOwner is not null && service is not null)
            {
                var serviceConfirm = new ConfirmDialog(
                    "The target is still locked",
                    $"Stop \"{service.Label}\" hosted by {serviceOwner.DisplayName} (PID {serviceOwner.ProcessId}) " +
                    "and retry the deletion? Dependent applications may stop working until the service is restarted.",
                    "Stop service & retry",
                    danger: true,
                    detail: service.Name)
                {
                    Owner = this
                };

                if (serviceConfirm.ShowDialog() == true)
                {
                    _viewModel.StatusText = $"Stopping {service.Name}...";
                    OperationOutcome stopOutcome = await _handleCloser.StopServiceAsync(serviceOwner, service);
                    _viewModel.StatusText = stopOutcome.Message;
                    ShowToast(stopOutcome.Message, stopOutcome.Success ? StatusKind.Success : StatusKind.Error);

                    await Task.Delay(350);
                    deleteOutcome = await DeleteWithSettingsAsync(path);

                    if (deleteOutcome.Success)
                    {
                        removed = true;
                        HandleTargetRemoved(deleteOutcome.Message);
                        return;
                    }
                }
            }

            List<LockedProcessInfo> killable = locks.Where(info => info.CanKill).ToList();

            if (killable.Count > 0)
            {
                bool approved = true;

                if (_settings.ConfirmBeforeKill)
                {
                    string detail = string.Join(
                        Environment.NewLine,
                        killable.Take(10).Select(info => $"{info.DisplayName} (PID {info.ProcessId})"));

                    if (killable.Count > 10)
                    {
                        detail += $"{Environment.NewLine}… and {killable.Count - 10} more.";
                    }

                    var killConfirm = new ConfirmDialog(
                        "Processes must be terminated",
                        $"{killable.Count} locking process(es) will be terminated before the target is deleted. " +
                        "Unsaved work in these applications will be lost. Critical system processes are skipped automatically.",
                        $"Kill {killable.Count} process(es) & retry",
                        danger: true,
                        detail: detail)
                    {
                        Owner = this
                    };

                    approved = killConfirm.ShowDialog() == true;
                }

                if (approved)
                {
                    _viewModel.StatusText = "Terminating locking processes...";
                    OperationOutcome killOutcome = await _handleCloser.TerminateAllProcessesAsync(killable);
                    _viewModel.StatusText = killOutcome.Message;
                    ShowToast(killOutcome.Message, killOutcome.Success ? StatusKind.Success : StatusKind.Error);

                    await Task.Delay(350);
                    deleteOutcome = await DeleteWithSettingsAsync(path);

                    if (deleteOutcome.Success)
                    {
                        removed = true;
                        HandleTargetRemoved(deleteOutcome.Message);
                        return;
                    }
                }
            }

            _viewModel.StatusText = deleteOutcome.Message;
            ShowToast(deleteOutcome.Message, StatusKind.Error);

            var rebootConfirm = new ConfirmDialog(
                "Still locked after unlock",
                "The target is still held by the kernel or a protected component. " +
                "Schedule it for deletion during the next Windows reboot? This requires Administrator rights.",
                "Schedule reboot delete",
                danger: false,
                detail: path)
            {
                Owner = this
            };

            if (rebootConfirm.ShowDialog() == true)
            {
                OperationOutcome scheduled = await Task.Run(() => FileOperations.ScheduleDeleteOnReboot(path));
                ShowToast(scheduled.Message, scheduled.Success ? StatusKind.Success : StatusKind.Error);
            }
        }
        catch (Exception ex)
        {
            ShowToast("Unlock & delete failed: " + ex.Message, StatusKind.Error);
        }
        finally
        {
            _viewModel.IsBusy = false;

            if (!removed && PathExists(path))
            {
                await ScanPathAsync(path);
            }
        }
    }

    private async void ScheduleReboot_Click(object sender, RoutedEventArgs e)
    {
        string path = _viewModel.TargetPath;

        if (!PathExists(path))
        {
            ShowToast("Choose an existing file or folder first.", StatusKind.Warning);
            return;
        }

        var confirm = new ConfirmDialog(
            "Delete on next reboot",
            "Windows will delete the target during the next boot using MoveFileEx(MOVEFILE_DELAY_UNTIL_REBOOT). " +
            "This is the recommended option for files locked by drivers or the kernel.",
            "Schedule deletion",
            danger: true,
            detail: path)
        {
            Owner = this
        };

        if (confirm.ShowDialog() != true)
        {
            return;
        }

        _viewModel.IsBusy = true;

        try
        {
            _viewModel.StatusText = "Scheduling deletion on the next reboot...";
            OperationOutcome outcome = await Task.Run(() => FileOperations.ScheduleDeleteOnReboot(path));
            ShowToast(outcome.Message, outcome.Success ? StatusKind.Success : StatusKind.Error);
        }
        finally
        {
            _viewModel.IsBusy = false;
        }
    }

    // ------------------------------------------------------------------ page 1 delete

    private async void HomeDeleteNow_Click(object sender, RoutedEventArgs e)
        => await DeleteTargetAsync(permanent: false, askConfirmation: !_settings.SendToRecycleBin);

    private async void HomeDeletePermanent_Click(object sender, RoutedEventArgs e)
        => await DeleteTargetAsync(permanent: true, askConfirmation: true);

    private async Task<bool> DeleteTargetAsync(bool permanent, bool askConfirmation)
    {
        string path = _viewModel.TargetPath;

        if (!PathExists(path))
        {
            ShowToast("The target no longer exists.", StatusKind.Warning);
            return false;
        }

        if (askConfirmation)
        {
            bool destructive = permanent || !_settings.SendToRecycleBin;

            var confirm = new ConfirmDialog(
                permanent ? "Permanently delete target" : "Delete target",
                permanent
                    ? "The target will be deleted permanently. This cannot be undone."
                    : _settings.SendToRecycleBin
                        ? "The target will be moved to the Recycle Bin."
                        : "Send to Recycle Bin is off, so the target will be deleted permanently.",
                destructive ? "Delete permanently" : "Move to Recycle Bin",
                danger: destructive,
                detail: path)
            {
                Owner = this
            };

            if (confirm.ShowDialog() != true)
            {
                return false;
            }
        }

        bool wasBusy = _viewModel.IsBusy;
        _viewModel.IsBusy = true;

        try
        {
            _viewModel.StatusText = permanent ? "Deleting the target permanently..." : "Deleting the target...";

            OperationOutcome outcome = permanent
                ? await FileOperations.ForceDeletePermanentAsync(path)
                : await DeleteWithSettingsAsync(path);

            if (!outcome.Success)
            {
                ShowToast(outcome.Message, StatusKind.Error);
                return false;
            }

            HandleTargetRemoved(outcome.Message);
            return true;
        }
        catch (Exception ex)
        {
            ShowToast("Delete failed: " + ex.Message, StatusKind.Error);
            return false;
        }
        finally
        {
            _viewModel.IsBusy = wasBusy;
        }
    }

    private Task<OperationOutcome> DeleteWithSettingsAsync(string path)
        => _settings.SendToRecycleBin
            ? FileOperations.MoveToRecycleBinAsync(path)
            : FileOperations.ForceDeletePermanentAsync(path);

    private void HandleTargetRemoved(string message)
    {
        _viewModel.ClearLocks();
        _viewModel.SelectedLock = null;
        _viewModel.LastResult = null;
        _viewModel.ClearTarget();
        _viewModel.StatusText = message;

        ApplyOrbState(
            OrbVisualState.Unlocked,
            "Target deleted",
            "Drop another file or folder to inspect its locks.");

        ShowToast(message, StatusKind.Success);
        _ = NavigateAsync(AppPage.Home);
    }

    // ------------------------------------------------------------------ inspector actions

    private void CopyPath_Click(object sender, RoutedEventArgs e)
    {
        string? path = _viewModel.SelectedLock?.ExecutablePath;

        if (string.IsNullOrWhiteSpace(path))
        {
            ShowToast("The executable path is unavailable for this process.", StatusKind.Warning);
            return;
        }

        try
        {
            Clipboard.SetText(path);
            ShowToast("Executable path copied.", StatusKind.Success);
        }
        catch (Exception ex)
        {
            ShowToast("Could not copy the path: " + ex.Message, StatusKind.Error);
        }
    }

    private async void CloseHandle_Click(object sender, RoutedEventArgs e)
    {
        LockedProcessInfo? selected = _viewModel.SelectedLock;

        if (selected is null)
        {
            return;
        }

        if (selected.IsProtected)
        {
            ShowToast("Closing handles of a critical system process is blocked.", StatusKind.Warning);
            return;
        }

        if (selected.SourceHandles.Count == 0)
        {
            string message = selected.LoadedModuleDetected
                ? "Only a Loaded Module (DLL/EXE) lock was detected. Memory-mapped modules cannot be closed with DuplicateHandle. " +
                  "Use Kill Process or Schedule Delete on Reboot instead."
                : selected.CwdDetected
                    ? "Only a Working Directory (CWD) lock was detected. A process working directory cannot be closed as a handle. " +
                      "Close the process or change its working directory."
                    : "No NT file handle was captured for this process. Rescan the target and make sure the deep scan completes.";

            ShowInformation("No closable file handle", message);
            return;
        }

        var confirm = new ConfirmDialog(
            "Close file handles without killing",
            $"Close {selected.SourceHandles.Count} captured file handle(s) inside {selected.DisplayName} " +
            $"(PID {selected.ProcessId})? The process keeps running, but it may crash or lose data if it is actively using the file.",
            "Close handles",
            danger: false,
            detail: string.Join(Environment.NewLine, selected.LockedFiles.Take(8)))
        {
            Owner = this
        };

        if (confirm.ShowDialog() != true)
        {
            return;
        }

        await RunInspectorActionAsync(
            "Closing captured file handles...",
            () => _handleCloser.CloseSpecificHandlesAsync(selected));
    }

    private async void StopService_Click(object sender, RoutedEventArgs e)
    {
        LockedProcessInfo? selected = _viewModel.SelectedLock;
        ServiceInfo? service = selected?.SingleStoppableService;

        if (selected is null || service is null)
        {
            ShowToast("No single stoppable service is attributed to this process.", StatusKind.Warning);
            return;
        }

        if (selected.IsCriticalSystemProcess)
        {
            ShowToast("Service actions on a critical OS process host are blocked.", StatusKind.Warning);
            return;
        }

        var confirm = new ConfirmDialog(
            "Stop Windows service",
            $"Stop \"{service.Label}\" hosted by {selected.DisplayName} (PID {selected.ProcessId})? " +
            "The Service Control Manager will send SERVICE_CONTROL_STOP. Dependent services and applications may stop working until it is started again.",
            "Stop service",
            danger: true,
            detail: service.Name)
        {
            Owner = this
        };

        if (confirm.ShowDialog() != true)
        {
            return;
        }

        await RunInspectorActionAsync(
            $"Stopping Windows service {service.Name}...",
            () => _handleCloser.StopServiceAsync(selected, service));
    }

    private async void KillProcess_Click(object sender, RoutedEventArgs e)
    {
        LockedProcessInfo? selected = _viewModel.SelectedLock;

        if (selected is null)
        {
            return;
        }

        if (selected.IsProtected)
        {
            ShowToast("Terminating a critical process is blocked to prevent a BSOD.", StatusKind.Warning);
            return;
        }

        if (_settings.ConfirmBeforeKill)
        {
            var confirm = new ConfirmDialog(
                "Terminate locking process",
                $"{selected.DisplayName} (PID {selected.ProcessId}) will be terminated. " +
                "Any unsaved work in that application will be lost.",
                "Kill process",
                danger: true,
                detail: selected.WindowTitle)
            {
                Owner = this
            };

            if (confirm.ShowDialog() != true)
            {
                return;
            }
        }

        await RunInspectorActionAsync(
            $"Terminating {selected.DisplayName}...",
            () => _handleCloser.TerminateProcessAsync(selected));
    }

    private void OpenLocation_Click(object sender, RoutedEventArgs e)
    {
        string? path = _viewModel.SelectedLock?.ExecutablePath;

        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            ShowToast("The executable path is unavailable for this process.", StatusKind.Warning);
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"")
            {
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            ShowToast("Could not open the file location: " + ex.Message, StatusKind.Error);
        }
    }

    private async Task RunInspectorActionAsync(string busyText, Func<Task<OperationOutcome>> operation)
    {
        if (_viewModel.IsBusy)
        {
            return;
        }

        string path = _viewModel.TargetPath;
        _viewModel.IsBusy = true;
        _viewModel.StatusText = busyText;

        OperationOutcome outcome;

        try
        {
            outcome = await operation();
        }
        catch (Exception ex)
        {
            _viewModel.IsBusy = false;
            ShowToast("Action failed: " + ex.Message, StatusKind.Error);
            return;
        }

        _viewModel.IsBusy = false;
        ShowToast(outcome.Message, outcome.Success ? StatusKind.Success : StatusKind.Error);

        if (outcome.Success && PathExists(path))
        {
            await Task.Delay(180);
            await ScanPathAsync(path);
        }
    }

    // ------------------------------------------------------------------ settings

    private void UpdatePrivilegeUi()
    {
        PrivilegeManager.EnsureDebugPrivilege();

        bool admin = ProcessInspector.IsAdministrator;
        bool debugEnabled = PrivilegeManager.DebugPrivilegeEnabled;

        _viewModel.IsAdmin = admin;
        _viewModel.PrivilegeText = admin
            ? (debugEnabled ? "Administrator · SeDebugPrivilege" : "Administrator")
            : "Standard User";

        _viewModel.PrivilegeDetailText = admin
            ? "Protected processes, services and reboot deletion are available."
            : "Restart to unlock protected processes and services.";

        AdminPillButton.Foreground = (Brush)FindResource(admin ? "EmeraldTextBrush" : "AmberTextBrush");
        AdminPillButton.Background = HexBrush(admin ? "#0F2A22" : "#2A2313");
        AdminPillButton.BorderBrush = HexBrush(admin ? "#1F5A47" : "#5C4A22");
        AdminPillButton.BorderThickness = new Thickness(1);
        AdminPillButton.ToolTip = admin
            ? "Running with Administrator rights. SeDebugPrivilege: " + PrivilegeManager.StatusText
            : "Standard user. Click to restart with Administrator rights.";

        PrivilegeDot.Fill = (Brush)FindResource(admin ? "AccentEmeraldBrush" : "AccentAmberBrush");
    }

    private void AdminPill_Click(object sender, RoutedEventArgs e)
    {
        if (_viewModel.IsAdmin)
        {
            ShowToast("Already running with Administrator rights.", StatusKind.Success);
            return;
        }

        Elevate();
    }

    private void Elevate_Click(object sender, RoutedEventArgs e) => Elevate();

    private void Elevate()
    {
        if (_viewModel.IsAdmin)
        {
            return;
        }

        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = AppInfo.ExecutablePath,
                UseShellExecute = true,
                Verb = "runas"
            };

            if (!string.IsNullOrWhiteSpace(_viewModel.TargetPath))
            {
                startInfo.Arguments = $"\"{_viewModel.TargetPath}\"";
            }

            Process.Start(startInfo);
            Application.Current.Shutdown();
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == NativeMethods.ERROR_CANCELLED)
        {
            ShowToast("Administrator elevation was cancelled.", StatusKind.Warning);
        }
        catch (Exception ex)
        {
            ShowToast("Could not restart as Administrator: " + ex.Message, StatusKind.Error);
        }
    }

    private async void CheckUpdates_Click(object sender, RoutedEventArgs e)
    {
        if (_viewModel.IsUpdateBusy)
        {
            return;
        }

        _viewModel.IsUpdateBusy = true;
        _viewModel.UpdateStatusText = "Checking GitHub for the latest release...";

        try
        {
            UpdateCheckResult result = await _updateService.CheckAsync();
            _viewModel.ApplyUpdateResult(result);

            ShowToast(
                result.Summary,
                result.UpdateAvailable ? StatusKind.Warning : StatusKind.Success);
        }
        catch (Exception ex)
        {
            _viewModel.UpdateStatusText = "Update check failed: " + ex.Message;
            ShowToast(_viewModel.UpdateStatusText, StatusKind.Error);
        }
        finally
        {
            _viewModel.IsUpdateBusy = false;
        }
    }

    private void OpenRelease_Click(object sender, RoutedEventArgs e)
    {
        string? url = _viewModel.ReleaseUrl;

        if (string.IsNullOrWhiteSpace(url) ||
            !Uri.TryCreate(url, UriKind.Absolute, out Uri? uri))
        {
            ShowToast("No release page is available yet.", StatusKind.Warning);
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            ShowToast("Could not open the release page: " + ex.Message, StatusKind.Error);
        }
    }

    // ------------------------------------------------------------------ CoreFixLib / primary navigation

    private async void DeleteFixTab_Click(object sender, RoutedEventArgs e)
        => await NavigateAsync(AppPage.Home);

    private async void CoreFixTab_Click(object sender, RoutedEventArgs e)
        => await NavigateAsync(AppPage.CoreFixLib);

    private async void UpdatesTab_Click(object sender, RoutedEventArgs e)
        => await NavigateAsync(AppPage.Updates);

    private void UpdatePrimaryDock()
    {
        bool delete = _viewModel.CurrentPage is AppPage.Home or AppPage.Results or AppPage.Inspector;
        bool core = _viewModel.CurrentPage == AppPage.CoreFixLib;
        bool updates = _viewModel.CurrentPage == AppPage.Updates;

        SetDockState(DeleteFixTabButton, delete);
        SetDockState(CoreFixTabButton, core);
        SetDockState(UpdatesTabButton, updates);
    }

    private void SetDockState(Button button, bool active)
    {
        button.Foreground = (Brush)FindResource(active ? "AccentBlueBrush" : "TextSecondaryBrush");
        button.Background = active ? HexBrush("#122330") : Brushes.Transparent;
        button.BorderBrush = active ? HexBrush("#1E3A52") : Brushes.Transparent;
        var strip = button.Template?.FindName("ActiveStrip", button) as Border;
        if (strip != null) strip.Visibility = active ? Visibility.Visible : Visibility.Collapsed;
    }

    private async void CoreBrowseFile_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select an executable to diagnose",
            Filter = "Windows executable (*.exe)|*.exe|All files (*.*)|*.*",
            CheckFileExists = true
        };

        if (dialog.ShowDialog(this) == true)
        {
            await AuditCoreAsync(dialog.FileName);
        }
    }

    private async void CoreBrowseFolder_Click(object sender, RoutedEventArgs e)
    {
        using var dialog = new System.Windows.Forms.FolderBrowserDialog
        {
            Description = "Select a game or application folder",
            UseDescriptionForTitle = true,
            ShowNewFolderButton = false
        };

        if (dialog.ShowDialog() == System.Windows.Forms.DialogResult.OK)
        {
            await AuditCoreAsync(dialog.SelectedPath);
        }
    }

    private async void CoreExecutableSelector_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (CoreExecutableSelector.SelectedItem is ExecutableCandidate candidate &&
            _coreResult is not null &&
            !string.Equals(candidate.FullPath, _coreResult.TargetExecutable, StringComparison.OrdinalIgnoreCase))
        {
            await AuditCoreAsync(_coreResult.InputPath, candidate.FullPath);
        }
    }

    private async Task AuditCoreAsync(string path, string? explicitExe = null)
    {
        if (!PathExists(path))
        {
            ShowToast("The selected path does not exist.", StatusKind.Error);
            return;
        }

        await TransitionToCoreResultsAsync();
        CoreStatusText.Text = "Parsing PE headers and walking imports...";
        CoreArchText.Text = "Scanning...";
        CoreTargetPath.Text = path;
        CoreFindings.ItemsSource = null;
        CoreRuntimeList.ItemsSource = null;

        try
        {
            DependencyAuditResult result = await Task.Run(() => _coreAudit.Audit(path, explicitExe));
            _coreResult = result;

            _viewModel.CoreExecutableCandidates.Clear();
            foreach (ExecutableCandidate candidate in result.ExecutableCandidates)
            {
                _viewModel.CoreExecutableCandidates.Add(candidate);
            }

            CoreExecutableSelector.Visibility = result.ExecutableCandidates.Count > 1
                ? Visibility.Visible
                : Visibility.Collapsed;
            CoreExecutableSelector.SelectedItem = result.ExecutableCandidates.FirstOrDefault(c =>
                string.Equals(c.FullPath, result.TargetExecutable, StringComparison.OrdinalIgnoreCase));

            if (!result.Success || result.TargetImage is null)
            {
                CoreArchText.Text = "Invalid target";
                CoreStatusText.Text = result.Error ?? "The PE audit failed.";
                return;
            }

            CoreTargetPath.Text = result.TargetExecutable;
            CoreArchText.Text = result.TargetImage.ArchitectureText + "  ·  " + result.TargetImage.SubsystemText;
            CoreStatusText.Text = result.ProblemCount == 0
                ? $"{result.ImportCount} imported modules resolved · no missing or mismatched runtime DLLs"
                : $"{result.ProblemCount} issue(s): {result.MissingCount} missing · {result.MismatchCount} architecture mismatch · {result.CorruptCount} corrupt";

            CoreFindings.ItemsSource = result.Findings
                .Where(f => f.HasProblem || f.Status is DependencyStatus.OkLocal)
                .Take(40)
                .ToList();
            CoreRuntimeList.ItemsSource = result.InstalledRuntimes;
            CoreLaunchCard.Visibility = Visibility.Collapsed;
        }
        catch (Exception ex)
        {
            CoreArchText.Text = "Audit failed";
            CoreStatusText.Text = ex.Message;
            ShowToast("CoreFixLib audit failed: " + ex.Message, StatusKind.Error);
        }
    }

    private async void CoreReset_Click(object sender, RoutedEventArgs e)
    {
        _coreResult = null;
        _viewModel.CoreExecutableCandidates.Clear();
        CoreExecutableSelector.ItemsSource = _viewModel.CoreExecutableCandidates;
        CoreExecutableSelector.Visibility = Visibility.Collapsed;
        CoreFindings.ItemsSource = null;
        CoreRuntimeList.ItemsSource = null;
        CoreLaunchCard.Visibility = Visibility.Collapsed;
        await TransitionToCoreIdleAsync();
    }

    // ------------------------------------------------------------------ core view transitions

    private bool _coreViewBusy;

    /// <summary>
    /// Melts the idle hero away (rise + shrink + fade) and lets the results
    /// view float up into place. A rescan while results are already shown
    /// performs a soft opacity dip instead.
    /// </summary>
    private async Task TransitionToCoreResultsAsync()
    {
        if (_coreViewBusy)
        {
            // Another transition is mid-flight; snap to the final state.
            ResetCoreHeroTransforms();
            CoreIdleHero.Visibility = Visibility.Collapsed;
            ResetCoreResultsTransforms();
            CoreResultsScroll.Visibility = Visibility.Visible;
            return;
        }

        _coreViewBusy = true;
        try
        {
            if (CoreIdleHero.Visibility != Visibility.Visible)
            {
                // Already in results view: signal the rescan with a gentle dip.
                var dip = new DoubleAnimationUsingKeyFrames { Duration = TimeSpan.FromMilliseconds(300) };
                dip.KeyFrames.Add(new EasingDoubleKeyFrame(0.55, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(130)))
                {
                    EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
                });
                dip.KeyFrames.Add(new EasingDoubleKeyFrame(1, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(300)))
                {
                    EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
                });
                CoreResultsScroll.BeginAnimation(UIElement.OpacityProperty, dip, HandoffBehavior.SnapshotAndReplace);
                return;
            }

            var heroGone = new TaskCompletionSource<object?>(TaskCreationOptions.RunContinuationsAsynchronously);

            var heroFade = new DoubleAnimation(1, 0, TimeSpan.FromMilliseconds(240))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseIn },
                FillBehavior = FillBehavior.HoldEnd
            };
            heroFade.Completed += (_, _) => heroGone.TrySetResult(null);

            var heroRise = new DoubleAnimation(0, -30, TimeSpan.FromMilliseconds(240))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseIn },
                FillBehavior = FillBehavior.HoldEnd
            };

            var heroShrink = new DoubleAnimation(1, 0.96, TimeSpan.FromMilliseconds(240))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseIn },
                FillBehavior = FillBehavior.HoldEnd
            };

            CoreIdleHero.BeginAnimation(UIElement.OpacityProperty, heroFade, HandoffBehavior.SnapshotAndReplace);
            CoreIdleHeroSlide.BeginAnimation(TranslateTransform.YProperty, heroRise, HandoffBehavior.SnapshotAndReplace);
            CoreIdleHeroScale.BeginAnimation(ScaleTransform.ScaleXProperty, heroShrink, HandoffBehavior.SnapshotAndReplace);
            CoreIdleHeroScale.BeginAnimation(ScaleTransform.ScaleYProperty, heroShrink, HandoffBehavior.SnapshotAndReplace);

            await heroGone.Task;

            CoreIdleHero.Visibility = Visibility.Collapsed;
            ResetCoreHeroTransforms();

            CoreResultsScroll.Visibility = Visibility.Visible;
            CoreResultsScroll.Opacity = 0;
            CoreResultsSlide.Y = 22;

            var resultsFade = new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(320))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut },
                FillBehavior = FillBehavior.HoldEnd
            };
            resultsFade.Completed += (_, _) =>
            {
                CoreResultsScroll.BeginAnimation(UIElement.OpacityProperty, null);
                CoreResultsScroll.Opacity = 1;
            };

            var resultsRise = new DoubleAnimation(22, 0, TimeSpan.FromMilliseconds(380))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut },
                FillBehavior = FillBehavior.HoldEnd
            };
            resultsRise.Completed += (_, _) =>
            {
                CoreResultsSlide.BeginAnimation(TranslateTransform.YProperty, null);
                CoreResultsSlide.Y = 0;
            };

            CoreResultsScroll.BeginAnimation(UIElement.OpacityProperty, resultsFade, HandoffBehavior.SnapshotAndReplace);
            CoreResultsSlide.BeginAnimation(TranslateTransform.YProperty, resultsRise, HandoffBehavior.SnapshotAndReplace);
        }
        finally
        {
            _coreViewBusy = false;
        }
    }

    /// <summary>
    /// Reverse of <see cref="TransitionToCoreResultsAsync"/>: the results view
    /// sinks away and the idle hero floats back down.
    /// </summary>
    private async Task TransitionToCoreIdleAsync()
    {
        if (_coreViewBusy)
        {
            CoreResultsScroll.Visibility = Visibility.Collapsed;
            ResetCoreResultsTransforms();
            ResetCoreHeroTransforms();
            CoreIdleHero.Visibility = Visibility.Visible;
            return;
        }

        _coreViewBusy = true;
        try
        {
            if (CoreResultsScroll.Visibility == Visibility.Visible)
            {
                var resultsGone = new TaskCompletionSource<object?>(TaskCreationOptions.RunContinuationsAsynchronously);

                var fade = new DoubleAnimation(CoreResultsScroll.Opacity, 0, TimeSpan.FromMilliseconds(200))
                {
                    EasingFunction = new CubicEase { EasingMode = EasingMode.EaseIn },
                    FillBehavior = FillBehavior.HoldEnd
                };
                fade.Completed += (_, _) => resultsGone.TrySetResult(null);

                var sink = new DoubleAnimation(CoreResultsSlide.Y, 16, TimeSpan.FromMilliseconds(200))
                {
                    EasingFunction = new CubicEase { EasingMode = EasingMode.EaseIn },
                    FillBehavior = FillBehavior.HoldEnd
                };

                CoreResultsScroll.BeginAnimation(UIElement.OpacityProperty, fade, HandoffBehavior.SnapshotAndReplace);
                CoreResultsSlide.BeginAnimation(TranslateTransform.YProperty, sink, HandoffBehavior.SnapshotAndReplace);

                await resultsGone.Task;

                CoreResultsScroll.Visibility = Visibility.Collapsed;
                ResetCoreResultsTransforms();
            }

            CoreIdleHero.Visibility = Visibility.Visible;
            ResetCoreHeroTransforms();

            var heroFade = new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(300))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut },
                FillBehavior = FillBehavior.HoldEnd
            };

            var heroDrop = new DoubleAnimation(-22, 0, TimeSpan.FromMilliseconds(380))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut },
                FillBehavior = FillBehavior.HoldEnd
            };

            var heroGrow = new DoubleAnimation(0.985, 1, TimeSpan.FromMilliseconds(380))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut },
                FillBehavior = FillBehavior.HoldEnd
            };
            heroGrow.Completed += (_, _) => ResetCoreHeroTransforms();

            CoreIdleHero.BeginAnimation(UIElement.OpacityProperty, heroFade, HandoffBehavior.SnapshotAndReplace);
            CoreIdleHeroSlide.BeginAnimation(TranslateTransform.YProperty, heroDrop, HandoffBehavior.SnapshotAndReplace);
            CoreIdleHeroScale.BeginAnimation(ScaleTransform.ScaleXProperty, heroGrow, HandoffBehavior.SnapshotAndReplace);
            CoreIdleHeroScale.BeginAnimation(ScaleTransform.ScaleYProperty, heroGrow, HandoffBehavior.SnapshotAndReplace);
        }
        finally
        {
            _coreViewBusy = false;
        }
    }

    private void ResetCoreHeroTransforms()
    {
        CoreIdleHero.BeginAnimation(UIElement.OpacityProperty, null);
        CoreIdleHero.Opacity = 1;
        CoreIdleHeroSlide.BeginAnimation(TranslateTransform.YProperty, null);
        CoreIdleHeroSlide.Y = 0;
        CoreIdleHeroScale.BeginAnimation(ScaleTransform.ScaleXProperty, null);
        CoreIdleHeroScale.BeginAnimation(ScaleTransform.ScaleYProperty, null);
        CoreIdleHeroScale.ScaleX = 1;
        CoreIdleHeroScale.ScaleY = 1;
    }

    private void ResetCoreResultsTransforms()
    {
        CoreResultsScroll.BeginAnimation(UIElement.OpacityProperty, null);
        CoreResultsScroll.Opacity = 1;
        CoreResultsSlide.BeginAnimation(TranslateTransform.YProperty, null);
        CoreResultsSlide.Y = 0;
    }

    private async void CoreLaunch_Click(object sender, RoutedEventArgs e)
    {
        if (_coreResult is null || string.IsNullOrWhiteSpace(_coreResult.TargetExecutable))
        {
            ShowToast("Select an executable first.", StatusKind.Warning);
            return;
        }

        CoreLaunchHeadline.Text = "Launching...";
        CoreLaunchDetail.Text = "Monitoring startup and loaded modules.";
        CoreLaunchCard.Visibility = Visibility.Visible;

        try
        {
            LaunchMonitorResult result = await _crashMonitor.LaunchAsync(_coreResult.TargetExecutable);
            CoreLaunchHeadline.Text = result.Headline + "  ·  " + result.ExitCodeText;
            CoreLaunchDetail.Text = result.Diagnosis + " " + result.Suggestion;
            ShowToast(result.Headline, result.Severity == "Success" ? StatusKind.Success : StatusKind.Warning);
        }
        catch (Exception ex)
        {
            CoreLaunchHeadline.Text = "Launch failed";
            CoreLaunchDetail.Text = ex.Message;
        }
    }

    private void CoreQuarantine_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: DependencyFinding finding } && !string.IsNullOrWhiteSpace(finding.ResolvedPath))
        {
            OperationOutcome outcome = DependencyAuditService.QuarantineBadDll(finding.ResolvedPath);
            ShowToast(outcome.Message, outcome.Success ? StatusKind.Success : StatusKind.Error);
            if (outcome.Success && _coreResult is not null)
            {
                _ = AuditCoreAsync(_coreResult.InputPath, _coreResult.TargetExecutable);
            }
        }
    }

    // ------------------------------------------------------------------ helpers

    private void ShowToast(string message, StatusKind kind)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return;
        }

        _ = ShowToastAsync(message, kind);
    }

    private async Task ShowToastAsync(string message, StatusKind kind)
    {
        int version = ++_toastVersion;

        ToastText.Text = message;
        ToastDot.Fill = kind switch
        {
            StatusKind.Success => (Brush)FindResource("AccentEmeraldBrush"),
            StatusKind.Warning => (Brush)FindResource("AccentAmberBrush"),
            StatusKind.Error => (Brush)FindResource("AccentRoseBrush"),
            _ => (Brush)FindResource("AccentBlueBrush")
        };

        ToastHost.BeginAnimation(UIElement.OpacityProperty, null);
        ToastHost.Opacity = 0;
        ToastHost.Visibility = Visibility.Visible;

        var fadeIn = new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(140))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };

        ToastHost.BeginAnimation(UIElement.OpacityProperty, fadeIn);

        await Task.Delay(2600);

        if (version != _toastVersion)
        {
            return;
        }

        var fadeOut = new DoubleAnimation(1, 0, TimeSpan.FromMilliseconds(200))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };

        fadeOut.Completed += (_, _) =>
        {
            if (version == _toastVersion)
            {
                ToastHost.Visibility = Visibility.Collapsed;
            }
        };

        ToastHost.BeginAnimation(UIElement.OpacityProperty, fadeOut);
    }

    private void ShowInformation(string title, string message)
    {
        MessageBox.Show(this, message, title, MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private static bool PathExists(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        try
        {
            return File.Exists(path) || Directory.Exists(path);
        }
        catch
        {
            return false;
        }
    }

    private static SolidColorBrush HexBrush(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

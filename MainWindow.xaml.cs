using System.ComponentModel;
using System.Diagnostics;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using System.Text;
using System.Runtime.InteropServices;
using WhyCantIDelete.Interop;
using WhyCantIDelete.Models;
using WhyCantIDelete.Models.CoreFix;
using WhyCantIDelete.Services;
using WhyCantIDelete.Services.CoreFix;
using WhyCantIDelete.ViewModels;
using WhyCantIDelete.Services.Localization;

namespace WhyCantIDelete;

public partial class MainWindow : Window
{
    private readonly AppSettings _settings;
    private readonly MainViewModel _viewModel;
    private readonly CrashAnalysisService _crashAnalysis = new();
    private CrashSentinel? _sentinel;
    private TrayService? _tray;
    private string? _lastCrashPath;
    private bool _allowExit;
    private bool _trayHintShown;

    private Storyboard? _particleAmbient;

    private const double ParticlePeriod = 480d;
    private const double ParticleFlowSeconds = 110d;

    private bool _initialized;
    private bool _navigating;
    private int _toastVersion;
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
    private bool _startupUpdateFound;
    private DateTime _windowLoadedAt;

    public MainWindow()
    {
        InitializeComponent();
        PreviewMouseLeftButtonDown += MainWindow_PreviewMouseLeftButtonDown;

        _settings = AppSettings.Load();
        _viewModel = new MainViewModel(_settings);
        DataContext = _viewModel;
        _settings.SaveFailed += message => Dispatcher.BeginInvoke(new Action(() =>
            ShowToast(Loc.T("Preference changed for this session, but could not be saved: ") + message, StatusKind.Warning)));

        DeleteFixPageView.Visibility = Visibility.Collapsed;
        CoreFixLibPageView.Visibility = Visibility.Visible;
        _viewModel.CurrentPage = AppPage.CoreFixLib;

        _particleAmbient = (Storyboard)FindResource("ParticleAmbient");
        _particleAmbient.Begin(this, true);
        BuildParticleBrush();
        StartParticleFlow(0, 1);
        _adminDragTimer.Tick += AdminDragTimer_Tick;

        UpdatesPageView.ToastRequested += ShowToast;
        CoreFixLibPageView.ToastRequested += ShowToast;
        CrashFixPageView.ToastRequested += ShowToast;
        CrashFixPageView.OpenInCoreFixRequested = async path =>
        {
            await NavigateAsync(AppPage.CoreFixLib);
            await CoreFixLibPageView.LoadAndAnalyzePath(path);
        };
        DeleteFixPageView.ToastRequested += ShowToast;
        DeleteFixPageView.PageChanged += DeleteFixPage_PageChanged;
        DeleteFixPageView.ParticleWhooshRequested += AnimateParticles;
        DeleteFixPageView.NavigationRequested = NavigateAsync;

        UpdatePrimaryDock();

        // The Run key is the source of truth for start-up: a manually deleted value must not
        // leave a stale "on" switch in the settings page.
        bool registeredForStartup = StartupRegistration.IsEnabled();
        if (_settings.RunAtStartup != registeredForStartup)
        {
            _viewModel.RunAtStartup = registeredForStartup;
        }

        if (_settings.CrashSentinelEnabled || _settings.MinimizeToTray || registeredForStartup)
        {
            InitializeTray();
        }

        if (_settings.CrashSentinelEnabled)
        {
            StartSentinel();
        }
    }

    // ------------------------------------------------------------------ crash sentinel / tray

    private void InitializeTray()
    {
        if (_tray is not null)
        {
            return;
        }

        var tray = new TrayService(_settings.CrashSentinelEnabled, _settings.RunAtStartup);
        tray.OpenRequested += ShowMainWindow;
        tray.DiaryRequested += () => _ = ShowCrashDiaryAsync();
        tray.NotificationClicked += OnTrayNotificationClicked;
        tray.ExitRequested += ExitFromTray;
        tray.WatchingChanged += ApplyWatching;
        tray.StartupChanged += ApplyStartup;
        _tray = tray;

        UpdateTrayVisibility();
    }

    private void UpdateTrayVisibility()
        => _tray?.SetVisible(_settings.CrashSentinelEnabled || _settings.MinimizeToTray || _settings.RunAtStartup);

    private void ApplyWatching(bool enabled)
    {
        _viewModel.CrashSentinelEnabled = enabled;
        _tray?.UpdateWatching(enabled);
        UpdateTrayVisibility();

        if (enabled)
        {
            StartSentinel();
        }
        else
        {
            StopSentinel();
        }
    }

    private void ApplyStartup(bool enabled)
    {
        OperationOutcome outcome = StartupRegistration.SetEnabled(enabled);

        if (!outcome.Success)
        {
            _viewModel.RunAtStartup = !enabled;
            _tray?.UpdateStartup(!enabled);
            ShowToast(outcome.Message, StatusKind.Error);
            return;
        }

        _viewModel.RunAtStartup = enabled;
        _tray?.UpdateStartup(enabled);
        UpdateTrayVisibility();
        ShowToast(outcome.Message, StatusKind.Success);
    }

    private void StartSentinel()
    {
        if (_sentinel is not null)
        {
            return;
        }

        var sentinel = new CrashSentinel();
        sentinel.ReportDetected += OnCrashReportDetected;
        sentinel.Start();
        _sentinel = sentinel;
    }

    private void StopSentinel()
    {
        CrashSentinel? sentinel = _sentinel;
        _sentinel = null;

        if (sentinel is null)
        {
            return;
        }

        sentinel.ReportDetected -= OnCrashReportDetected;
        sentinel.Dispose();
    }

    private Task<bool> OnCrashReportDetected(string path) => HandleDetectedCrashAsync(path);

    /// <summary>
    /// A crash landed while the window may be closed. Analyze it off the UI thread, append it to
    /// the diary (the store de-duplicates), then raise exactly one notification for a new record.
    /// </summary>
    private async Task<bool> HandleDetectedCrashAsync(string path)
    {
        try
        {
            CrashAnalysisResult result = await _crashAnalysis.AnalyzeAsync(path).ConfigureAwait(false);
            if (!result.Success)
            {
                return false;
            }

            CrashHistoryWriteStatus status = CrashHistory.Default.RecordWithStatus(result, out _);
            if (status != CrashHistoryWriteStatus.Recorded)
                return status is CrashHistoryWriteStatus.AlreadyRecorded or CrashHistoryWriteStatus.NotEligible;

            await Dispatcher.InvokeAsync(() =>
            {
                _lastCrashPath = path;
                CrashFixPageView.RefreshDiary();

                string title = string.IsNullOrWhiteSpace(result.ApplicationName)
                    ? Loc.T("Crash detected")
                    : result.ApplicationName + " crashed";

                _tray?.ShowCrashNotification(title, result.ExceptionCodeText + "  ·  " + result.FaultingModuleText);
            });
            return true;
        }
        catch
        {
            // A failed analysis/recording remains eligible for a bounded retry.
            return false;
        }
    }

    private void OnTrayNotificationClicked()
    {
        string? path = _lastCrashPath;

        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            ShowMainWindow();
            return;
        }

        _ = OpenCrashReportAsync(path);
    }

    private async Task ShowCrashDiaryAsync()
    {
        ShowMainWindow();
        await NavigateAsync(AppPage.CrashFix);
        CrashFixPageView.RefreshDiary();
    }

    private async Task OpenCrashReportAsync(string path)
    {
        ShowMainWindow();
        await NavigateAsync(AppPage.CrashFix);
        await CrashFixPageView.LoadAndAnalyzePath(path);
    }

    private void ShowMainWindow()
    {
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.BeginInvoke(new Action(ShowMainWindow));
            return;
        }

        Show();

        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }

        Activate();
        Topmost = true;
        Topmost = false;
    }

    private void ExitFromTray()
    {
        _allowExit = true;
        Close();
    }

    /// <summary>
    /// Allows the process to close when a relaunch (for example an elevated copy) replaces it.
    /// Without this, "keep running in the tray" would cancel the shutdown and leave two instances.
    /// </summary>
    public void AllowExitForRelaunch() => _allowExit = true;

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
        _windowLoadedAt = DateTime.UtcNow;

        UpdatePrivilegeUi();
        OperationOutcome shellSync = ShellContextMenuService.SyncWithSetting(_settings.ExplorerContextMenuEnabled);
        if (!shellSync.Success)
        {
            // A failed start-up cleanup must reach the user, not only the trace log.
            ShowToast(shellSync.Message, StatusKind.Error);
        }
        ReconfigureElevatedDropTarget();
        InstallAdminMouseHook();
        UpdateChrome();
        StartUserModeBannerTimer();

        DeleteFixPageView.ResetOrbState();

        if (App.OpenCrashFixOnStart &&
            string.IsNullOrWhiteSpace(App.CoreFixStartupPath) &&
            string.IsNullOrWhiteSpace(App.StartupPath))
        {
            await NavigateAsync(AppPage.CrashFix, animate: false);
        }
        else if (!string.IsNullOrWhiteSpace(App.CoreFixStartupPath))
        {
            await NavigateAsync(AppPage.CoreFixLib, animate: false);
            await CoreFixLibPageView.LoadAndAnalyzePath(App.CoreFixStartupPath);
        }
        else if (!string.IsNullOrWhiteSpace(App.StartupPath))
        {
            // One router for every external path: a dropped .wer/.dmp lands in CrashFix,
            // everything else keeps the original DeleteFix/CoreFixLib behaviour.
            await RouteDroppedPathAsync(App.StartupPath);
        }
        else
        {
            _viewModel.StatusText = Loc.T("Ready. Choose a file or folder to inspect.");
        }

        _ = RunWatchlistStartupCheckAsync();
        _ = RunStartupUpdateCheckAsync();
    }

    // ------------------------------------------------------------------ start-up update check

    /// <summary>
    /// One release-channel check at start-up. It never downloads: a newer version only raises
    /// the blue notice, and the user starts the install from there.
    /// </summary>
    private async Task RunStartupUpdateCheckAsync()
    {
        UpdateCheckResult? result = await UpdatesPageView.RunStartupCheckAsync();

        if (result is null || !result.UpdateAvailable)
        {
            return;
        }

        // One notice only: a new release wins over the standard-user notice.
        _startupUpdateFound = true;
        HideUserModeBanner();

        UpdateBannerText.Text = Loc.Format(
            "Update v{0} is available. Download and install it now.", result.LatestVersion);

        // The standard-user notice appears 5 seconds after start-up. The update notice
        // appears one second earlier, at 4 seconds, and replaces it.
        int elapsedMs = (int)(DateTime.UtcNow - _windowLoadedAt).TotalMilliseconds;
        if (elapsedMs < 4000)
        {
            await Task.Delay(4000 - elapsedMs);
        }

        ShowUpdateBanner();
    }

    private void ShowUpdateBanner()
    {
        UpdateBanner.Visibility = Visibility.Visible;

        UpdateBannerSlide.BeginAnimation(
            TranslateTransform.YProperty,
            new DoubleAnimation(-64, 0, TimeSpan.FromMilliseconds(320))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
            });

        UpdateBanner.BeginAnimation(
            UIElement.OpacityProperty,
            new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(220))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
            });
    }

    private void HideUpdateBanner()
    {
        if (UpdateBanner.Visibility != Visibility.Visible)
        {
            return;
        }

        UpdateBannerSlide.BeginAnimation(
            TranslateTransform.YProperty,
            new DoubleAnimation(UpdateBannerSlide.Y, -64, TimeSpan.FromMilliseconds(110))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseIn }
            });

        var fade = new DoubleAnimation(UpdateBanner.Opacity, 0, TimeSpan.FromMilliseconds(100));
        fade.Completed += (_, _) => UpdateBanner.Visibility = Visibility.Collapsed;
        UpdateBanner.BeginAnimation(UIElement.OpacityProperty, fade);
    }

    private void UpdateBannerDismiss_Click(object sender, RoutedEventArgs e) => HideUpdateBanner();

    private async void UpdateBannerInstall_Click(object sender, RoutedEventArgs e)
    {
        HideUpdateBanner();
        await NavigateAsync(AppPage.Updates);
        UpdatesPageView.StartInstall();
    }

    private void Window_Closing(object? sender, CancelEventArgs e)
    {
        if (!_allowExit && _settings.MinimizeToTray)
        {
            e.Cancel = true;
            Hide();

            if (!_trayHintShown)
            {
                _trayHintShown = true;
                _tray?.ShowHint(
                    Loc.T("CoreFixKit is still running"),
                    Loc.T("Crash watching continues in the tray. Right-click the tray icon to exit."));
            }

            return;
        }

        StopSentinel();

        if (_tray is not null)
        {
            _tray.Dispose();
            _tray = null;
        }

        try
        {
            DeleteFixPageView.CancelPendingScan();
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
            await DeleteFixPageView.DeletePermanentAsync();
        }

        if (e.Key == Key.V && Keyboard.Modifiers == ModifierKeys.Control)
        {
            if (Keyboard.FocusedElement is System.Windows.Controls.Primitives.TextBoxBase)
            {
                return;
            }

            if (TryGetClipboardTargetPath(out string clipboardPath, out int itemCount))
            {
                e.Handled = true;
                if (itemCount > 1)
                {
                    ShowToast(Loc.T("Multiple clipboard items found; inspecting the first one."), StatusKind.Warning);
                }

                _ = RouteDroppedPathAsync(clipboardPath);
            }
            else
            {
                e.Handled = true;
                ShowToast(Loc.T("Clipboard does not contain a valid file or folder path."), StatusKind.Warning);
            }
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

        if (page == AppPage.Evidence && _viewModel.LastResult is null)
        {
            page = AppPage.Home;
        }

        if (_viewModel.CurrentPage == page)
        {
            UpdateChrome();
            return;
        }

        AppPage current = _viewModel.CurrentPage;

        // Home / Results / Inspector share one host; DeleteFixView animates
        // between those sub-pages itself and reports the change back.
        if (IsDeleteFixPage(current) && IsDeleteFixPage(page))
        {
            await DeleteFixPageView.ShowPageAsync(page, animate);
            return;
        }

        FrameworkElement oldHost = HostFor(current);
        FrameworkElement newHost = HostFor(page);

        if (IsDeleteFixPage(page))
        {
            DeleteFixPageView.ShowPageImmediate(page);
        }

        _navigating = true;

        try
        {
            if (!animate)
            {
                oldHost.Visibility = Visibility.Collapsed;
                ResetVisual(oldHost);
                newHost.Visibility = Visibility.Visible;
                ResetVisual(newHost);
            }
            else
            {
                bool forward = (int)page > (int)current;
                double direction = forward ? 1 : -1;

                AnimateParticles(direction);

                newHost.Visibility = Visibility.Visible;
                newHost.BeginAnimation(UIElement.OpacityProperty, null);
                newHost.Opacity = 0;

                var nextTransform = new TranslateTransform(direction * 24, 0);
                newHost.RenderTransform = nextTransform;

                var oldTransform = new TranslateTransform(0, 0);
                oldHost.RenderTransform = oldTransform;

                AnimateDouble(oldHost, UIElement.OpacityProperty, 1, 0, 150);
                AnimateDouble(oldTransform, TranslateTransform.XProperty, 0, -direction * 16, 150);
                AnimateDouble(newHost, UIElement.OpacityProperty, 0, 1, 200);
                AnimateDouble(nextTransform, TranslateTransform.XProperty, direction * 24, 0, 210);

                await Task.Delay(215);

                oldHost.Visibility = Visibility.Collapsed;
                ResetVisual(oldHost);
                ResetVisual(newHost);
            }

            _viewModel.CurrentPage = page;
            UpdateChrome();

            if (page == AppPage.Updates)
            {
                HideUpdateBanner();
            }

            if (page == AppPage.CrashFix)
            {
                _ = CrashFixPageView.OnActivatedAsync();
            }
            else if (page == AppPage.Settings)
            {
                RefreshActionJournal();
            }
        }
        finally
        {
            _navigating = false;
        }
    }

    private static bool IsDeleteFixPage(AppPage page)
        => page is AppPage.Home or AppPage.Results or AppPage.Inspector or AppPage.Evidence;

    private FrameworkElement HostFor(AppPage page)
    {
        if (IsDeleteFixPage(page))
        {
            return DeleteFixPageView;
        }

        return page switch
        {
            AppPage.Settings => PageSettings,
            AppPage.CoreFixLib => CoreFixLibPageView,
            AppPage.CrashFix => CrashFixPageView,
            _ => UpdatesPageView
        };
    }

    private void DeleteFixPage_PageChanged(AppPage page)
    {
        _viewModel.CurrentPage = page;
        UpdateChrome();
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
        // A new release owns the top notice; the standard-user notice stays hidden.
        if (!_userModeBannerReady || _userModeBannerDismissed || ProcessInspector.IsAdministrator ||
            _startupUpdateFound)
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
        else if (_viewModel.CurrentPage == AppPage.CrashFix)
        {
            DropOverlayHeadline.Text = Loc.T("Drop to analyze the crash");
            DropOverlaySubtitle.Text = ".wer report or .dmp minidump";
        }
        else if (_viewModel.IsSettingsPage || _viewModel.CurrentPage == AppPage.Updates)
        {
            DropOverlayHeadline.Text = Loc.T("Drop .exe to diagnose or file to unlock");
            DropOverlaySubtitle.Text = "Automatically routes to CoreFixLib or DeleteFix";
        }
        else
        {
            DropOverlayHeadline.Text = Loc.T("Drop to inspect locks");
            DropOverlaySubtitle.Text = Loc.T("File or folder");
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

    // ------------------------------------------------------------------ target selection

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
                _ = RouteDroppedPathAsync(buffer.ToString());
            }
        }
        finally
        {
            NativeMethods.DragFinish(wParam);
            handled = true;
        }
        return IntPtr.Zero;
    }

    private bool IsDropEnabledPage() => true;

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

    private async Task RouteDroppedPathAsync(string path)
    {
        if (!PathExists(path)) return;

        string extension = Path.GetExtension(path);
        bool isCrashRecord =
            extension.Equals(".wer", StringComparison.OrdinalIgnoreCase) ||
            extension.Equals(".dmp", StringComparison.OrdinalIgnoreCase) ||
            extension.Equals(".mdmp", StringComparison.OrdinalIgnoreCase);

        // Crash records only make sense in CrashFix: route them there from every page.
        if (isCrashRecord)
        {
            await NavigateAsync(AppPage.CrashFix);
            await CrashFixPageView.LoadAndAnalyzePath(path);
            return;
        }

        if (_viewModel.CurrentPage == AppPage.CrashFix)
        {
            await CrashFixPageView.LoadAndAnalyzePath(path);
            return;
        }

        if (_viewModel.IsSettingsPage || _viewModel.CurrentPage == AppPage.Updates)
        {
            if (extension.Equals(".exe", StringComparison.OrdinalIgnoreCase) || extension.Equals(".dll", StringComparison.OrdinalIgnoreCase))
            {
                await NavigateAsync(AppPage.CoreFixLib);
                await CoreFixLibPageView.LoadAndAnalyzePath(path);
            }
            else
            {
                await NavigateAsync(AppPage.Home);
                await DeleteFixPageView.LoadAndInspectPath(path);
            }
        }
        else if (_viewModel.CurrentPage == AppPage.CoreFixLib)
        {
            await CoreFixLibPageView.LoadAndAnalyzePath(path);
        }
        else
        {
            await DeleteFixPageView.LoadAndInspectPath(path);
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

    private void Window_Drop(object sender, DragEventArgs e)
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
            ShowToast(Loc.T("Multiple items were dropped; inspecting the first one."), StatusKind.Warning);
        }

        // Every page shares one smart router, matching the elevated WM_DROPFILES path.
        _ = RouteDroppedPathAsync(dropped[0]);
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

    // ------------------------------------------------------------------ settings

    private void UpdatePrivilegeUi()
    {
        PrivilegeManager.EnsureDebugPrivilege();

        bool admin = ProcessInspector.IsAdministrator;

        _viewModel.IsAdmin = admin;
        _viewModel.PrivilegeText = admin
            ? Loc.T("Running as administrator")
            : Loc.T("Running as standard user");

        _viewModel.PrivilegeDetailText = admin
            ? Loc.T("Protected processes, services and reboot deletion are available.")
            : Loc.T("Restart to unlock protected processes and services.");

        AdminPillButton.Foreground = (Brush)FindResource(admin ? "EmeraldTextBrush" : "AmberTextBrush");
        AdminPillButton.Background = HexBrush(admin ? "#0F2A22" : "#2A2313");
        AdminPillButton.BorderBrush = HexBrush(admin ? "#1F5A47" : "#5C4A22");
        AdminPillButton.BorderThickness = new Thickness(1);
        AdminPillButton.ToolTip = admin
            ? Loc.T("Administrator rights are active.")
            : Loc.T("Standard user. Click to restart with Administrator rights.");

        DeleteFixPageView.SetElevationIndicator(admin);
    }

    private void CrashSentinelToggle_Click(object sender, RoutedEventArgs e)
        => ApplyWatching(_viewModel.CrashSentinelEnabled);

    private void MinimizeToTrayToggle_Click(object sender, RoutedEventArgs e)
    {
        InitializeTray();
        UpdateTrayVisibility();
    }

    private void RunAtStartupToggle_Click(object sender, RoutedEventArgs e)
        => ApplyStartup(_viewModel.RunAtStartup);

    private void ExplorerContextMenuToggle_Click(object sender, RoutedEventArgs e)
    {
        bool enabled = _viewModel.ExplorerContextMenuEnabled;
        OperationOutcome outcome = ShellContextMenuService.SetEnabled(enabled);

        if (!outcome.Success)
        {
            _viewModel.ExplorerContextMenuEnabled = !enabled;
            ShowToast(outcome.Message, StatusKind.Error);
            return;
        }

        ShowToast(outcome.Message, StatusKind.Success);
    }

    // ------------------------------------------------------------------ support bundle / action journal

    private async void CreateSupportBundle_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            Title = Loc.T("Save the CoreFixKit support bundle"),
            Filter = "Zip archive (*.zip)|*.zip",
            DefaultExt = ".zip",
            AddExtension = true,
            FileName = SupportBundleService.BuildSuggestedFileName(),
            InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory)
        };

        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        try
        {
            SupportBundleResult result = await SupportBundleService.CreateAsync(dialog.FileName);

            ShowToast(
                result.Success
                    ? $"Support bundle: {Path.GetFileName(result.BundlePath)} · {result.FileCount} file(s) · {result.HostSummary}"
                    : result.Message,
                result.Success ? StatusKind.Success : StatusKind.Error);
        }
        catch (Exception ex)
        {
            ShowToast(Loc.T("Support bundle failed: ") + ex.Message, StatusKind.Error);
        }
    }

    private void RefreshActionJournal()
    {
        if (ActionJournalList is null)
        {
            return;
        }

        IReadOnlyList<ActionJournalEntry> entries = ActionLog.Default.Load(12);
        ActionJournalList.ItemsSource = entries;
        ActionJournalSummary.Text = ActionLog.Default.GetStats().SummaryText;
        ActionJournalEmpty.Visibility = entries.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private async void ActionJournalUndo_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: ActionJournalEntry entry })
        {
            return;
        }

        OperationOutcome outcome;

        try
        {
            outcome = await Task.Run(() => ActionLog.Default.Undo(entry));
        }
        catch (Exception ex)
        {
            outcome = OperationOutcome.Fail("Undo failed: " + ex.Message);
        }

        ShowToast(outcome.Message, outcome.Success ? StatusKind.Success : StatusKind.Error);
        RefreshActionJournal();
        CoreFixLibPageView.RefreshWatchlist();
    }

    /// <summary>
    /// One silent fingerprint check at start-up (never a scheduled task and never a poll loop).
    /// Only a real difference raises a tray notification.
    /// </summary>
    private async Task RunWatchlistStartupCheckAsync()
    {
        try
        {
            if (AppWatchlist.Default.Load().Entries.Count == 0)
            {
                return;
            }

            WatchlistCheckResult result = await AppWatchlist.Default.CheckAllAsync();

            if (!result.HasChanges)
            {
                CoreFixLibPageView.RefreshWatchlist();
                return;
            }

            if (_tray is not null)
            {
                _tray.ShowCrashNotification("CoreFixKit watchlist", result.NotificationText);
            }
            else
            {
                ShowToast(Loc.T("Watchlist: ") + result.NotificationText, StatusKind.Warning);
            }

            CoreFixLibPageView.RefreshWatchlist();
        }
        catch
        {
            // A watchlist check is advisory; it must never disturb start-up.
        }
    }

    private void AdminPill_Click(object sender, RoutedEventArgs e)
    {
        if (_viewModel.IsAdmin)
        {
            ShowToast(Loc.T("Already running with Administrator rights."), StatusKind.Success);
            return;
        }

        Elevate();
    }

    private void Elevate_Click(object sender, RoutedEventArgs e) => Elevate();

    /// <summary>Restarts CoreFixKit in place so a saved language change takes effect.</summary>
    private void LanguageRestart_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = AppInfo.ExecutablePath,
                UseShellExecute = true
            };

            if (!string.IsNullOrWhiteSpace(_viewModel.TargetPath))
            {
                startInfo.Arguments = $"\"{_viewModel.TargetPath}\"";
            }

            Process.Start(startInfo);
            AllowExitForRelaunch();
            Application.Current.Shutdown();
        }
        catch (Exception ex)
        {
            ShowToast(Loc.T("Restart failed: ") + ex.Message, StatusKind.Error);
        }
    }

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
            AllowExitForRelaunch();
            Application.Current.Shutdown();
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == NativeMethods.ERROR_CANCELLED)
        {
            ShowToast(Loc.T("Administrator elevation was cancelled."), StatusKind.Warning);
        }
        catch (Exception ex)
        {
            ShowToast("Could not restart as Administrator: " + ex.Message, StatusKind.Error);
        }
    }

    // ------------------------------------------------------------------ CoreFixLib / primary navigation

    private async void DeleteFixTab_Click(object sender, RoutedEventArgs e)
        => await NavigateAsync(AppPage.Home);

    private async void CoreFixTab_Click(object sender, RoutedEventArgs e)
        => await NavigateAsync(AppPage.CoreFixLib);

    private async void CrashFixTab_Click(object sender, RoutedEventArgs e)
        => await NavigateAsync(AppPage.CrashFix);

    private async void UpdatesTab_Click(object sender, RoutedEventArgs e)
        => await NavigateAsync(AppPage.Updates);

    private void UpdatePrimaryDock()
    {
        bool delete = _viewModel.CurrentPage is AppPage.Home or AppPage.Results or AppPage.Inspector;
        bool core = _viewModel.CurrentPage == AppPage.CoreFixLib;
        bool crash = _viewModel.CurrentPage == AppPage.CrashFix;
        bool updates = _viewModel.CurrentPage == AppPage.Updates;

        SetDockState(DeleteFixTabButton, delete);
        SetDockState(CoreFixTabButton, core);
        SetDockState(CrashFixTabButton, crash);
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

    private static bool TryGetClipboardTargetPath(out string path, out int itemCount)
    {
        path = string.Empty;
        itemCount = 0;

        try
        {
            if (System.Windows.Clipboard.ContainsFileDropList())
            {
                System.Collections.Specialized.StringCollection files = System.Windows.Clipboard.GetFileDropList();
                itemCount = files.Count;
                if (files.Count > 0 && !string.IsNullOrWhiteSpace(files[0]) && PathExists(files[0]))
                {
                    path = files[0]!;
                    return true;
                }
            }

            if (System.Windows.Clipboard.ContainsText())
            {
                string raw = System.Windows.Clipboard.GetText();
                string firstLine = raw
                    .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                    .FirstOrDefault()?.Trim().Trim('"') ?? string.Empty;

                if (PathExists(firstLine))
                {
                    path = firstLine;
                    itemCount = 1;
                    return true;
                }
            }
        }
        catch
        {
            // Clipboard may be temporarily locked by another process.
        }

        return false;
    }

    private static SolidColorBrush HexBrush(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

using System;
using System.Diagnostics;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using WhyCantIDelete.Dialogs;
using WhyCantIDelete.Models;
using WhyCantIDelete.Services;
using WhyCantIDelete.ViewModels;

namespace WhyCantIDelete.Views;

public partial class DeleteFixView : UserControl
{
    private readonly FileLockDetector _detector = new();
    private readonly HandleCloser _handleCloser = new();

    private Storyboard? _orbCalmPulse;
    private Storyboard? _orbScanPulse;
    private Storyboard? _orbSweep;
    private Storyboard? _orbBreathe;

    private CancellationTokenSource? _scanCts;
    private bool _navigating;
    private AppPage _currentPage = AppPage.Home;

    public DeleteFixView()
    {
        InitializeComponent();

        _orbCalmPulse = (Storyboard)FindResource("OrbCalmPulse");
        _orbScanPulse = (Storyboard)FindResource("OrbScanPulse");
        _orbSweep = (Storyboard)FindResource("OrbSweep");
        _orbBreathe = (Storyboard)FindResource("OrbCoreBreathe");
    }

    public DeleteFixViewModel ViewModel { get; } = new();

    /// <summary>The three page subtrees this view owns, exposed for shell transitions.</summary>
    public FrameworkElement HomePageElement => PageHome;

    public FrameworkElement ResultsPageElement => PageResults;

    public FrameworkElement InspectorPageElement => PageInspector;

    /// <summary>Raised when this page needs the shell to surface a toast message.</summary>
    public event Action<string, StatusKind>? ToastRequested;

    /// <summary>Raised after an internal page transition so the shell can sync its state.</summary>
    public event Action<AppPage>? PageChanged;

    /// <summary>Raised when an internal transition should whoosh the shell particle field.</summary>
    public event Action<double>? ParticleWhooshRequested;

    /// <summary>Shell navigation hook so internal transitions can cross tab hosts.</summary>
    public Func<AppPage, bool, Task>? NavigationRequested { get; set; }

    // ------------------------------------------------------------------ shell entry points

    /// <summary>Inspects a path from the command line, a drop or a cross-tab request.</summary>
    public async Task LoadAndInspectPath(string path) => await ScanPathAsync(path);

    /// <summary>Shift+Delete permanent deletion from the shell's key handler.</summary>
    public async Task DeletePermanentAsync()
        => await DeleteTargetAsync(permanent: true, askConfirmation: true);

    /// <summary>Resets the orb to its neutral idle state.</summary>
    public void ResetOrbState()
        => ApplyOrbState(
            OrbVisualState.Idle,
            "Drop a file or folder here",
            "or choose a target below to inspect locks");

    public void SetElevationIndicator(bool admin)
        => PrivilegeDot.Fill = (Brush)FindResource(admin ? "AccentEmeraldBrush" : "AccentAmberBrush");

    public void CancelPendingScan()
    {
        _scanCts?.Cancel();
        _scanCts?.Dispose();
        _scanCts = null;
    }

    // ------------------------------------------------------------------ page transitions

    public void ShowPageImmediate(AppPage page)
    {
        if (page is not (AppPage.Home or AppPage.Results or AppPage.Inspector))
        {
            return;
        }

        PageHome.Visibility = page == AppPage.Home ? Visibility.Visible : Visibility.Collapsed;
        PageResults.Visibility = page == AppPage.Results ? Visibility.Visible : Visibility.Collapsed;
        PageInspector.Visibility = page == AppPage.Inspector ? Visibility.Visible : Visibility.Collapsed;

        _currentPage = page;
    }

    public async Task ShowPageAsync(AppPage page, bool animate = true)
    {
        if (page is not (AppPage.Home or AppPage.Results or AppPage.Inspector))
        {
            return;
        }

        if (_currentPage == page)
        {
            return;
        }

        if (_navigating)
        {
            return;
        }

        FrameworkElement oldPage = ElementFor(_currentPage);
        FrameworkElement newPage = ElementFor(page);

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
                bool forward = (int)page > (int)_currentPage;
                double direction = forward ? 1 : -1;

                ParticleWhooshRequested?.Invoke(direction);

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

            _currentPage = page;
            PageChanged?.Invoke(page);
        }
        finally
        {
            _navigating = false;
        }
    }

    private FrameworkElement ElementFor(AppPage page) => page switch
    {
        AppPage.Results => PageResults,
        AppPage.Inspector => PageInspector,
        _ => PageHome
    };

    private Task GoToAsync(AppPage page, bool animate = true)
        => NavigationRequested is null
            ? ShowPageAsync(page, animate)
            : NavigationRequested(page, animate);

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

    // ------------------------------------------------------------------ target selection

    private async void BrowseFile_Click(object sender, RoutedEventArgs e)
    {
        Window? owner = Window.GetWindow(this);

        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select a file to inspect",
            CheckFileExists = true,
            Multiselect = false,
            Filter = "All files (*.*)|*.*"
        };

        bool? accepted = owner is null ? dialog.ShowDialog() : dialog.ShowDialog(owner);

        if (accepted == true)
        {
            await ScanPathAsync(dialog.FileName);
        }
    }

    private async void BrowseFolder_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel)
        {
            return;
        }

        using var dialog = new System.Windows.Forms.FolderBrowserDialog
        {
            Description = "Select a folder to inspect",
            UseDescriptionForTitle = true,
            ShowNewFolderButton = false,
            SelectedPath = Directory.Exists(viewModel.TargetPath) ? viewModel.TargetPath : string.Empty
        };

        if (dialog.ShowDialog() == System.Windows.Forms.DialogResult.OK)
        {
            await ScanPathAsync(dialog.SelectedPath);
        }
    }

    // ------------------------------------------------------------------ scanning

    private async Task ScanPathAsync(string path)
    {
        if (DataContext is not MainViewModel viewModel)
        {
            return;
        }

        if (viewModel.IsBusy)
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

        viewModel.SetTarget(target);
        viewModel.SelectedLock = null;
        viewModel.LastResult = null;
        viewModel.ClearLocks();
        viewModel.ScanMetaText = string.Empty;
        viewModel.IsBusy = true;
        viewModel.IsScanning = true;
        viewModel.StatusText = "Starting lock analysis...";

        ViewModel.TargetPath = target;
        ViewModel.IsBusy = true;

        await GoToAsync(AppPage.Home);
        ApplyOrbState(OrbVisualState.Scanning, "Scanning for locks...", "Starting lock analysis...");

        try
        {
            var progress = new Progress<string>(message =>
            {
                viewModel.StatusText = message;

                if (viewModel.OrbState == OrbVisualState.Scanning)
                {
                    viewModel.OrbSubtitle = message;
                }
            });

            ScanResult result = await _detector.ScanPathAsync(target, progress, token);

            if (token.IsCancellationRequested)
            {
                return;
            }

            viewModel.LastResult = result;
            viewModel.SetLocks(result.Processes);
            viewModel.ScanMetaText = BuildScanMeta(result);

            if (result.HasLocks)
            {
                string noun = result.Processes.Count == 1 ? "process" : "processes";
                ApplyOrbState(
                    OrbVisualState.Locked,
                    $"{result.Processes.Count} {noun} locking this target",
                    "Choose a process to inspect, or unlock everything at once.");

                viewModel.StatusText = $"{result.Processes.Count} lock owner(s) found.";
                await GoToAsync(AppPage.Results);
            }
            else if (result.ProbeLocked)
            {
                ApplyOrbState(
                    OrbVisualState.Warning,
                    "A lock exists, but its owner is hidden",
                    "Restart as Administrator for kernel visibility, or schedule a reboot delete.");

                viewModel.StatusText = "Sharing violation detected without a named owner.";
                ShowToast(viewModel.StatusText, StatusKind.Warning);

                if (viewModel.IsSubPage)
                {
                    await GoToAsync(AppPage.Home);
                }
            }
            else
            {
                ApplyOrbState(
                    OrbVisualState.Unlocked,
                    "No active locks found",
                    "This target is free. You can delete it right now.");

                viewModel.StatusText = "No locks found — the target is free.";
                ShowToast(viewModel.StatusText, StatusKind.Success);

                if (viewModel.IsSubPage)
                {
                    await GoToAsync(AppPage.Home);
                }
            }
        }
        catch (OperationCanceledException)
        {
            viewModel.StatusText = "Scan cancelled.";
            ApplyOrbState(OrbVisualState.Idle, "Scan cancelled", "Drop a file or folder to try again.");
        }
        catch (Exception ex)
        {
            viewModel.StatusText = "Scan failed: " + ex.Message;
            ApplyOrbState(OrbVisualState.Warning, "Scan failed", ex.Message);
            ShowToast("Scan failed: " + ex.Message, StatusKind.Error);
        }
        finally
        {
            viewModel.IsScanning = false;
            viewModel.IsBusy = false;
            ViewModel.IsBusy = false;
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
        if (DataContext is not MainViewModel viewModel)
        {
            return;
        }

        viewModel.OrbState = state;
        viewModel.OrbTitle = title;
        viewModel.OrbSubtitle = subtitle;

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

        bool canViewLocks = state == OrbVisualState.Locked && viewModel.HasLocks;
        OrbViewLocksButton.Visibility = canViewLocks ? Visibility.Visible : Visibility.Collapsed;

        bool canDelete = state == OrbVisualState.Unlocked &&
                         viewModel.HasTarget &&
                         PathExists(viewModel.TargetPath);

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
        => await GoToAsync(AppPage.Results);

    // ------------------------------------------------------------------ results actions

    private async void Rescan_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel)
        {
            return;
        }

        if (!viewModel.IsBusy && PathExists(viewModel.TargetPath))
        {
            await ScanPathAsync(viewModel.TargetPath);
        }
    }

    private async void LockCard_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel)
        {
            return;
        }

        if (sender is Button { Tag: LockedProcessInfo info })
        {
            viewModel.SelectedLock = info;
            await GoToAsync(AppPage.Inspector);
        }
    }

    private async void UnlockAll_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel)
        {
            return;
        }

        if (viewModel.IsBusy)
        {
            return;
        }

        string path = viewModel.TargetPath;

        if (!PathExists(path))
        {
            ShowToast("Choose an existing file or folder first.", StatusKind.Warning);
            return;
        }

        List<LockedProcessInfo> locks = viewModel.Locks.ToList();

        if (locks.Count == 0)
        {
            await DeleteTargetAsync(permanent: false, askConfirmation: !viewModel.Settings.SendToRecycleBin);
            return;
        }

        viewModel.IsBusy = true;
        bool removed = false;

        try
        {
            List<LockedProcessInfo> closable = locks.Where(info => info.CanCloseHandle).ToList();

            if (closable.Count > 0)
            {
                foreach (LockedProcessInfo info in closable)
                {
                    viewModel.StatusText = $"Closing file handles inside {info.DisplayName}...";
                    OperationOutcome closeOutcome = await _handleCloser.CloseSpecificHandlesAsync(info);
                    viewModel.StatusText = closeOutcome.Message;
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
                    detail: service.Name);

                Window? owner = Window.GetWindow(this);
                if (owner is not null)
                {
                    serviceConfirm.Owner = owner;
                }

                if (serviceConfirm.ShowDialog() == true)
                {
                    viewModel.StatusText = $"Stopping {service.Name}...";
                    OperationOutcome stopOutcome = await _handleCloser.StopServiceAsync(serviceOwner, service);
                    viewModel.StatusText = stopOutcome.Message;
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

                if (viewModel.Settings.ConfirmBeforeKill)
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
                        detail: detail);

                    Window? owner = Window.GetWindow(this);
                    if (owner is not null)
                    {
                        killConfirm.Owner = owner;
                    }

                    approved = killConfirm.ShowDialog() == true;
                }

                if (approved)
                {
                    viewModel.StatusText = "Terminating locking processes...";
                    OperationOutcome killOutcome = await _handleCloser.TerminateAllProcessesAsync(killable);
                    viewModel.StatusText = killOutcome.Message;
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

            viewModel.StatusText = deleteOutcome.Message;
            ShowToast(deleteOutcome.Message, StatusKind.Error);

            var rebootConfirm = new ConfirmDialog(
                "Still locked after unlock",
                "The target is still held by the kernel or a protected component. " +
                "Schedule it for deletion during the next Windows reboot? This requires Administrator rights.",
                "Schedule reboot delete",
                danger: false,
                detail: path);

            Window? rebootOwner = Window.GetWindow(this);
            if (rebootOwner is not null)
            {
                rebootConfirm.Owner = rebootOwner;
            }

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
            viewModel.IsBusy = false;

            if (!removed && PathExists(path))
            {
                await ScanPathAsync(path);
            }
        }
    }

    private async void ScheduleReboot_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel)
        {
            return;
        }

        string path = viewModel.TargetPath;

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
            detail: path);

        Window? owner = Window.GetWindow(this);
        if (owner is not null)
        {
            confirm.Owner = owner;
        }

        if (confirm.ShowDialog() != true)
        {
            return;
        }

        viewModel.IsBusy = true;

        try
        {
            viewModel.StatusText = "Scheduling deletion on the next reboot...";
            OperationOutcome outcome = await Task.Run(() => FileOperations.ScheduleDeleteOnReboot(path));
            ShowToast(outcome.Message, outcome.Success ? StatusKind.Success : StatusKind.Error);
        }
        finally
        {
            viewModel.IsBusy = false;
        }
    }

    // ------------------------------------------------------------------ report export

    private void CopyLockReport_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel || viewModel.LastResult is not ScanResult result)
        {
            ShowToast("Run a lock scan first.", StatusKind.Warning);
            return;
        }

        try
        {
            string report = DiagnosticReportService.BuildDeleteFixTextReport(
                result,
                viewModel.TargetPath,
                viewModel.IsAdmin,
                viewModel.PrivilegeText);

            Clipboard.SetText(report);
            ShowToast("Lock diagnostic report copied to clipboard.", StatusKind.Success);
        }
        catch (Exception ex)
        {
            ShowToast("Could not copy the report: " + ex.Message, StatusKind.Error);
        }
    }

    private async void ExportLockReport_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel || viewModel.LastResult is not ScanResult result)
        {
            ShowToast("Run a lock scan first.", StatusKind.Warning);
            return;
        }

        string target = string.IsNullOrWhiteSpace(viewModel.TargetPath)
            ? result.TargetPath
            : viewModel.TargetPath;

        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            Title = "Export DeleteFix Diagnostic Report",
            Filter = "Text Report (*.txt)|*.txt|JSON Report (*.json)|*.json",
            DefaultExt = ".txt",
            AddExtension = true,
            FileName = DiagnosticReportService.BuildSuggestedFileName("CoreFixKit_DeleteFix", target, "txt")
        };

        if (dialog.ShowDialog(Window.GetWindow(this)) != true)
        {
            return;
        }

        try
        {
            string content = Path.GetExtension(dialog.FileName).Equals(".json", StringComparison.OrdinalIgnoreCase)
                ? DiagnosticReportService.BuildDeleteFixJsonReport(result, target, viewModel.IsAdmin, viewModel.PrivilegeText)
                : DiagnosticReportService.BuildDeleteFixTextReport(result, target, viewModel.IsAdmin, viewModel.PrivilegeText);

            await File.WriteAllTextAsync(dialog.FileName, content, new UTF8Encoding(false));
            ShowToast($"Report saved: {Path.GetFileName(dialog.FileName)}", StatusKind.Success);
        }
        catch (Exception ex)
        {
            ShowToast("Could not save the report: " + ex.Message, StatusKind.Error);
        }
    }

    // ------------------------------------------------------------------ page 1 delete

    private async void HomeDeleteNow_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel)
        {
            return;
        }

        await DeleteTargetAsync(permanent: false, askConfirmation: !viewModel.Settings.SendToRecycleBin);
    }

    private async void HomeDeletePermanent_Click(object sender, RoutedEventArgs e)
        => await DeleteTargetAsync(permanent: true, askConfirmation: true);

    private async Task<bool> DeleteTargetAsync(bool permanent, bool askConfirmation)
    {
        if (DataContext is not MainViewModel viewModel)
        {
            return false;
        }

        string path = viewModel.TargetPath;

        if (!PathExists(path))
        {
            ShowToast("The target no longer exists.", StatusKind.Warning);
            return false;
        }

        if (askConfirmation)
        {
            bool destructive = permanent || !viewModel.Settings.SendToRecycleBin;

            var confirm = new ConfirmDialog(
                permanent ? "Permanently delete target" : "Delete target",
                permanent
                    ? "The target will be deleted permanently. This cannot be undone."
                    : viewModel.Settings.SendToRecycleBin
                        ? "The target will be moved to the Recycle Bin."
                        : "Send to Recycle Bin is off, so the target will be deleted permanently.",
                destructive ? "Delete permanently" : "Move to Recycle Bin",
                danger: destructive,
                detail: path);

            Window? owner = Window.GetWindow(this);
            if (owner is not null)
            {
                confirm.Owner = owner;
            }

            if (confirm.ShowDialog() != true)
            {
                return false;
            }
        }

        bool wasBusy = viewModel.IsBusy;
        viewModel.IsBusy = true;

        try
        {
            viewModel.StatusText = permanent ? "Deleting the target permanently..." : "Deleting the target...";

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
            viewModel.IsBusy = wasBusy;
        }
    }

    private Task<OperationOutcome> DeleteWithSettingsAsync(string path)
        => DataContext is MainViewModel { Settings.SendToRecycleBin: true }
            ? FileOperations.MoveToRecycleBinAsync(path)
            : FileOperations.ForceDeletePermanentAsync(path);

    private void HandleTargetRemoved(string message)
    {
        if (DataContext is not MainViewModel viewModel)
        {
            return;
        }

        viewModel.ClearLocks();
        viewModel.SelectedLock = null;
        viewModel.LastResult = null;
        viewModel.ClearTarget();
        viewModel.StatusText = message;

        ApplyOrbState(
            OrbVisualState.Unlocked,
            "Target deleted",
            "Drop another file or folder to inspect its locks.");

        ShowToast(message, StatusKind.Success);
        _ = GoToAsync(AppPage.Home);
    }

    // ------------------------------------------------------------------ inspector actions

    private void CopyPath_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel)
        {
            return;
        }

        string? path = viewModel.SelectedLock?.ExecutablePath;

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
        if (DataContext is not MainViewModel viewModel)
        {
            return;
        }

        LockedProcessInfo? selected = viewModel.SelectedLock;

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
            detail: string.Join(Environment.NewLine, selected.LockedFiles.Take(8)));

        Window? owner = Window.GetWindow(this);
        if (owner is not null)
        {
            confirm.Owner = owner;
        }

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
        if (DataContext is not MainViewModel viewModel)
        {
            return;
        }

        LockedProcessInfo? selected = viewModel.SelectedLock;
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
            detail: service.Name);

        Window? owner = Window.GetWindow(this);
        if (owner is not null)
        {
            confirm.Owner = owner;
        }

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
        if (DataContext is not MainViewModel viewModel)
        {
            return;
        }

        LockedProcessInfo? selected = viewModel.SelectedLock;

        if (selected is null)
        {
            return;
        }

        if (selected.IsProtected)
        {
            ShowToast("Terminating a critical process is blocked to prevent a BSOD.", StatusKind.Warning);
            return;
        }

        if (viewModel.Settings.ConfirmBeforeKill)
        {
            var confirm = new ConfirmDialog(
                "Terminate locking process",
                $"{selected.DisplayName} (PID {selected.ProcessId}) will be terminated. " +
                "Any unsaved work in that application will be lost.",
                "Kill process",
                danger: true,
                detail: selected.WindowTitle);

            Window? owner = Window.GetWindow(this);
            if (owner is not null)
            {
                confirm.Owner = owner;
            }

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
        if (DataContext is not MainViewModel viewModel)
        {
            return;
        }

        string? path = viewModel.SelectedLock?.ExecutablePath;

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
        if (DataContext is not MainViewModel viewModel)
        {
            return;
        }

        if (viewModel.IsBusy)
        {
            return;
        }

        string path = viewModel.TargetPath;
        viewModel.IsBusy = true;
        viewModel.StatusText = busyText;

        OperationOutcome outcome;

        try
        {
            outcome = await operation();
        }
        catch (Exception ex)
        {
            viewModel.IsBusy = false;
            ShowToast("Action failed: " + ex.Message, StatusKind.Error);
            return;
        }

        viewModel.IsBusy = false;
        ShowToast(outcome.Message, outcome.Success ? StatusKind.Success : StatusKind.Error);

        if (outcome.Success && PathExists(path))
        {
            await Task.Delay(180);
            await ScanPathAsync(path);
        }
    }

    // ------------------------------------------------------------------ helpers

    private void ShowToast(string message, StatusKind kind)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return;
        }

        ToastRequested?.Invoke(message, kind);
    }

    private void ShowInformation(string title, string message)
    {
        Window? owner = Window.GetWindow(this);

        if (owner is null)
        {
            MessageBox.Show(message, title, MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        MessageBox.Show(owner, message, title, MessageBoxButton.OK, MessageBoxImage.Information);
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
}

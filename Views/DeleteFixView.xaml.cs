using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using WhyCantIDelete.Dialogs;
using WhyCantIDelete.Models;
using WhyCantIDelete.Services;
using WhyCantIDelete.ViewModels;
using WhyCantIDelete.Services.Localization;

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
    private int _completedScans;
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

    public FrameworkElement EvidencePageElement => PageEvidence;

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
            Loc.T("Drop a file or folder here"),
            Loc.T("or choose a target below to inspect locks"));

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
        if (page is not (AppPage.Home or AppPage.Results or AppPage.Inspector or AppPage.Evidence))
        {
            return;
        }

        PageHome.Visibility = page == AppPage.Home ? Visibility.Visible : Visibility.Collapsed;
        PageResults.Visibility = page == AppPage.Results ? Visibility.Visible : Visibility.Collapsed;
        PageInspector.Visibility = page == AppPage.Inspector ? Visibility.Visible : Visibility.Collapsed;
        PageEvidence.Visibility = page == AppPage.Evidence ? Visibility.Visible : Visibility.Collapsed;

        _currentPage = page;
    }

    public async Task ShowPageAsync(AppPage page, bool animate = true)
    {
        if (page is not (AppPage.Home or AppPage.Results or AppPage.Inspector or AppPage.Evidence))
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
        AppPage.Evidence => PageEvidence,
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
            Title = Loc.T("Select a file to inspect"),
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
            Description = Loc.T("Select a folder to inspect"),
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
            ShowToast(Loc.T("The path does not exist: ") + target, StatusKind.Error);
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
        viewModel.StatusText = Loc.T("Starting lock analysis...");

        ViewModel.TargetPath = target;
        ViewModel.IsBusy = true;

        await GoToAsync(AppPage.Home);
        ApplyOrbState(OrbVisualState.Scanning, Loc.T("Scanning for locks..."), Loc.T("Starting lock analysis..."));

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
            string scanLabel = _completedScans++ == 0 ? Loc.T("First scan") : Loc.T("Rescan");
            viewModel.ScanMetaText = BuildScanMeta(result, scanLabel);
            viewModel.RefreshEvidence();

            if (result.HasLocks)
            {
                string noun = result.Processes.Count == 1 ? "process" : "processes";
                ApplyOrbState(
                    OrbVisualState.Locked,
                    $"{result.Processes.Count} {noun} locking this target",
                    Loc.T("Choose a process to inspect, or use the primary action below."));
                viewModel.StatusText = $"{result.Processes.Count} lock owner(s) found.";
                await GoToAsync(AppPage.Results);
            }
            else if (result.ProbeLocked)
            {
                viewModel.SetRequiresProcessTreeMode(true);
                ApplyOrbState(
                    OrbVisualState.Warning,
                    Loc.T("A lock exists, but its owner is hidden"),
                    Loc.T("Exclusive access was denied by a sharing violation; no owner was verified."));
                viewModel.StatusText = Loc.T("Sharing violation detected without a named owner.");
                ShowToast(viewModel.StatusText, StatusKind.Warning);
                if (viewModel.IsSubPage)
                {
                    await GoToAsync(AppPage.Home);
                }
            }
            else if (result.IsIndeterminate)
            {
                ApplyOrbState(OrbVisualState.Warning, Loc.T("Lock status is indeterminate"), Loc.T("Some access checks or scan layers were incomplete."));
                viewModel.StatusText = Loc.T("No owner verified. ") + result.ProbeErrorText;
                ShowToast(viewModel.StatusText, StatusKind.Warning);
                if (viewModel.IsSubPage) await GoToAsync(AppPage.Home);
            }
            else
            {
                ApplyOrbState(
                    OrbVisualState.Unlocked,
                    Loc.T("No active locks found"),
                    Loc.T("This target appears free. You can delete it now."));
                viewModel.StatusText = Loc.T("No locks found — the target appears free.");
                ShowToast(viewModel.StatusText, StatusKind.Success);
                if (viewModel.IsSubPage)
                {
                    await GoToAsync(AppPage.Home);
                }
            }
        }
        catch (OperationCanceledException)
        {
            viewModel.StatusText = Loc.T("Scan cancelled.");
            ApplyOrbState(OrbVisualState.Idle, Loc.T("Scan cancelled"), Loc.T("Drop a file or folder to try again."));
        }
        catch (Exception ex)
        {
            viewModel.StatusText = Loc.T("Scan failed: ") + ex.Message;
            ApplyOrbState(OrbVisualState.Warning, Loc.T("Scan failed"), ex.Message);
            ShowToast(Loc.T("Scan failed: ") + ex.Message, StatusKind.Error);
        }
        finally
        {
            viewModel.IsScanning = false;
            viewModel.IsBusy = false;
            ViewModel.IsBusy = false;
        }
    }

    private static string BuildScanMeta(ScanResult result, string label)
    {
        var parts = new System.Collections.Generic.List<string>
        {
            label,
            result.TargetIsDirectory ? $"{result.FilesScanned} files" : Loc.T("1 file"),
            $"{result.Duration.TotalSeconds:0.0}s"
        };

        double seconds = result.Duration.TotalSeconds;
        if (seconds > 0.02 && result.FilesScanned >= 5)
        {
            parts.Add($"{result.FilesScanned / seconds:0} files/s");
        }

        if (result.DeepScanPerformed) parts.Add(Loc.T("NT handles"));
        if (result.ModuleScanPerformed) parts.Add(Loc.T("modules"));
        if (result.CwdScanPerformed) parts.Add("CWD");
        if (result.ServiceScanPerformed) parts.Add(Loc.T("services"));

        if (result.IsIndeterminate) parts.Add(Loc.T("Partial / indeterminate"));
        if (result.Warnings.Count > 0) parts.Add(string.Join(" | ", result.Warnings));
        if (result.ProbeErrorCode != 0) parts.Add(result.ProbeErrorText);
        if (result.ProbeDeleteBlocked) parts.Add(result.ProbeDeleteText);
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

        OrbIconLock.Visibility = state is OrbVisualState.Idle or OrbVisualState.Locked ? Visibility.Visible : Visibility.Collapsed;
        OrbIconCheck.Visibility = state == OrbVisualState.Unlocked ? Visibility.Visible : Visibility.Collapsed;
        OrbIconSearch.Visibility = state == OrbVisualState.Scanning ? Visibility.Visible : Visibility.Collapsed;
        OrbIconWarn.Visibility = state == OrbVisualState.Warning ? Visibility.Visible : Visibility.Collapsed;

        OrbIconLock.Fill = accent;
        OrbIconSearch.Stroke = accent;
        OrbIconWarn.Stroke = accent;

        bool canViewLocks = state == OrbVisualState.Locked && viewModel.HasLocks;
        OrbViewLocksButton.Visibility = canViewLocks ? Visibility.Visible : Visibility.Collapsed;

        bool canDelete = (state == OrbVisualState.Unlocked || state == OrbVisualState.Warning) &&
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

    private void StartStoryboard(Storyboard? storyboard) => storyboard?.Begin(this, true);

    private static RadialGradientBrush CreateHalo(Color color)
    {
        var brush = new RadialGradientBrush();
        brush.GradientStops.Add(new GradientStop(color, 0));
        brush.GradientStops.Add(new GradientStop(Color.FromArgb(0x66, color.R, color.G, color.B), 0.5));
        brush.GradientStops.Add(new GradientStop(Color.FromArgb(0x00, color.R, color.G, color.B), 1));
        brush.Freeze();
        return brush;
    }

    private async void OrbViewLocks_Click(object sender, RoutedEventArgs e) => await GoToAsync(AppPage.Results);

    // ------------------------------------------------------------------ evidence page

    private async void EvidenceOpen_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel || viewModel.LastResult is null)
        {
            return;
        }

        viewModel.RefreshEvidence();
        await GoToAsync(AppPage.Evidence);
    }

    private async void EvidenceBack_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel) return;
        await GoToAsync(viewModel.HasLocks ? AppPage.Results : AppPage.Home);
    }

    private void CopyEvidence_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel) return;

        try
        {
            Clipboard.SetText(viewModel.BuildEvidenceText());
            ShowToast(Loc.T("Scan evidence copied."), StatusKind.Success);
        }
        catch (Exception ex)
        {
            ShowToast(Loc.T("Could not copy the evidence: ") + ex.Message, StatusKind.Error);
        }
    }

    // ------------------------------------------------------------------ results actions

    private async void Rescan_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel) return;
        if (!viewModel.IsBusy && PathExists(viewModel.TargetPath))
        {
            await ScanPathAsync(viewModel.TargetPath);
        }
    }

    private async void LockCard_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel) return;
        if (sender is Button { Tag: LockedProcessInfo info })
        {
            viewModel.SelectedLock = info;
            await GoToAsync(AppPage.Inspector);
        }
    }

    private async void UnlockAll_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel) return;
        if (viewModel.IsBusy) return;

        string path = viewModel.TargetPath;
        if (!PathExists(path))
        {
            ShowToast(Loc.T("Choose an existing file or folder first."), StatusKind.Warning);
            return;
        }

        if (CriticalProcessGuard.IsProtectedSystemPath(path))
        {
            ShowToast(Loc.T("Protected Windows OS path cannot be deleted or scheduled for boot deletion"), StatusKind.Error);
            return;
        }

        var locks = viewModel.Locks.ToList();
        if (locks.Count == 0)
        {
            await DeleteTargetAsync(permanent: false, askConfirmation: !viewModel.Settings.SendToRecycleBin);
            return;
        }

        bool allProtected = locks.Count > 0 && locks.All(l => l.IsProtected);
        if (allProtected)
        {
            ShowToast(Loc.T("All locking processes are protected (Critical Windows OS / Kernel Anti-Cheat). Kill Process Tree is disabled."), StatusKind.Warning);
            if (!CriticalProcessGuard.IsProtectedSystemPath(path))
            {
                ShowToast(Loc.T("Schedule Reboot Delete is available for this non-OS path."), StatusKind.Info);
            }
            return;
        }

        bool treeMode = viewModel.RequiresProcessTreeMode || locks.Any(l => l.RequiresProcessTreeKill);
        viewModel.IsBusy = true;
        bool removed = false;

        try
        {
            // If explorer.exe itself directly holds the lock, close matching windows instead of killing explorer.
            if (await TryHandleExplorerOnlyLocksAsync(path, locks))
            {
                OperationOutcome deleteOutcome = await DeleteWithSettingsAsync(path);
                if (deleteOutcome.Success)
                {
                    HandleTargetRemoved(deleteOutcome.Message);
                    removed = true;
                }
                else if (IsSharingViolationOutcome(deleteOutcome))
                {
                    await TryEscalateSharingViolationAsync(path, deleteOutcome.Message);
                }
                else
                {
                    ShowToast(deleteOutcome.Message, StatusKind.Error);
                }

                return;
            }

            if (!treeMode)
            {
                removed = await TryUnlockAndDeleteAsync(path, locks);
            }
            else
            {
                removed = await TryKillTreeAndDeleteAsync(path, locks);
            }

            if (!removed && PathExists(path) && IsSharingViolationOutcomeSafe(viewModel.StatusText))
            {
                await TryEscalateSharingViolationAsync(path, viewModel.StatusText);
            }
        }
        finally
        {
            viewModel.IsBusy = false;
            if (!removed && PathExists(path) && !viewModel.IsScanning)
            {
                await ScanPathAsync(path);
            }
        }
    }

    private async Task<bool> TryUnlockAndDeleteAsync(string path, System.Collections.Generic.List<LockedProcessInfo> locks)
    {
        if (DataContext is not MainViewModel viewModel) return false;

        var closable = locks.Where(i => i.CanCloseHandle).ToList();
        if (closable.Count > 0)
        {
            bool anyFailed = false;
            foreach (LockedProcessInfo info in closable)
            {
                viewModel.StatusText = $"Closing file handles inside {info.DisplayName}...";
                OperationOutcome closeOutcome = await _handleCloser.CloseSpecificHandlesAsync(info);
                viewModel.StatusText = closeOutcome.Message;
                if (!closeOutcome.Success) anyFailed = true;
            }

            await Task.Delay(220);

            OperationOutcome deleteOutcome = await DeleteWithSettingsAsync(path);
            if (deleteOutcome.Success)
            {
                HandleTargetRemoved(deleteOutcome.Message);
                return true;
            }

            if (anyFailed || IsSharingViolationOutcome(deleteOutcome))
            {
                viewModel.SetRequiresProcessTreeMode(true);
                ShowToast(Loc.T("Handle close did not fully release the lock. Escalating to Kill Process Tree & Delete."), StatusKind.Warning);
                return await TryKillTreeAndDeleteAsync(path, locks);
            }

            viewModel.StatusText = deleteOutcome.Message;
            ShowToast(deleteOutcome.Message, StatusKind.Error);
            return false;
        }

        // No closable handles but handle-only mode requested; escalate.
        viewModel.SetRequiresProcessTreeMode(true);
        return await TryKillTreeAndDeleteAsync(path, locks);
    }

    private async Task<bool> TryKillTreeAndDeleteAsync(string path, System.Collections.Generic.List<LockedProcessInfo> locks)
    {
        if (DataContext is not MainViewModel viewModel) return false;

        if (CriticalProcessGuard.IsProtectedSystemPath(path))
        {
            ShowToast(Loc.T("Protected Windows OS path cannot be deleted or scheduled for boot deletion"), StatusKind.Error);
            return false;
        }

        // Handle explorer.exe direct locks by closing matching windows (never kill explorer.exe).
        if (await TryHandleExplorerOnlyLocksAsync(path, locks))
        {
            OperationOutcome del = await DeleteWithSettingsAsync(path);
            if (del.Success) { HandleTargetRemoved(del.Message); return true; }
            if (IsSharingViolationOutcome(del)) { await TryEscalateSharingViolationAsync(path, del.Message); return false; }
            ShowToast(del.Message, StatusKind.Error);
        }

        bool allProtected = locks.Count > 0 && locks.All(l => l.IsProtected);
        if (allProtected)
        {
            ShowToast(Loc.T("All locking processes are protected (Critical Windows OS / Kernel Anti-Cheat). Kill Process Tree is disabled."), StatusKind.Warning);
            if (!CriticalProcessGuard.IsProtectedSystemPath(path))
            {
                await PromptScheduleRebootDeleteAsync(path, Loc.T("Protected lock owners detected"));
            }
            return false;
        }

        // Optionally stop services first if helpful
        LockedProcessInfo? serviceOwner = locks.FirstOrDefault(info => info.CanStopService);
        ServiceInfo? service = serviceOwner?.SingleStoppableService;
        if (serviceOwner is not null && service is not null)
        {
            var serviceConfirm = new ConfirmDialog(
                Loc.T("Stop Windows service before process-tree termination"),
                $"Stop \"{service.Label}\" hosted by {serviceOwner.DisplayName} (PID {serviceOwner.ProcessId}) and retry deletion?",
                Loc.T("Stop service & continue"),
                danger: true,
                detail: service.Name);
            Window? owner = Window.GetWindow(this);
            if (owner is not null) serviceConfirm.Owner = owner;
            if (serviceConfirm.ShowDialog() == true)
            {
                viewModel.StatusText = $"Stopping {service.Name}...";
                OperationOutcome stopOutcome = await _handleCloser.StopServiceAsync(serviceOwner, service);
                ShowToast(stopOutcome.Message, stopOutcome.Success ? StatusKind.Success : StatusKind.Error);
                if (stopOutcome.Success)
                {
                    OperationOutcome afterStop = await DeleteWithSettingsAsync(path);
                    if (afterStop.Success) { HandleTargetRemoved(afterStop.Message); return true; }
                }
                await ScanPathAsync(path);
                return false;
            }
        }

        var killable = locks.Where(i => (i.CanKill || i.RequiresProcessTreeKill) && !i.IsProtected)
            .GroupBy(i => i.ProcessId).Select(g => g.First()).ToList();
        if (killable.Count == 0)
        {
            ShowToast(Loc.T("No safe, non-protected process could be terminated. Consider Schedule Reboot Delete."), StatusKind.Warning);
            if (!CriticalProcessGuard.IsProtectedSystemPath(path))
            {
                await PromptScheduleRebootDeleteAsync(path, Loc.T("No terminable process available"));
            }
            return false;
        }

        var terminationPlan = await Task.Run(() => ProcessTreeService.PrepareTermination(killable));
        if (terminationPlan.Error is not null)
        {
            ShowToast(terminationPlan.Error, StatusKind.Warning);
            return false;
        }
        if (viewModel.Settings.ConfirmBeforeKill)
        {
            string detail = terminationPlan.Description;
            var confirm = new ConfirmDialog(
                Loc.T("Kill process tree(s) and delete"),
                Loc.T("The full process tree(s) for locking processes will be suspended and terminated before deletion. ") +
                Loc.T("Watchdog/child processes will be included (except protected shells/system processes). Unsaved work may be lost."),
                Loc.T("Kill Process Tree & Delete"),
                danger: true,
                detail: detail);
            Window? owner = Window.GetWindow(this);
            if (owner is not null) confirm.Owner = owner;
            if (confirm.ShowDialog() != true) return false;
        }

        viewModel.StatusText = Loc.T("Suspending and terminating locking process tree(s)...");
        OperationOutcome killOutcome = await _handleCloser.TerminateProcessTreeAsync(terminationPlan);
        if (killOutcome.RequiresRestartAsAdmin)
        {
            await HandleRestartAsAdminRequiredAsync(killOutcome.Message);
            return false;
        }
        ShowToast(killOutcome.Message, killOutcome.Success ? StatusKind.Success : StatusKind.Warning);
        if (!killOutcome.Success) return false;

        await Task.Delay(250);
        viewModel.StatusText = Loc.T("Deleting target after process-tree termination...");
        OperationOutcome deleteOutcome = await DeleteWithSettingsAsync(path);
        if (deleteOutcome.Success)
        {
            HandleTargetRemoved(deleteOutcome.Message);
            return true;
        }

        if (deleteOutcome.IsProtectedSystemPathBlocked)
        {
            ShowToast(deleteOutcome.Message, StatusKind.Error);
            return false;
        }

        if (IsSharingViolationOutcome(deleteOutcome))
        {
            await TryEscalateSharingViolationAsync(path, deleteOutcome.Message);
            return false;
        }

        viewModel.StatusText = deleteOutcome.Message;
        ShowToast(deleteOutcome.Message, StatusKind.Error);

        if (!CriticalProcessGuard.IsProtectedSystemPath(path))
        {
            await PromptScheduleRebootDeleteAsync(path, Loc.T("Still locked after process-tree termination"));
        }

        return false;
    }

    private async void ScheduleReboot_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel) return;
        await PromptScheduleRebootDeleteAsync(viewModel.TargetPath, null);
    }

    // ------------------------------------------------------------------ page 1 delete

    private async void HomeDeleteNow_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel) return;
        await DeleteTargetAsync(permanent: false, askConfirmation: !viewModel.Settings.SendToRecycleBin);
    }

    private async void HomeDeletePermanent_Click(object sender, RoutedEventArgs e)
        => await DeleteTargetAsync(permanent: true, askConfirmation: true);

    /// <summary>
    /// Renames or moves the current target. This routes cross-volume moves through
    /// <see cref="FileOperations.MoveOrRenameAsync"/> so the staged, verified copy path is used.
    /// </summary>
    private async void HomeMove_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel) return;

        string path = viewModel.TargetPath;
        if (string.IsNullOrWhiteSpace(path) || !PathExists(path))
        {
            ShowToast(Loc.T("The target no longer exists."), StatusKind.Warning);
            return;
        }

        if (CriticalProcessGuard.IsProtectedSystemPath(path))
        {
            ShowToast(Loc.T("Protected Windows OS paths cannot be moved."), StatusKind.Error);
            return;
        }

        var dialog = new RenameMoveDialog(path, viewModel.TargetIsDirectory);
        Window? owner = Window.GetWindow(this);
        if (owner is not null) dialog.Owner = owner;
        if (dialog.ShowDialog() != true || string.IsNullOrWhiteSpace(dialog.NewPath)) return;

        string destination = dialog.NewPath;
        bool wasBusy = viewModel.IsBusy;
        viewModel.IsBusy = true;
        try
        {
            viewModel.StatusText = Loc.T("Moving the target...");
            OperationOutcome outcome = await FileOperations.MoveOrRenameAsync(path, destination);
            if (!outcome.Success)
            {
                viewModel.StatusText = outcome.Message;
                ShowToast(outcome.Message, StatusKind.Error);
                return;
            }

            viewModel.ClearLocks();
            viewModel.SelectedLock = null;
            viewModel.LastResult = null;
            viewModel.SetTarget(destination);
            viewModel.StatusText = outcome.Message;
            ShowToast(outcome.Message, StatusKind.Success);
            _ = GoToAsync(AppPage.Home);
        }
        catch (Exception ex)
        {
            ShowToast(Loc.T("Move/rename failed: ") + ex.Message, StatusKind.Error);
        }
        finally
        {
            viewModel.IsBusy = wasBusy;
        }
    }

    private async Task<bool> DeleteTargetAsync(bool permanent, bool askConfirmation)
    {
        if (DataContext is not MainViewModel viewModel) return false;
        string path = viewModel.TargetPath;
        if (!PathExists(path))
        {
            ShowToast(Loc.T("The target no longer exists."), StatusKind.Warning);
            return false;
        }

        if (CriticalProcessGuard.IsProtectedSystemPath(path))
        {
            ShowToast(Loc.T("Protected Windows OS path cannot be deleted or scheduled for boot deletion"), StatusKind.Error);
            return false;
        }

        if (askConfirmation)
        {
            bool destructive = permanent || !viewModel.Settings.SendToRecycleBin;
            var confirm = new ConfirmDialog(
                permanent ? Loc.T("Permanently delete target") : Loc.T("Delete target"),
                permanent
                    ? Loc.T("The target will be deleted permanently. This cannot be undone.")
                    : viewModel.Settings.SendToRecycleBin
                        ? Loc.T("The target will be moved to the Recycle Bin.")
                        : Loc.T("Send to Recycle Bin is off, so the target will be deleted permanently."),
                destructive ? Loc.T("Delete permanently") : Loc.T("Move to Recycle Bin"),
                danger: destructive,
                detail: path);
            Window? owner = Window.GetWindow(this);
            if (owner is not null) confirm.Owner = owner;
            if (confirm.ShowDialog() != true) return false;
        }

        bool wasBusy = viewModel.IsBusy;
        viewModel.IsBusy = true;
        try
        {
            viewModel.StatusText = permanent ? Loc.T("Deleting the target permanently...") : Loc.T("Deleting the target...");
            OperationOutcome outcome = permanent
                ? await FileOperations.ForceDeletePermanentAsync(path)
                : await DeleteWithSettingsAsync(path);

            if (!outcome.Success)
            {
                if (outcome.IsProtectedSystemPathBlocked)
                {
                    ShowToast(outcome.Message, StatusKind.Error);
                    return false;
                }
                if (IsSharingViolationOutcome(outcome))
                {
                    await TryEscalateSharingViolationAsync(path, outcome.Message);
                    return false;
                }
                ShowToast(outcome.Message, StatusKind.Error);
                return false;
            }

            HandleTargetRemoved(outcome.Message);
            return true;
        }
        catch (Exception ex)
        {
            if (FileOperations.IsSharingViolation(ex))
            {
                await TryEscalateSharingViolationAsync(path, ex.Message);
                return false;
            }
            ShowToast(Loc.T("Delete failed: ") + ex.Message, StatusKind.Error);
            return false;
        }
        finally
        {
            viewModel.IsBusy = wasBusy;
        }
    }

    private async Task<OperationOutcome> DeleteWithSettingsAsync(string path)
    {
        if (CriticalProcessGuard.IsProtectedSystemPath(path))
        {
            return new OperationOutcome
            {
                Success = false,
                Message = Loc.T("Protected Windows OS path cannot be deleted or scheduled for boot deletion"),
                IsProtectedSystemPathBlocked = true
            };
        }

        return DataContext is MainViewModel { Settings.SendToRecycleBin: true }
            ? await FileOperations.MoveToRecycleBinAsync(path)
            : await FileOperations.ForceDeletePermanentAsync(path);
    }

    private static bool IsSharingViolationOutcome(OperationOutcome outcome)
    {
        if (outcome.Success) return false;
        string m = outcome.Message ?? string.Empty;
        return m.Contains("in use", StringComparison.OrdinalIgnoreCase)
            || m.Contains("open in another program", StringComparison.OrdinalIgnoreCase)
            || m.Contains("sharing", StringComparison.OrdinalIgnoreCase)
            || m.Contains("ERROR_SHARING_VIOLATION", StringComparison.OrdinalIgnoreCase)
            || m.Contains("Win32 32", StringComparison.OrdinalIgnoreCase)
            || m.Contains("0x80070020", StringComparison.OrdinalIgnoreCase)
            || m.Contains("0x80070021", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsSharingViolationOutcomeSafe(string? message)
    {
        if (string.IsNullOrWhiteSpace(message)) return false;
        return message.Contains("sharing", StringComparison.OrdinalIgnoreCase)
            || message.Contains("in use", StringComparison.OrdinalIgnoreCase)
            || message.Contains("open in another program", StringComparison.OrdinalIgnoreCase);
    }

    private async Task<bool> TryEscalateSharingViolationAsync(string path, string reason)
    {
        if (DataContext is not MainViewModel viewModel) return false;

        ShowToast(Loc.T("Sharing violation detected. Running deep lock scan..."), StatusKind.Warning);
        viewModel.StatusText = Loc.T("Open in another program / sharing violation detected. Re-scanning locks...");
        viewModel.SetRequiresProcessTreeMode(true);

        await ScanPathAsync(path);

        if (!PathExists(path))
        {
            HandleTargetRemoved(Loc.T("The target was removed during escalation."));
            return true;
        }

        viewModel.SetRequiresProcessTreeMode(true);

        if (viewModel.HasLocks)
        {
            await GoToAsync(AppPage.Results);
            ShowToast(Loc.T("Locks detected. Use 'Kill Process Tree & Delete' to release and remove the target."), StatusKind.Warning);
            return false;
        }

        ApplyOrbState(
            OrbVisualState.Warning,
            Loc.T("Open in another program"),
            Loc.T("A kernel/protected process may be hiding its handle. Use 'Kill Process Tree & Delete' or schedule a reboot delete."));
        viewModel.StatusText = Loc.T("Open in another program: no visible lock owner. Kill Process Tree & Delete or Schedule Reboot Delete may be required.");
        await GoToAsync(AppPage.Home);
        ShowToast(Loc.T("Sharing violation persists with no visible owner. Try Schedule Reboot Delete."), StatusKind.Warning);
        return false;
    }

    private void HandleTargetRemoved(string message)
    {
        if (DataContext is not MainViewModel viewModel) return;

        viewModel.ClearLocks();
        viewModel.SelectedLock = null;
        viewModel.LastResult = null;
        viewModel.ClearTarget();
        viewModel.RefreshEvidence();
        viewModel.StatusText = message;

        ApplyOrbState(
            OrbVisualState.Unlocked,
            Loc.T("Target deleted"),
            Loc.T("Drop another file or folder to inspect its locks."));

        ShowToast(message, StatusKind.Success);
        _ = GoToAsync(AppPage.Home);
    }

    // ------------------------------------------------------------------ inspector actions

    private void CopyPath_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel) return;
        string? path = viewModel.SelectedLock?.ExecutablePath;
        if (string.IsNullOrWhiteSpace(path))
        {
            ShowToast(Loc.T("The executable path is unavailable for this process."), StatusKind.Warning);
            return;
        }
        try
        {
            Clipboard.SetText(path);
            ShowToast(Loc.T("Executable path copied."), StatusKind.Success);
        }
        catch (Exception ex)
        {
            ShowToast(Loc.T("Could not copy the path: ") + ex.Message, StatusKind.Error);
        }
    }

    private async void ContextualAction_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel) return;
        LockedProcessInfo? selected = viewModel.SelectedLock;
        if (selected is null) return;

        bool treeMode = viewModel.RequiresProcessTreeMode || selected.RequiresProcessTreeKill;
        if (treeMode)
        {
            await RunInspectorTreeKillAndDeleteAsync(selected);
        }
        else
        {
            await RunInspectorUnlockAsync(selected);
        }
    }

    private async Task RunInspectorUnlockAsync(LockedProcessInfo selected)
    {
        if (DataContext is not MainViewModel viewModel) return;

        if (selected.IsProtected)
        {
            ShowToast(Loc.T("Actions on a protected critical process are blocked."), StatusKind.Warning);
            return;
        }

        if (selected.SourceHandles.Count == 0)
        {
            string message = selected.LoadedModuleDetected
                ? Loc.T("Only a Loaded Module (DLL/EXE) lock was detected. Memory-mapped modules require process-tree termination.")
                : selected.CwdDetected
                    ? Loc.T("Only a Working Directory (CWD) lock was detected. Use Kill Process Tree & Delete.")
                    : Loc.T("No NT file handle was captured for this process.");
            ShowInformation(Loc.T("No closable file handle"), message);
            viewModel.SetRequiresProcessTreeMode(true);
            return;
        }

        var confirm = new ConfirmDialog(
            Loc.T("Unlock handle(s) and delete"),
            $"Close {selected.SourceHandles.Count} captured file handle(s) inside {selected.DisplayName} (PID {selected.ProcessId}) and retry deletion?",
            Loc.T("Unlock & Delete"),
            danger: false,
            detail: string.Join(Environment.NewLine, selected.LockedFiles.Take(8)));
        Window? owner = Window.GetWindow(this);
        if (owner is not null) confirm.Owner = owner;
        if (confirm.ShowDialog() != true) return;

        string path = viewModel.TargetPath;
        viewModel.IsBusy = true;
        try
        {
            viewModel.StatusText = Loc.T("Closing captured file handles...");
            OperationOutcome closeOutcome = await _handleCloser.CloseSpecificHandlesAsync(selected);
            ShowToast(closeOutcome.Message, closeOutcome.Success ? StatusKind.Success : StatusKind.Warning);

            if (!closeOutcome.Success)
            {
                viewModel.SetRequiresProcessTreeMode(true);
                await RunInspectorTreeKillAndDeleteAsync(selected);
                return;
            }

            await Task.Delay(220);
            OperationOutcome deleteOutcome = await DeleteWithSettingsAsync(path);
            if (deleteOutcome.Success)
            {
                HandleTargetRemoved(deleteOutcome.Message);
                return;
            }

            if (IsSharingViolationOutcome(deleteOutcome))
            {
                viewModel.SetRequiresProcessTreeMode(true);
                await RunInspectorTreeKillAndDeleteAsync(selected);
                return;
            }

            ShowToast(deleteOutcome.Message, StatusKind.Error);
            await ScanPathAsync(path);
        }
        finally
        {
            viewModel.IsBusy = false;
        }
    }

    private async Task RunInspectorTreeKillAndDeleteAsync(LockedProcessInfo selected)
    {
        if (DataContext is not MainViewModel viewModel) return;
        string path = viewModel.TargetPath;

        if (selected.IsProtected)
        {
            ShowToast(Loc.T("Terminating a protected critical process is blocked."), StatusKind.Warning);
            return;
        }

        var terminationPlan = await Task.Run(() => ProcessTreeService.PrepareTermination(new[] { selected }));
        if (terminationPlan.Error is not null)
        {
            ShowToast(terminationPlan.Error, StatusKind.Warning);
            return;
        }
        var confirm = new ConfirmDialog(
            Loc.T("Kill process tree and delete"),
            $"Suspend and terminate the full process tree for {selected.DisplayName} (PID {selected.ProcessId}) and delete the target?",
            Loc.T("Kill Process Tree & Delete"),
            danger: true,
            detail: terminationPlan.Description);
        Window? owner = Window.GetWindow(this);
        if (owner is not null) confirm.Owner = owner;
        if (confirm.ShowDialog() != true) return;

        viewModel.IsBusy = true;
        try
        {
            viewModel.StatusText = Loc.T("Suspending and terminating process tree...");
            OperationOutcome killOutcome = await _handleCloser.TerminateProcessTreeAsync(terminationPlan);
            if (killOutcome.RequiresRestartAsAdmin)
            {
                await HandleRestartAsAdminRequiredAsync(killOutcome.Message);
                return;
            }
            ShowToast(killOutcome.Message, killOutcome.Success ? StatusKind.Success : StatusKind.Warning);
            if (!killOutcome.Success) return;

            await Task.Delay(250);
            OperationOutcome deleteOutcome = await DeleteWithSettingsAsync(path);
            if (deleteOutcome.Success)
            {
                HandleTargetRemoved(deleteOutcome.Message);
                return;
            }

            if (deleteOutcome.IsProtectedSystemPathBlocked)
            {
                ShowToast(deleteOutcome.Message, StatusKind.Error);
                return;
            }

            if (IsSharingViolationOutcome(deleteOutcome))
            {
                await TryEscalateSharingViolationAsync(path, deleteOutcome.Message);
                return;
            }

            ShowToast(deleteOutcome.Message, StatusKind.Error);
            if (!CriticalProcessGuard.IsProtectedSystemPath(path))
            {
                await PromptScheduleRebootDeleteAsync(path, Loc.T("Still locked after process-tree termination"));
            }
            await ScanPathAsync(path);
        }
        finally
        {
            viewModel.IsBusy = false;
        }
    }

    private async void StopService_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel) return;
        LockedProcessInfo? selected = viewModel.SelectedLock;
        ServiceInfo? service = selected?.SingleStoppableService;
        if (selected is null || service is null)
        {
            ShowToast(Loc.T("No single stoppable service is attributed to this process."), StatusKind.Warning);
            return;
        }
        if (selected.IsKernelAntiCheatProtected)
        {
            ShowToast(Loc.T("Service actions on a kernel / anti-cheat protected process are blocked."), StatusKind.Warning);
            return;
        }

        var confirm = new ConfirmDialog(
            Loc.T("Stop Windows service"),
            $"Stop \"{service.Label}\" hosted by {selected.DisplayName} (PID {selected.ProcessId})?",
            Loc.T("Stop service"),
            danger: true,
            detail: service.Name);
        Window? owner = Window.GetWindow(this);
        if (owner is not null) confirm.Owner = owner;
        if (confirm.ShowDialog() != true) return;

        await RunInspectorActionAsync(
            $"Stopping Windows service {service.Name}...",
            () => _handleCloser.StopServiceAsync(selected, service));
    }

    private void OpenLocation_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel) return;
        string? path = viewModel.SelectedLock?.ExecutablePath;
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            ShowToast(Loc.T("The executable path is unavailable for this process."), StatusKind.Warning);
            return;
        }
        try
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            ShowToast(Loc.T("Could not open the file location: ") + ex.Message, StatusKind.Error);
        }
    }

    private async Task RunInspectorActionAsync(string busyText, Func<Task<OperationOutcome>> operation)
    {
        if (DataContext is not MainViewModel viewModel) return;
        if (viewModel.IsBusy) return;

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
            ShowToast(Loc.T("Action failed: ") + ex.Message, StatusKind.Error);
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
        if (string.IsNullOrWhiteSpace(message)) return;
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
        if (string.IsNullOrWhiteSpace(path)) return false;
        try { return File.Exists(path) || Directory.Exists(path); }
        catch { return false; }
    }

    private async Task<bool> TryHandleExplorerOnlyLocksAsync(string targetPath, System.Collections.Generic.List<LockedProcessInfo> locks)
    {
        if (locks is null || locks.Count == 0) return false;

        var explorerLocks = locks.Where(l => string.Equals(CriticalProcessGuard.NormalizeBareName(l.ProcessName), "explorer", StringComparison.OrdinalIgnoreCase)
                                          || string.Equals(CriticalProcessGuard.NormalizeBareName(l.DisplayName), "explorer", StringComparison.OrdinalIgnoreCase)
                                          || string.Equals(CriticalProcessGuard.NormalizeBareName(Path.GetFileName(l.ExecutablePath)), "explorer", StringComparison.OrdinalIgnoreCase))
            .ToList();

        // Only special-handle when explorer is the direct lock owner set; never kill explorer.exe.
        if (explorerLocks.Count == 0) return false;
        if (explorerLocks.Count != locks.Count) return false;

        // If locks are module/CWD/running-exe style that require process tree, we still must not kill explorer; try to close windows.
        try
        {
            int closed = CloseExplorerWindowsForPath(targetPath);
            if (closed > 0)
            {
                ShowToast($"Closed {closed} Explorer window(s) holding the target path. Retrying deletion...", StatusKind.Info);
                await Task.Delay(350);
                return true;
            }
        }
        catch
        {
            // fall through
        }

        ShowToast(Loc.T("explorer.exe holds a direct lock on this path. Close the matching Explorer/preview window manually (explorer.exe will not be terminated)."), StatusKind.Warning);
        return false;
    }

    private static int CloseExplorerWindowsForPath(string targetPath)
    {
        int closed = 0;
        string targetFull = NormalizeComparePath(targetPath);
        bool targetIsDir = Directory.Exists(targetPath);

        try
        {
            Type? shellType = Type.GetTypeFromProgID("Shell.Application");
            if (shellType is null) return 0;
            dynamic? shell = Activator.CreateInstance(shellType);
            if (shell is null) return 0;
            try
            {
                dynamic windows = shell.Windows();
                int count = 0;
                try { count = (int)windows.Count; } catch { count = 0; }
                for (int i = count - 1; i >= 0; i--)
                {
                    try
                    {
                        dynamic w = windows.Item(i);
                        string? location = null;
                        try { location = Convert.ToString(w.LocationURL); } catch { location = null; }
                        try { if (string.IsNullOrWhiteSpace(location)) location = Convert.ToString(w.LocationName); } catch { }

                        string? path = null;
                        if (!string.IsNullOrWhiteSpace(location))
                        {
                            if (Uri.TryCreate(location, UriKind.Absolute, out Uri? uri) && uri.IsFile)
                                path = uri.LocalPath;
                            else
                                path = location;
                        }

                        if (string.IsNullOrWhiteSpace(path)) continue;
                        string norm = NormalizeComparePath(path);

                        bool match = string.Equals(norm, targetFull, StringComparison.OrdinalIgnoreCase);
                        if (!match && targetIsDir)
                        {
                            // If an Explorer window is open inside the target folder, closing helps release folder locks.
                            match = norm.StartsWith(targetFull.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
                        }
                        if (!match && !targetIsDir)
                        {
                            // Folder containing the file
                            string? dir = Path.GetDirectoryName(targetFull);
                            if (!string.IsNullOrWhiteSpace(dir))
                                match = string.Equals(norm, NormalizeComparePath(dir), StringComparison.OrdinalIgnoreCase);
                        }

                        if (match)
                        {
                            try { w.Quit(); closed++; } catch { }
                        }
                    }
                    catch { }
                }
            }
            finally
            {
                try { System.Runtime.InteropServices.Marshal.FinalReleaseComObject(shell); } catch { }
            }
        }
        catch
        {
            // ignore
        }

        return closed;
    }

    private static string NormalizeComparePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return string.Empty;
        try { return Path.GetFullPath(path.Trim().Trim('"')).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar); }
        catch { return path.Trim().Trim('"').TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar); }
    }

    private Task HandleRestartAsAdminRequiredAsync(string? message)
    {
        string text = string.IsNullOrWhiteSpace(message)
            ? Loc.T("Administrator privileges are required to terminate this elevated/system-session process")
            : message!;

        var dialog = new ConfirmDialog(
            Loc.T("Administrator privileges required"),
            text,
            Loc.T("Restart as Admin"),
            danger: true,
            detail: Loc.T("This action requires elevation (UAC). Restart CoreFixKit as Administrator to continue."));
        Window? owner = Window.GetWindow(this);
        if (owner is not null) dialog.Owner = owner;
        if (dialog.ShowDialog() == true)
        {
            RestartAsAdministrator();
        }

        return Task.CompletedTask;
    }

    private void RestartAsAdministrator()
    {
        try
        {
            string? exePath = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exePath))
            {
                exePath = Process.GetCurrentProcess().MainModule?.FileName;
            }
            if (string.IsNullOrWhiteSpace(exePath)) return;

            string args = string.Empty;
            try
            {
                string[] cmd = Environment.GetCommandLineArgs();
                if (cmd.Length > 1)
                {
                    args = string.Join(" ", cmd.Skip(1).Select(a => a.Contains(' ') ? "\"" + a + "\"" : a));
                }
            }
            catch { }

            var psi = new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = args,
                UseShellExecute = true,
                Verb = "runas",
                WorkingDirectory = Environment.CurrentDirectory
            };
            Process.Start(psi);

            try { Window.GetWindow(this)?.Close(); } catch { }
            try { Application.Current?.Shutdown(); } catch { }
        }
        catch
        {
            ShowToast(Loc.T("Restart as Administrator was cancelled or failed."), StatusKind.Warning);
        }
    }

    private async Task PromptScheduleRebootDeleteAsync(string path, string? reason)
    {
        if (DataContext is not MainViewModel viewModel) return;

        if (string.IsNullOrWhiteSpace(path) || !PathExists(path))
        {
            ShowToast(Loc.T("Choose an existing file or folder first."), StatusKind.Warning);
            return;
        }

        if (CriticalProcessGuard.IsProtectedSystemPath(path))
        {
            ShowToast(Loc.T("Protected Windows OS path cannot be deleted or scheduled for boot deletion"), StatusKind.Error);
            return;
        }

        // Stage 1: 15s cooldown confirmation
        bool stage1 = ShowRebootDeleteStage1(path, reason);
        if (!stage1) return;

        // Stage 2: high-severity warning
        bool stage2 = ShowRebootDeleteStage2(path);
        if (!stage2) return;

        viewModel.IsBusy = true;
        try
        {
            viewModel.StatusText = Loc.T("Scheduling deletion on the next reboot...");
            OperationOutcome outcome = await Task.Run(() => FileOperations.ScheduleDeleteOnReboot(path));
            if (outcome.IsProtectedSystemPathBlocked)
            {
                ShowToast(outcome.Message, StatusKind.Error);
                return;
            }
            ShowToast(outcome.Message, outcome.Success ? StatusKind.Success : StatusKind.Error);
        }
        finally
        {
            viewModel.IsBusy = false;
        }
    }

    private bool ShowRebootDeleteStage1(string path, string? reason)
    {
        var window = new Window
        {
            Title = Loc.T("Schedule Reboot Delete"),
            Width = 460,
            SizeToContent = SizeToContent.Height,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            ResizeMode = ResizeMode.NoResize,
            ShowInTaskbar = false
        };
        Window? owner = Window.GetWindow(this);
        if (owner is not null) window.Owner = owner;

        var root = new StackPanel { Margin = new Thickness(18) };
        root.Children.Add(new TextBlock { Text = Loc.T("Schedule deletion on next reboot"), FontSize = 16, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10) });

        string msg = "This will schedule the target for deletion via PendingFileRenameOperations (MoveFileEx with MOVEFILE_DELAY_UNTIL_REBOOT).\n\n" +
                     Loc.T("Windows will attempt to erase this path during early boot, before most applications and services start.");
        if (!string.IsNullOrWhiteSpace(reason))
            msg = reason + "\n\n" + msg;
        root.Children.Add(new TextBlock { Text = msg, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 8) });
        root.Children.Add(new TextBlock { Text = path, TextWrapping = TextWrapping.Wrap, Opacity = 0.8, Margin = new Thickness(0, 0, 0, 14) });

        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        var cancel = new Button { Content = Loc.T("Cancel"), MinWidth = 90, Margin = new Thickness(0, 0, 8, 0), IsCancel = true };
        var confirm = new Button { Content = Loc.T("Yes, Continue (15s)"), MinWidth = 170, IsEnabled = false, IsDefault = false };
        buttons.Children.Add(cancel);
        buttons.Children.Add(confirm);
        root.Children.Add(buttons);
        window.Content = root;

        bool result = false;
        cancel.Click += (_, _) => { result = false; window.DialogResult = false; };
        confirm.Click += (_, _) => { if (confirm.IsEnabled) { result = true; window.DialogResult = true; } };

        int remaining = 15;
        var timer = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        timer.Tick += (_, _) =>
        {
            remaining--;
            if (remaining <= 0)
            {
                timer.Stop();
                confirm.Content = Loc.T("Yes, Continue");
                confirm.IsEnabled = true;
            }
            else
            {
                confirm.Content = $"Yes, Continue ({remaining}s)";
            }
        };
        window.Loaded += (_, _) => timer.Start();
        window.Closed += (_, _) => timer.Stop();

        window.ShowDialog();
        return result;
    }

    private bool ShowRebootDeleteStage2(string path)
    {
        var window = new Window
        {
            Title = Loc.T("HIGH-SEVERITY WARNING: Reboot Delete"),
            Width = 500,
            SizeToContent = SizeToContent.Height,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            ResizeMode = ResizeMode.NoResize,
            ShowInTaskbar = false
        };
        Window? owner = Window.GetWindow(this);
        if (owner is not null) window.Owner = owner;

        var root = new StackPanel { Margin = new Thickness(18) };
        root.Children.Add(new TextBlock
        {
            Text = Loc.T("Final warning before scheduling boot-time deletion"),
            FontSize = 16,
            FontWeight = FontWeights.SemiBold,
            Foreground = Brushes.DarkRed,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 10)
        });

        string warning =
            "Scheduling this path for boot-time deletion can:\n" +
            "• Break application uninstallers or updaters that expect these files to exist.\n" +
            "• Remove critical system or application components if misused.\n" +
            "• Cause severe Windows boot issues or application failures if the wrong target is scheduled.\n\n" +
            Loc.T("Only continue if you understand the risk and have verified the target is a valid non-OS user/app path.");
        root.Children.Add(new TextBlock { Text = warning, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10) });
        root.Children.Add(new TextBlock { Text = Loc.T("Target:"), FontWeight = FontWeights.SemiBold });
        root.Children.Add(new TextBlock { Text = path, TextWrapping = TextWrapping.Wrap, Opacity = 0.85, Margin = new Thickness(0, 2, 0, 14) });

        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        var cancel = new Button { Content = Loc.T("Cancel"), MinWidth = 90, Margin = new Thickness(0, 0, 8, 0), IsCancel = true, IsDefault = true };
        var confirm = new Button { Content = Loc.T("I Understand the Risk — Schedule Reboot Delete"), MinWidth = 280 };
        buttons.Children.Add(cancel);
        buttons.Children.Add(confirm);
        root.Children.Add(buttons);
        window.Content = root;

        bool result = false;
        cancel.Click += (_, _) => { result = false; window.DialogResult = false; };
        confirm.Click += (_, _) => { result = true; window.DialogResult = true; };

        window.ShowDialog();
        return result;
    }
}

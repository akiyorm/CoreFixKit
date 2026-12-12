using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media.Animation;
using WhyCantIDelete.Interop;
using WhyCantIDelete.Models;
using WhyCantIDelete.Models.CoreFix;
using WhyCantIDelete.Services;
using WhyCantIDelete.Services.CoreFix;
using WhyCantIDelete.ViewModels;
using WhyCantIDelete.Services.Localization;

namespace WhyCantIDelete.Views;

public partial class CoreFixLibView : UserControl
{
    private readonly DependencyAuditService _coreAudit = new();
    private readonly CrashMonitorService _crashMonitor = new();

    private Storyboard? _coreRadarOuter;
    private Storyboard? _coreRadarInner;
    private Storyboard? _coreRadarHalo;
    private Storyboard? _coreEmblemIdle;

    private DependencyAuditResult? _coreResult;
    private LaunchMonitorResult? _lastLaunchResult;
    private int _analysisGeneration;
    private CancellationTokenSource? _auditCancellation;
    private int _launchGeneration;
    private readonly Dictionary<DependencyFinding, CancellationTokenSource> _downloads = new();
    private WatchlistCheckResult? _lastWatchlistResult;
    private bool _coreViewBusy;

    private static bool IsQuarantineAuditTarget(DependencyAuditResult? result)
    {
        if (result is null)
        {
            return false;
        }

        return IsQuarantinePath(result.TargetExecutable) || IsQuarantinePath(result.InputPath);
    }

    private static bool IsQuarantinePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string normalized = path.Replace(Path.AltDirectorySeparatorChar, Path.DirectorySeparatorChar);
        string marker = Path.DirectorySeparatorChar + ".corefix_quarantine" + Path.DirectorySeparatorChar;
        return normalized.Contains(marker, StringComparison.OrdinalIgnoreCase);
    }

    private void UpdateCoreReportActionsVisibility()
    {
        if (CoreReportActionsGrid is null)
        {
            return;
        }

        CoreReportActionsGrid.Visibility = IsQuarantineAuditTarget(_coreResult)
            ? Visibility.Collapsed
            : Visibility.Visible;
    }

    public CoreFixLibView()
    {
        InitializeComponent();

        _coreRadarOuter = (Storyboard)FindResource("CoreRadarOuter");
        _coreRadarInner = (Storyboard)FindResource("CoreRadarInner");
        _coreRadarHalo = (Storyboard)FindResource("CoreRadarHalo");
        _coreEmblemIdle = (Storyboard)FindResource("CoreEmblemIdle");
        StartCoreRadar();
        _coreEmblemIdle.Begin(this, true);

        CoreIdleHero.Visibility = Visibility.Visible;
        CoreResultsScroll.Visibility = Visibility.Collapsed;
        RefreshWatchlist();
    }

    public CoreFixLibViewModel ViewModel { get; } = new();

    /// <summary>Raised when this page needs the shell to surface a toast message.</summary>
    public event Action<string, StatusKind>? ToastRequested;

    /// <summary>
    /// Public entry used by the shell for dropped paths, cross-tab inspection
    /// requests and the command-line startup path.
    /// </summary>
    public async Task LoadAndAnalyzePath(string path) => await AuditCoreAsync(path);

    private void StartCoreRadar()
    {
        _coreRadarOuter?.Begin(this, true);
        _coreRadarInner?.Begin(this, true);
        _coreRadarHalo?.Begin(this, true);
    }

    // ------------------------------------------------------------------ core actions

    private async void CoreBrowseFile_Click(object sender, RoutedEventArgs e)
    {
        Window? owner = Window.GetWindow(this);

        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = Loc.T("Select an executable to diagnose"),
            Filter = "Windows executable (*.exe)|*.exe|All files (*.*)|*.*",
            CheckFileExists = true
        };

        bool? accepted = owner is null ? dialog.ShowDialog() : dialog.ShowDialog(owner);

        if (accepted == true)
        {
            await AuditCoreAsync(dialog.FileName);
        }
    }

    private async void CoreBrowseFolder_Click(object sender, RoutedEventArgs e)
    {
        using var dialog = new System.Windows.Forms.FolderBrowserDialog
        {
            Description = Loc.T("Select a game or application folder"),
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
        if (DataContext is not MainViewModel viewModel)
        {
            return;
        }

        if (!PathExists(path))
        {
            ToastRequested?.Invoke(Loc.T("The selected path does not exist."), StatusKind.Error);
            return;
        }

        _auditCancellation?.Cancel();
        using var auditCancellation = new CancellationTokenSource();
        _auditCancellation = auditCancellation;
        int generation = ++_analysisGeneration;
        ++_launchGeneration;
        _coreResult = null;
        _lastLaunchResult = null;

        await TransitionToCoreResultsAsync();
        if (generation != _analysisGeneration) return;
        CoreStatusText.Text = Loc.T("Parsing PE headers and walking imports...");
        CoreArchText.Text = Loc.T("Scanning...");
        CoreTargetPath.Text = path;
        CoreFindings.ItemsSource = null;
        CoreRuntimeList.ItemsSource = null;

        ViewModel.IsBusy = true;
        ViewModel.TargetPath = path;

        try
        {
            DependencyAuditResult result = await Task.Run(() => _coreAudit.Audit(path, explicitExe, cancellationToken: auditCancellation.Token), auditCancellation.Token);
            if (generation != _analysisGeneration) return;
            _coreResult = result;

            viewModel.CoreExecutableCandidates.Clear();
            foreach (ExecutableCandidate candidate in result.ExecutableCandidates)
            {
                viewModel.CoreExecutableCandidates.Add(candidate);
            }

            CoreExecutableSelector.Visibility = result.ExecutableCandidates.Count > 1
                ? Visibility.Visible
                : Visibility.Collapsed;
            CoreExecutableSelector.SelectedItem = result.ExecutableCandidates.FirstOrDefault(c =>
                string.Equals(c.FullPath, result.TargetExecutable, StringComparison.OrdinalIgnoreCase));

            UpdateCoreReportActionsVisibility();
            RefreshDependencyTree(result);
            RefreshQuarantine(result);
            CoreSearchOrderText.Text = BuildSearchOrder(result);

            if (!result.Success || result.TargetImage is null)
            {
                CoreArchText.Text = Loc.T("Invalid target");
                CoreStatusText.Text = result.Error ?? Loc.T("The PE audit failed.");
                return;
            }

            CoreTargetPath.Text = result.TargetExecutable;
            CoreArchText.Text = result.TargetImage.ArchitectureText + "  ·  " + result.TargetImage.SubsystemText;
            CoreStatusText.Text = result.ProblemCount == 0
                ? $"{result.ImportCount} imported modules resolved · no missing, mismatched, or incompatible runtime DLLs"
                : $"{result.ProblemCount} issue(s): {result.MissingCount} missing · {result.MismatchCount} architecture mismatch · {result.CorruptCount} corrupt · {result.IncompatibleCount} incompatible";
            CoreFindings.ItemsSource = result.Findings
                .Where(f => f.HasProblem || f.Status is DependencyStatus.OkLocal)
                .OrderByDescending(f => f.HasProblem)
                .ToList();
            CoreRuntimeList.ItemsSource = result.InstalledRuntimes;
            CoreLaunchCard.Visibility = Visibility.Collapsed;
        }
        catch (Exception ex)
        {
            if (generation != _analysisGeneration) return;
            CoreArchText.Text = Loc.T("Audit failed");
            CoreStatusText.Text = ex.Message;
            ToastRequested?.Invoke(Loc.T("CoreFixLib audit failed: ") + ex.Message, StatusKind.Error);
        }
        finally
        {
            if (generation == _analysisGeneration)
            {
                _auditCancellation = null;
                ViewModel.IsBusy = false;
                RefreshWatchlist();
            }
        }
    }

    // ------------------------------------------------------------------ dependency tree & quarantine

    /// <summary>
    /// Builds an indented tree from the recorded import edges. A module is shown once even when
    /// several parents require it; a visited set stops an import cycle from looping.
    /// </summary>
    private static List<DependencyTreeRow> BuildDependencyTree(DependencyAuditResult result)
    {
        var rows = new List<DependencyTreeRow>();

        if (result.Findings.Count == 0)
        {
            return rows;
        }

        string root = Path.GetFileName(result.TargetExecutable);
        if (string.IsNullOrWhiteSpace(root))
        {
            root = "Target";
        }

        rows.Add(new DependencyTreeRow
        {
            Text = root,
            Depth = 0,
            StatusText = result.TargetImage?.ArchitectureText ?? string.Empty
        });

        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { root };

        void Walk(string parent, int depth)
        {
            if (depth >= 6)
            {
                return;
            }

            IEnumerable<DependencyFinding> children = result.Findings
                .Where(finding => finding.RequiredBy.Contains(parent))
                .OrderBy(finding => finding.DllName, StringComparer.OrdinalIgnoreCase);

            if (depth == 0 && !children.Any())
            {
                children = result.Findings
                    .Where(finding => finding.RequiredBy.Count == 0)
                    .OrderBy(finding => finding.DllName, StringComparer.OrdinalIgnoreCase);
            }

            foreach (DependencyFinding child in children.ToList())
            {
                if (!visited.Add(child.DllName))
                {
                    continue;
                }

                rows.Add(new DependencyTreeRow
                {
                    Text = child.DllName,
                    Depth = depth + 1,
                    StatusText = child.StatusText,
                    StatusBrush = child.StatusBrush
                });

                Walk(child.DllName, depth + 1);
            }
        }

        Walk(root, 0);
        return rows;
    }

    private void RefreshDependencyTree(DependencyAuditResult result)
    {
        var rows = BuildDependencyTree(result);
        CoreDependencyTree.ItemsSource = rows;
        CoreDependencyTreeEmpty.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void RefreshQuarantine(DependencyAuditResult? result)
    {
        string? directory = null;

        if (!string.IsNullOrWhiteSpace(result?.InputPath))
        {
            directory = result.InputIsDirectory
                ? result.InputPath
                : Path.GetDirectoryName(result.TargetExecutable);
        }

        IReadOnlyList<QuarantineEntry> entries = string.IsNullOrWhiteSpace(directory)
            ? Array.Empty<QuarantineEntry>()
            : DependencyAuditService.EnumerateQuarantine(directory!);

        CoreQuarantineList.ItemsSource = entries;
        CoreQuarantineEmpty.Visibility = entries.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private async void CoreRestoreEntry_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: QuarantineEntry entry })
        {
            return;
        }

        OperationOutcome outcome = DependencyAuditService.RestoreQuarantinedDll(entry.OriginalPath, entry.BackupPath);
        ToastRequested?.Invoke(outcome.Message, outcome.Success ? StatusKind.Success : StatusKind.Error);

        DependencyAuditResult? result = _coreResult;
        if (result is not null)
        {
            RefreshQuarantine(result);

            if (outcome.Success)
            {
                await AuditCoreAsync(result.InputPath, result.TargetExecutable);
            }
        }
    }

    /// <summary>The static resolution order this audit models for the selected target.</summary>
    private static string BuildSearchOrder(DependencyAuditResult result)
    {
        var lines = new List<string>();

        string appDirectory = result.InputIsDirectory
            ? result.InputPath
            : Path.GetDirectoryName(result.TargetExecutable) ?? string.Empty;

        lines.Add("1. App folder: " + appDirectory);

        try
        {
            lines.Add("2. System folder: " + Environment.SystemDirectory);
        }
        catch
        {
        }

        try
        {
            string windowsDirectory = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!string.IsNullOrWhiteSpace(windowsDirectory))
            {
                lines.Add("3. Windows folder: " + windowsDirectory);
            }
        }
        catch
        {
        }

        string? path = Environment.GetEnvironmentVariable("PATH");
        if (!string.IsNullOrWhiteSpace(path))
        {
            string[] entries = path.Split(';', StringSplitOptions.RemoveEmptyEntries);
            string suffix = entries.Length > 4 ? $" (+{entries.Length - 4} more)" : string.Empty;
            lines.Add("4. PATH: " + string.Join("; ", entries.Take(4)) + suffix);
        }

        return string.Join(Environment.NewLine, lines);
    }

    // ------------------------------------------------------------------ watchlist

    /// <summary>Reloads the watched targets from disk. Called by the shell after a start-up check.</summary>
    public void RefreshWatchlist()
    {
        if (CoreWatchList is null)
        {
            return;
        }

        WatchlistDocument document = AppWatchlist.Default.Load();
        if (AppWatchlist.Default.LastError is string readError)
        {
            CoreWatchSummary.Text = Loc.T("Watchlist could not be read");
            CoreWatchDetail.Text = readError;
            return;
        }
        var rows = new List<WatchlistRow>();

        foreach (WatchlistEntry entry in document.Entries)
        {
            WatchlistSnapshot? snapshot = document.Snapshots.FirstOrDefault(item => item.EntryId == entry.Id);

            rows.Add(new WatchlistRow
            {
                EntryId = entry.Id,
                Label = entry.Label,
                PathText = entry.Path,
                StatusText = Loc.T("WATCHING"),
                DetailText = snapshot is null
                    ? Loc.T("No fingerprint captured yet.")
                    : snapshot.Dependencies.Count + " dependencies · " +
                      snapshot.Runtimes.Count + " runtimes · fingerprinted " +
                      snapshot.CapturedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm"),
                StatusBrushHex = "#8B92A0"
            });
        }

        CoreWatchList.ItemsSource = rows;
        CoreWatchCheckButton.IsEnabled = rows.Count > 0;
        CoreWatchAddButton.Content = _coreResult is null ? Loc.T("Add folder...") : Loc.T("Watch this target");
        CoreWatchSummary.Text = rows.Count == 0
            ? Loc.T("No target is being watched.")
            : rows.Count + " of " + WatchlistService.MaxEntries + " watched target(s)";

        CoreWatchDetail.Text = _lastWatchlistResult is null
            ? Loc.T("CoreFixKit re-checks these targets at start-up and on demand. Only a real change raises a notification.")
            : _lastWatchlistResult.SummaryText;
    }

    private async void CoreWatchAdd_Click(object sender, RoutedEventArgs e)
    {
        string? path = _coreResult?.InputPath;

        if (string.IsNullOrWhiteSpace(path))
        {
            using var dialog = new System.Windows.Forms.FolderBrowserDialog
            {
                Description = Loc.T("Select a game or application folder to watch"),
                UseDescriptionForTitle = true,
                ShowNewFolderButton = false
            };

            if (dialog.ShowDialog() != System.Windows.Forms.DialogResult.OK)
            {
                return;
            }

            path = dialog.SelectedPath;
        }

        OperationOutcome outcome = await Task.Run(() => AppWatchlist.Default.Add(path!));
        ToastRequested?.Invoke(outcome.Message, outcome.Success ? StatusKind.Success : StatusKind.Error);
        RefreshWatchlist();
    }

    private async void CoreWatchRemove_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string entryId })
        {
            return;
        }

        OperationOutcome outcome = await Task.Run(() => AppWatchlist.Default.Remove(entryId));
        ToastRequested?.Invoke(outcome.Message, outcome.Success ? StatusKind.Success : StatusKind.Error);
        _lastWatchlistResult = null;
        RefreshWatchlist();
    }

    private async void CoreWatchCheck_Click(object sender, RoutedEventArgs e)
    {
        CoreWatchCheckButton.IsEnabled = false;
        CoreWatchSummary.Text = Loc.T("Fingerprinting watched targets...");

        try
        {
            WatchlistCheckResult result = await AppWatchlist.Default.CheckAllAsync();
            _lastWatchlistResult = result;
            CoreWatchList.ItemsSource = result.Rows;
            CoreWatchSummary.Text = result.EntriesChecked + " target(s) checked · " +
                                    (result.HasChanges ? result.Changes.Count + " change(s)" : Loc.T("no change"));
            CoreWatchDetail.Text = result.SummaryText;

            ToastRequested?.Invoke(
                result.HasChanges ? result.NotificationText : Loc.T("Watched targets are unchanged."),
                result.HasChanges ? StatusKind.Warning : StatusKind.Success);
        }
        catch (Exception ex)
        {
            CoreWatchDetail.Text = ex.Message;
            ToastRequested?.Invoke(Loc.T("Watchlist check failed: ") + ex.Message, StatusKind.Error);
        }
        finally
        {
            CoreWatchCheckButton.IsEnabled = AppWatchlist.Default.Load().Entries.Count > 0;
        }
    }

    private async void CoreReset_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is not MainViewModel viewModel)
        {
            return;
        }

        _auditCancellation?.Cancel();
        _auditCancellation = null;
        ++_analysisGeneration;
        ++_launchGeneration;
        ViewModel.IsBusy = false;
        _coreResult = null;
        _lastLaunchResult = null;
        viewModel.CoreExecutableCandidates.Clear();
        CoreExecutableSelector.ItemsSource = viewModel.CoreExecutableCandidates;
        CoreExecutableSelector.Visibility = Visibility.Collapsed;
        CoreFindings.ItemsSource = null;
        CoreRuntimeList.ItemsSource = null;
        CoreDependencyTree.ItemsSource = null;
        CoreDependencyTreeEmpty.Visibility = Visibility.Visible;
        CoreQuarantineList.ItemsSource = null;
        CoreQuarantineEmpty.Visibility = Visibility.Visible;
        CoreSearchOrderText.Text = string.Empty;
        CoreLaunchCard.Visibility = Visibility.Collapsed;
        UpdateCoreReportActionsVisibility();
        await TransitionToCoreIdleAsync();
    }

    // ------------------------------------------------------------------ core view transitions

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
            CoreIdleHeroSlide.BeginAnimation(System.Windows.Media.TranslateTransform.YProperty, heroRise, HandoffBehavior.SnapshotAndReplace);
            CoreIdleHeroScale.BeginAnimation(System.Windows.Media.ScaleTransform.ScaleXProperty, heroShrink, HandoffBehavior.SnapshotAndReplace);
            CoreIdleHeroScale.BeginAnimation(System.Windows.Media.ScaleTransform.ScaleYProperty, heroShrink, HandoffBehavior.SnapshotAndReplace);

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
                CoreResultsSlide.BeginAnimation(System.Windows.Media.TranslateTransform.YProperty, null);
                CoreResultsSlide.Y = 0;
            };

            CoreResultsScroll.BeginAnimation(UIElement.OpacityProperty, resultsFade, HandoffBehavior.SnapshotAndReplace);
            CoreResultsSlide.BeginAnimation(System.Windows.Media.TranslateTransform.YProperty, resultsRise, HandoffBehavior.SnapshotAndReplace);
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
                CoreResultsSlide.BeginAnimation(System.Windows.Media.TranslateTransform.YProperty, sink, HandoffBehavior.SnapshotAndReplace);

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
            CoreIdleHeroSlide.BeginAnimation(System.Windows.Media.TranslateTransform.YProperty, heroDrop, HandoffBehavior.SnapshotAndReplace);
            CoreIdleHeroScale.BeginAnimation(System.Windows.Media.ScaleTransform.ScaleXProperty, heroGrow, HandoffBehavior.SnapshotAndReplace);
            CoreIdleHeroScale.BeginAnimation(System.Windows.Media.ScaleTransform.ScaleYProperty, heroGrow, HandoffBehavior.SnapshotAndReplace);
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
        CoreIdleHeroSlide.BeginAnimation(System.Windows.Media.TranslateTransform.YProperty, null);
        CoreIdleHeroSlide.Y = 0;
        CoreIdleHeroScale.BeginAnimation(System.Windows.Media.ScaleTransform.ScaleXProperty, null);
        CoreIdleHeroScale.BeginAnimation(System.Windows.Media.ScaleTransform.ScaleYProperty, null);
        CoreIdleHeroScale.ScaleX = 1;
        CoreIdleHeroScale.ScaleY = 1;
    }

    private void ResetCoreResultsTransforms()
    {
        CoreResultsScroll.BeginAnimation(UIElement.OpacityProperty, null);
        CoreResultsScroll.Opacity = 1;
        CoreResultsSlide.BeginAnimation(System.Windows.Media.TranslateTransform.YProperty, null);
        CoreResultsSlide.Y = 0;
    }

    private async void CoreLaunch_Click(object sender, RoutedEventArgs e)
    {
        if (_coreResult is null || string.IsNullOrWhiteSpace(_coreResult.TargetExecutable))
        {
            ToastRequested?.Invoke(Loc.T("Select an executable first."), StatusKind.Warning);
            return;
        }

        int generation = _analysisGeneration;
        int launch = ++_launchGeneration;
        string executable = _coreResult.TargetExecutable;
        CoreLaunchHeadline.Text = Loc.T("Launching...");
        CoreLaunchDetail.Text = Loc.T("Monitoring startup and loaded modules.");
        CoreLaunchCard.Visibility = Visibility.Visible;

        try
        {
            LaunchMonitorResult result = await _crashMonitor.LaunchAsync(executable);
            if (generation != _analysisGeneration || launch != _launchGeneration) return;
            _lastLaunchResult = result;
            CoreLaunchHeadline.Text = result.Headline + "  ·  " + result.ExitCodeText;
            CoreLaunchDetail.Text = result.Diagnosis + " " + result.Suggestion;
            ToastRequested?.Invoke(result.Headline, result.Severity == "Success" ? StatusKind.Success : StatusKind.Warning);
        }
        catch (Exception ex)
        {
            if (generation != _analysisGeneration || launch != _launchGeneration) return;
            CoreLaunchHeadline.Text = Loc.T("Launch failed");
            CoreLaunchDetail.Text = ex.Message;
        }
    }

    // ------------------------------------------------------------------ report export

    private void CoreCopyReport_Click(object sender, RoutedEventArgs e)
    {
        if (_coreResult is null)
        {
            ToastRequested?.Invoke(Loc.T("Run a binary audit first."), StatusKind.Warning);
            return;
        }

        try
        {
            string report = DiagnosticReportService.BuildCoreFixTextReport(_coreResult, _lastLaunchResult);
            Clipboard.SetText(report);
            ToastRequested?.Invoke(Loc.T("CoreFixLib diagnostic report copied to clipboard."), StatusKind.Success);
        }
        catch (Exception ex)
        {
            ToastRequested?.Invoke(Loc.T("Could not copy the report: ") + ex.Message, StatusKind.Error);
        }
    }

    private async void CoreExportReport_Click(object sender, RoutedEventArgs e)
    {
        if (_coreResult is null)
        {
            ToastRequested?.Invoke(Loc.T("Run a binary audit first."), StatusKind.Warning);
            return;
        }

        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            Title = Loc.T("Export CoreFixLib Diagnostic Report"),
            Filter = "Text Report (*.txt)|*.txt|JSON Report (*.json)|*.json",
            DefaultExt = ".txt",
            AddExtension = true,
            FileName = DiagnosticReportService.BuildSuggestedFileName(
                "CoreFixKit_CoreFixLib",
                _coreResult.TargetExecutable,
                "txt")
        };

        if (dialog.ShowDialog(Window.GetWindow(this)) != true)
        {
            return;
        }

        try
        {
            string content = Path.GetExtension(dialog.FileName).Equals(".json", StringComparison.OrdinalIgnoreCase)
                ? DiagnosticReportService.BuildCoreFixJsonReport(_coreResult, _lastLaunchResult)
                : DiagnosticReportService.BuildCoreFixTextReport(_coreResult, _lastLaunchResult);

            await File.WriteAllTextAsync(dialog.FileName, content, new UTF8Encoding(false));
            ToastRequested?.Invoke($"Report saved: {Path.GetFileName(dialog.FileName)}", StatusKind.Success);
        }
        catch (Exception ex)
        {
            ToastRequested?.Invoke(Loc.T("Could not save the report: ") + ex.Message, StatusKind.Error);
        }
    }

    private void CoreQuarantine_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: DependencyFinding finding } || string.IsNullOrWhiteSpace(finding.ResolvedPath))
        {
            return;
        }

        var dialog = new Dialogs.QuarantineConfirmDialog(finding.ResolvedPath);
        Window? owner = Window.GetWindow(this);
        if (owner is not null)
        {
            dialog.Owner = owner;
        }

        if (dialog.ShowDialog() != true)
        {
            ToastRequested?.Invoke(Loc.T("Quarantine was cancelled."), StatusKind.Warning);
            return;
        }

        OperationOutcome outcome = DependencyAuditService.QuarantineBadDll(finding.ResolvedPath);
        ToastRequested?.Invoke(outcome.Message, outcome.Success ? StatusKind.Success : StatusKind.Error);
        DependencyAuditResult? result = _coreResult;
        if (outcome.Success && result is not null)
        {
            _ = AuditCoreAsync(result.InputPath, result.TargetExecutable);
        }
    }

    // ------------------------------------------------------------------ runtime install & quarantine restore

    private async void CoreInstallRuntime_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: DependencyFinding finding } || finding.Runtime is null)
        {
            return;
        }

        // Standard User: never attempt a silent install. Offer a UAC relaunch instead so the
        // elevation prompt comes from Windows itself and the inspected target is preserved.
        if (!ProcessInspector.IsAdministrator)
        {
            RequestElevation(finding.Runtime.DisplayName(finding.ExpectedArchitecture));
            return;
        }

        if (_downloads.ContainsKey(finding)) return;
        using var cancellation = new CancellationTokenSource();
        _downloads[finding] = cancellation;
        int generation = _analysisGeneration;
        DependencyAuditResult? selectedResult = _coreResult;
        RuntimePackageSpec spec = finding.Runtime.CreateSpec(finding.ExpectedArchitecture);

        finding.IsInstalling = true;
        finding.IsInstallProgressIndeterminate = true;
        finding.InstallProgressValue = 0;
        finding.InstallStatusText = "Preparing " + spec.DisplayName + "...";

        // Every update below is produced from real bytes received and real process state.
        var progress = new Progress<RuntimeInstallProgress>(update =>
        {
            if (generation != _analysisGeneration) return;
            finding.InstallStatusText = update.StatusText;
            finding.IsInstallProgressIndeterminate = update.Percentage is null;

            if (update.Percentage is double percentage)
            {
                finding.InstallProgressValue = percentage;
            }
        });

        try
        {
            var installer = new RuntimeInstallerService();
            OperationOutcome outcome = await installer.DownloadAndInstallAsync(
                spec,
                isAdministrator: true,
                progress, cancellation.Token);

            if (generation != _analysisGeneration) return;
            finding.InstallStatusText = outcome.Message;
            ToastRequested?.Invoke(outcome.Message, outcome.Success ? StatusKind.Success : StatusKind.Error);

            DependencyAuditResult? result = selectedResult;
            if (outcome.Success && result is not null)
            {
                await AuditCoreAsync(result.InputPath, result.TargetExecutable);
            }
        }
        catch (Exception ex)
        {
            if (generation != _analysisGeneration) return;
            finding.InstallStatusText = ex.Message;
            ToastRequested?.Invoke("Runtime installation failed: " + ex.Message, StatusKind.Error);
        }
        finally
        {
            _downloads.Remove(finding);
            finding.IsInstalling = false;
        }
    }

    private void CoreCancelInstall_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: DependencyFinding finding } && _downloads.TryGetValue(finding, out var cancellation))
        {
            cancellation.Cancel();
            finding.InstallStatusText = "Cancellation requested. If the installer already started, waiting for its actual result.";
        }
    }

    private void RequestElevation(string componentName)
    {
        Window? owner = Window.GetWindow(this);
        var dialog = new Dialogs.ElevationPromptDialog(componentName);

        if (owner is not null)
        {
            dialog.Owner = owner;
        }

        bool? confirmed = dialog.ShowDialog();
        if (confirmed != true)
        {
            ToastRequested?.Invoke(Loc.T("Administrator elevation was cancelled."), StatusKind.Warning);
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

            string? target = _coreResult?.TargetExecutable;
            if (!string.IsNullOrWhiteSpace(target))
            {
                // Relaunch must return to CoreFixLib with the inspected target, not trigger a DeleteFix scan.
                startInfo.Arguments = "--corefix-target \"" + target + "\"";
            }

            Process.Start(startInfo);
            (Application.Current?.MainWindow as MainWindow)?.AllowExitForRelaunch();
            Application.Current?.Shutdown();
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == NativeMethods.ERROR_CANCELLED)
        {
            ToastRequested?.Invoke(Loc.T("Administrator elevation was cancelled."), StatusKind.Warning);
        }
        catch (Exception ex)
        {
            ToastRequested?.Invoke("Could not restart as Administrator: " + ex.Message, StatusKind.Error);
        }
    }

    private void CoreOpenDownloadPage_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: DependencyFinding finding })
        {
            return;
        }

        string? url = finding.Runtime?.InfoOrManualUrl;

        if (string.IsNullOrWhiteSpace(url))
        {
            ToastRequested?.Invoke(Loc.T("This component has no official download page."), StatusKind.Warning);
            return;
        }

        string pageName = finding.Runtime is null
            ? Loc.T("Official download page")
            : finding.Runtime.FamilyName + " download page";

        var dialog = new Dialogs.ExternalLinkPromptDialog(pageName, url);
        Window? owner = Window.GetWindow(this);
        if (owner is not null)
        {
            dialog.Owner = owner;
        }

        if (dialog.ShowDialog() != true)
        {
            ToastRequested?.Invoke(Loc.T("Opening the download page was cancelled."), StatusKind.Warning);
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo { FileName = url, UseShellExecute = true });
            ToastRequested?.Invoke(Loc.T("Opened the official download page in your browser."), StatusKind.Success);
        }
        catch (Exception ex)
        {
            ToastRequested?.Invoke(Loc.T("Could not open the download page: ") + ex.Message, StatusKind.Error);
        }
    }

    private async void CoreRestoreQuarantine_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: DependencyFinding finding } ||
            string.IsNullOrWhiteSpace(finding.QuarantineRestorePath))
        {
            return;
        }

        OperationOutcome outcome = DependencyAuditService.RestoreQuarantinedDll(finding.QuarantineRestorePath!);
        ToastRequested?.Invoke(outcome.Message, outcome.Success ? StatusKind.Success : StatusKind.Error);

        DependencyAuditResult? result = _coreResult;
        if (outcome.Success && result is not null)
        {
            await AuditCoreAsync(result.InputPath, result.TargetExecutable);
        }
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

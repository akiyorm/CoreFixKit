using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using Microsoft.Win32;
using WhyCantIDelete.Interop;
using WhyCantIDelete.Models;
using WhyCantIDelete.Models.CoreFix;
using WhyCantIDelete.Services;
using WhyCantIDelete.Services.CoreFix;
using WhyCantIDelete.ViewModels;
using WhyCantIDelete.Services.Localization;

namespace WhyCantIDelete.Views;

/// <summary>
/// CrashFix tab: crash forensics for .wer reports, .dmp minidumps and live launch monitoring.
/// Every transition animates only GPU-composited properties (opacity / translate).
/// </summary>
public partial class CrashFixView : UserControl
{
    private readonly CrashAnalysisService _analysis = new();

    private CrashAnalysisResult? _result;
    private bool _busy;
    private bool _recentScanned;

    public CrashFixView()
    {
        InitializeComponent();

        CrashIdleHero.Visibility = Visibility.Visible;
        CrashResultsScroll.Visibility = Visibility.Collapsed;

        StartMonitorAnimations();
        RefreshDiary();
        RefreshDumpStatus();
        RefreshSentinelFolders();
    }

    /// <summary>Raised when this page needs the shell to surface a toast message.</summary>
    public event Action<string, StatusKind>? ToastRequested;

    /// <summary>
    /// Set by the shell: navigates to CoreFixLib and runs a dependency audit for the path.
    /// </summary>
    public Func<string, Task>? OpenInCoreFixRequested { get; set; }

    /// <summary>Public entry used by the shell for dropped paths and tab activation.</summary>
    public async Task LoadAndAnalyzePath(string path) => await AnalyzeAsync(path);

    /// <summary>Called when the tab becomes visible for the first time.</summary>
    public async Task OnActivatedAsync()
    {
        if (_recentScanned)
        {
            return;
        }

        _recentScanned = true;
        RefreshDiary();
        RefreshDumpStatus();
        RefreshSentinelFolders();
        await RefreshRecentCrashesAsync(silent: true);
    }

    // ------------------------------------------------------------------ crash diary

    /// <summary>
    /// Reloads the persisted diary. Called on activation, after every analysis and whenever the
    /// tray sentinel records a crash in the background.
    /// </summary>
    public void RefreshDiary()
    {
        IReadOnlyList<CrashHistoryEntry> entries = CrashHistory.Default.Load(400);

        CrashDiaryList.ItemsSource = entries.Take(10).ToList();
        CrashDiaryCount.Text = entries.Count == 1 ? "1 record" : entries.Count + " records";
        CrashDiaryStats.Text = CrashHistoryStats.Build(entries, DateTime.UtcNow).SummaryText;
        CrashDiaryEmpty.Visibility = entries.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        var trend = CrashTrend.Build(entries, DateTime.Now);
        CrashTrendList.ItemsSource = trend;
        CrashTrendSummary.Text = CrashTrend.BuildSummary(trend);
    }

    // ------------------------------------------------------------------ sentinel folders

    private AppSettings? Settings => (DataContext as MainViewModel)?.Settings;

    private void RefreshSentinelFolders()
    {
        AppSettings? settings = Settings;

        if (settings is null || CrashSentinelFolderList is null)
        {
            return;
        }

        var folders = settings.SentinelFolders;

        // Snapshot the list: WPF does not re-enumerate when the same list instance is assigned again.
        CrashSentinelFolderList.ItemsSource = folders.ToList();
        CrashSentinelFoldersEmpty.Visibility = folders.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        CrashSentinelStateText.Text = settings.CrashSentinelEnabled ? Loc.T("WATCHING") : Loc.T("OFF");
        CrashSentinelStateText.Foreground = (Brush)FindResource(
            settings.CrashSentinelEnabled ? "AccentEmeraldBrush" : "TextMutedBrush");
        CrashSentinelFoldersHint.Text = settings.CrashSentinelEnabled
            ? Loc.T("The sentinel watches Windows Error Reporting, the CoreFixKit dump folder and the folders below.")
            : Loc.T("The sentinel is off. Saved folders are watched when the sentinel is on.");
    }

    private void CrashSentinelAddFolder_Click(object sender, RoutedEventArgs e)
    {
        AppSettings? settings = Settings;

        if (settings is null)
        {
            return;
        }

        using var dialog = new System.Windows.Forms.FolderBrowserDialog
        {
            Description = Loc.T("Select a folder that receives crash dumps or reports"),
            UseDescriptionForTitle = true,
            ShowNewFolderButton = false
        };

        if (dialog.ShowDialog() != System.Windows.Forms.DialogResult.OK)
        {
            return;
        }

        OperationOutcome outcome = settings.AddSentinelFolder(dialog.SelectedPath);
        ToastRequested?.Invoke(outcome.Message, outcome.Success ? StatusKind.Success : StatusKind.Error);
        RefreshSentinelFolders();
    }

    private void CrashSentinelRemoveFolder_Click(object sender, RoutedEventArgs e)
    {
        AppSettings? settings = Settings;

        if (settings is null || sender is not Button { Tag: string path })
        {
            return;
        }

        OperationOutcome outcome = settings.RemoveSentinelFolder(path);
        ToastRequested?.Invoke(outcome.Message, outcome.Success ? StatusKind.Success : StatusKind.Error);
        RefreshSentinelFolders();
    }

    private async void CrashDiaryEntry_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: CrashHistoryEntry entry })
        {
            return;
        }

        if (!entry.HasSourceFile)
        {
            ToastRequested?.Invoke(
                Loc.T("The original crash record is no longer on disk; the stored summary is kept."),
                StatusKind.Warning);
            return;
        }

        await AnalyzeAsync(entry.SourcePath);
    }

    private void CrashDiaryClear_Click(object sender, RoutedEventArgs e)
    {
        OperationOutcome outcome = CrashHistory.Default.Clear();
        ToastRequested?.Invoke(outcome.Message, outcome.Success ? StatusKind.Success : StatusKind.Error);
        RefreshDiary();
    }

    // ------------------------------------------------------------------ local dump collection

    private void RefreshDumpStatus()
    {
        LocalDumpsStatus status = LocalDumpsConfigurator.Read();

        CrashDumpBadgeText.Text = status.BadgeText;
        CrashDumpStatus.Text = status.SummaryText;
        CrashDumpDetail.Text = status.Enabled || status.IsAdministrator
            ? status.DetailText
            : status.DetailText + "  " + status.ActionHintText;

        Brush accent = status.Enabled
            ? (Brush)FindResource("AccentEmeraldBrush")
            : (Brush)FindResource("TextMutedBrush");

        CrashDumpBadge.BorderBrush = accent;
        CrashDumpBadgeText.Foreground = accent;

        CrashDumpEnableButton.Content = status.IsAdministrator ? Loc.T("Enable dump collection") : Loc.T("Enable (admin)");
        CrashDumpEnableButton.Visibility = status.Enabled ? Visibility.Collapsed : Visibility.Visible;
        CrashDumpDisableButton.Visibility = status.Enabled ? Visibility.Visible : Visibility.Collapsed;
    }

    private void CrashDumpEnable_Click(object sender, RoutedEventArgs e)
    {
        if (!ProcessInspector.IsAdministrator)
        {
            RequestDumpElevation();
            return;
        }

        OperationOutcome outcome = LocalDumpsConfigurator.Enable();
        ToastRequested?.Invoke(outcome.Message, outcome.Success ? StatusKind.Success : StatusKind.Error);
        RefreshDumpStatus();
    }

    private void CrashDumpDisable_Click(object sender, RoutedEventArgs e)
    {
        if (!ProcessInspector.IsAdministrator)
        {
            RequestDumpElevation();
            return;
        }

        OperationOutcome outcome = LocalDumpsConfigurator.Disable();
        ToastRequested?.Invoke(outcome.Message, outcome.Success ? StatusKind.Success : StatusKind.Error);
        RefreshDumpStatus();
    }

    private void CrashDumpOpenFolder_Click(object sender, RoutedEventArgs e)
    {
        string folder = LocalDumpsConfigurator.ResolveDumpFolder();

        try
        {
            Directory.CreateDirectory(folder);
            Process.Start(new ProcessStartInfo { FileName = folder, UseShellExecute = true });
        }
        catch (Exception ex)
        {
            ToastRequested?.Invoke(Loc.T("The dump folder could not be opened: ") + ex.Message, StatusKind.Error);
        }
    }

    private void RequestDumpElevation()
    {
        Window? owner = Window.GetWindow(this);
        var dialog = new Dialogs.ElevationPromptDialog(Loc.T("Local dump collection"));

        if (owner is not null)
        {
            dialog.Owner = owner;
        }

        if (dialog.ShowDialog() != true)
        {
            ToastRequested?.Invoke(Loc.T("Administrator elevation was cancelled."), StatusKind.Warning);
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = AppInfo.ExecutablePath,
                UseShellExecute = true,
                Verb = "runas",
                Arguments = "--crashfix"
            });

            // The shell may keep the window alive in the tray; this relaunch must exit cleanly.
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

    // ------------------------------------------------------------------ animations

    /// <summary>
    /// Crash-trace monitor motion: a read-out sweep (translate), a fault ping (scale + opacity)
    /// and two indicator pulses (opacity). Every animated property is GPU composited and capped
    /// at 60 FPS; no bitmap effects are involved.
    /// </summary>
    private void StartMonitorAnimations()
    {
        var sweep = new DoubleAnimation
        {
            From = -58,
            To = 300,
            Duration = TimeSpan.FromSeconds(3.6),
            RepeatBehavior = RepeatBehavior.Forever
        };

        Timeline.SetDesiredFrameRate(sweep, 60);
        CrashSweepTranslate.BeginAnimation(TranslateTransform.XProperty, sweep);

        var pingScale = new DoubleAnimation
        {
            From = 0.6,
            To = 4.2,
            Duration = TimeSpan.FromSeconds(2.8),
            RepeatBehavior = RepeatBehavior.Forever
        };

        Timeline.SetDesiredFrameRate(pingScale, 60);
        CrashPingScale.BeginAnimation(ScaleTransform.ScaleXProperty, pingScale);
        CrashPingScale.BeginAnimation(ScaleTransform.ScaleYProperty, pingScale);

        var pingFade = new DoubleAnimation
        {
            From = 0.5,
            To = 0.0,
            Duration = TimeSpan.FromSeconds(2.8),
            RepeatBehavior = RepeatBehavior.Forever
        };

        Timeline.SetDesiredFrameRate(pingFade, 60);
        CrashPing.BeginAnimation(OpacityProperty, pingFade);

        var recordPulse = new DoubleAnimation
        {
            From = 1.0,
            To = 0.25,
            Duration = TimeSpan.FromSeconds(1.3),
            AutoReverse = true,
            RepeatBehavior = RepeatBehavior.Forever,
            EasingFunction = new SineEase { EasingMode = EasingMode.EaseInOut }
        };

        Timeline.SetDesiredFrameRate(recordPulse, 60);
        CrashRecDot.BeginAnimation(OpacityProperty, recordPulse);

        var faultPulse = new DoubleAnimation
        {
            From = 1.0,
            To = 0.45,
            Duration = TimeSpan.FromSeconds(1.7),
            AutoReverse = true,
            RepeatBehavior = RepeatBehavior.Forever,
            EasingFunction = new SineEase { EasingMode = EasingMode.EaseInOut }
        };

        Timeline.SetDesiredFrameRate(faultPulse, 60);
        CrashFaultDot.BeginAnimation(OpacityProperty, faultPulse);
    }

    private static void AnimateOpacity(UIElement element, double from, double to, int milliseconds)
    {
        var animation = new DoubleAnimation(from, to, TimeSpan.FromMilliseconds(milliseconds))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };

        Timeline.SetDesiredFrameRate(animation, 60);
        element.BeginAnimation(OpacityProperty, animation);
    }

    // ------------------------------------------------------------------ actions

    private async void CrashBrowseReport_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = Loc.T("Select a crash report or minidump"),
            Filter = "Crash records (*.wer;*.dmp;*.mdmp)|*.wer;*.dmp;*.mdmp|" +
                     "Windows Error Reporting (*.wer)|*.wer|" +
                     "Minidump (*.dmp)|*.dmp|" +
                     "All files (*.*)|*.*",
            CheckFileExists = true
        };

        Window? owner = Window.GetWindow(this);
        bool? accepted = owner is null ? dialog.ShowDialog() : dialog.ShowDialog(owner);

        if (accepted == true)
        {
            await AnalyzeAsync(dialog.FileName);
        }
    }

    private async void CrashMonitorExe_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = Loc.T("Select an executable to monitor"),
            Filter = "Windows executable (*.exe)|*.exe|All files (*.*)|*.*",
            CheckFileExists = true
        };

        Window? owner = Window.GetWindow(this);
        bool? accepted = owner is null ? dialog.ShowDialog() : dialog.ShowDialog(owner);

        if (accepted == true)
        {
            await AnalyzeAsync(dialog.FileName, launch: true);
        }
    }

    private async void CrashScanRecent_Click(object sender, RoutedEventArgs e)
    {
        await RefreshRecentCrashesAsync(silent: false);
    }

    private async void RecentCrash_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: CrashRecord record } && !string.IsNullOrWhiteSpace(record.SourcePath))
        {
            await AnalyzeAsync(record.SourcePath);
        }
    }

    private async Task RefreshRecentCrashesAsync(bool silent)
    {
        if (_busy)
        {
            return;
        }

        CrashBusyCard.Visibility = Visibility.Visible;
        CrashBusyText.Text = Loc.T("Scanning the Windows Error Reporting archive…");

        try
        {
            IReadOnlyList<CrashRecord> records = await Task.Run(() => _analysis.ScanRecentCrashes(25));

            CrashRecentList.ItemsSource = records;
            CrashRecentSection.Visibility = Visibility.Visible;
            CrashRecentCount.Text = records.Count + (records.Count == 1 ? " record" : " records");
            CrashRecentEmpty.Visibility = records.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

            if (!silent)
            {
                ToastRequested?.Invoke(
                    records.Count == 0
                        ? Loc.T("No crash report was found in the WER archive.")
                        : records.Count + " crash record(s) found.",
                    records.Count == 0 ? StatusKind.Warning : StatusKind.Success);
            }
        }
        catch (Exception ex)
        {
            if (!silent)
            {
                ToastRequested?.Invoke(Loc.T("Crash archive scan failed: ") + ex.Message, StatusKind.Error);
            }
        }
        finally
        {
            CrashBusyCard.Visibility = Visibility.Collapsed;
        }
    }

    private async Task AnalyzeAsync(string path, bool launch = false)
    {
        if (_busy || string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        if (launch && ProcessInspector.IsAdministrator)
        {
            var confirm = new Dialogs.ConfirmDialog(Loc.T("Run executable as Administrator"),
                Loc.T("This executable will run with this CoreFixKit session's Administrator privileges."),
                Loc.T("Launch & Monitor"), danger: true, detail: path);
            confirm.Owner = Window.GetWindow(this);
            if (confirm.ShowDialog() != true) return;
        }

        _busy = true;
        CrashBusyCard.Visibility = Visibility.Visible;
        CrashBusyText.Text = launch
            ? Loc.T("Launching and monitoring the process (up to 10 seconds)…")
            : Loc.T("Analyzing crash record…");

        try
        {
            CrashAnalysisResult result = launch
                ? await _analysis.AnalyzeLiveAsync(path)
                : await _analysis.AnalyzeAsync(path);
            _result = result;
            Render(result);

            if (result.Success)
            {
                if (CrashHistory.Default.RecordWithStatus(result, out string? historyError) == CrashHistoryWriteStatus.Failed)
                    ToastRequested?.Invoke("Analysis completed, but the crash diary could not be saved: " + historyError, StatusKind.Warning);
                RefreshDiary();
                RefreshDumpStatus();
            }

            await ShowResultsAsync();

            if (!result.Success)
            {
                ToastRequested?.Invoke(
                    result.Error ?? Loc.T("The crash record could not be analyzed."),
                    StatusKind.Error);
            }
            else if (result.ErrorCount > 0)
            {
                ToastRequested?.Invoke(
                    result.ExceptionCodeText + " · " + result.FaultingModuleText,
                    StatusKind.Error);
            }
            else
            {
                ToastRequested?.Invoke(Loc.T("Crash analysis complete."), StatusKind.Success);
            }
        }
        catch (Exception ex)
        {
            ToastRequested?.Invoke(Loc.T("Crash analysis failed: ") + ex.Message, StatusKind.Error);
        }
        finally
        {
            _busy = false;
            CrashBusyCard.Visibility = Visibility.Collapsed;
        }
    }

    // ------------------------------------------------------------------ rendering

    private void Render(CrashAnalysisResult result)
    {
        CrashHeadline.Text = string.IsNullOrWhiteSpace(result.Headline) ? Loc.T("Crash recorded") : result.Headline;
        CrashDiagnosis.Text = result.Diagnosis;
        CrashSuggestion.Text = result.Suggestion;

        Brush severityBrush = result.SeverityBrush;
        CrashSeverityBadge.BorderBrush = severityBrush;
        CrashSeverityText.Foreground = severityBrush;
        CrashSeverityText.Text = result.Severity.ToUpperInvariant();
        CrashSignatureCard.BorderBrush = TintedBorder(severityBrush, 0.42);
        CrashSourceBadge.Text = result.SourceText.StartsWith("Windows Error Reporting", StringComparison.Ordinal)
            ? Loc.T("WER")
            : result.Source switch
            {
                CrashSourceKind.MiniDump => Loc.T("DUMP"),
                CrashSourceKind.LiveMonitor => Loc.T("LIVE"),
                CrashSourceKind.KernelDump => Loc.T("KERNEL"),
                _ => "—"
            };

        CrashCodeBadge.Text = result.ExceptionCode is null ? Loc.T("NO CODE") : result.ExceptionCodeText;
        CrashApplicationName.Text = string.IsNullOrWhiteSpace(result.ApplicationName) ? "—" : result.ApplicationName;
        CrashEventTime.Text = result.EventTimeText;
        CrashExceptionName.Text = string.IsNullOrWhiteSpace(result.ExceptionName)
            ? (result.ExceptionCode is null ? "—" : result.ExceptionCodeText)
            : result.ExceptionName;
        CrashProcessArch.Text = result.ProcessArchitectureText;

        CrashKernelCard.Visibility = result.IsKernelDump ? Visibility.Visible : Visibility.Collapsed;
        if (result.IsKernelDump)
        {
            CrashKernelKind.Text = string.IsNullOrWhiteSpace(result.DumpKindText) ? "—" : result.DumpKindText;
            CrashKernelBuild.Text = string.IsNullOrWhiteSpace(result.KernelBuildText) ? "—" : result.KernelBuildText;
            CrashKernelDrivers.Text = result.KernelModuleCount == 0
                ? "none recorded"
                : result.KernelModuleCount + " drivers";
            CrashKernelParameters.Text = result.BugCheckParametersText;
            CrashKernelStack.Text = result.StackHits.Count == 0
                ? (string.IsNullOrWhiteSpace(result.KernelReaderNote)
                    ? Loc.T("No kernel stack frame could be mapped onto a recorded driver.")
                    : result.KernelReaderNote)
                : Loc.T("Kernel stack: ") + string.Join("  →  ", result.StackHits.Take(8).Select(hit => hit.Text));
        }

        CrashModuleName.Text = result.FaultingModuleText;
        CrashModulePath.Text = result.FaultingModulePath;
        CrashModulePath.Visibility = string.IsNullOrWhiteSpace(result.FaultingModulePath)
            ? Visibility.Collapsed
            : Visibility.Visible;
        CrashModuleOffset.Text = Loc.T("Offset: ") + result.ModuleOffsetText +
            "\nInstruction: " + (result.ExceptionAddress is ulong instruction ? "0x" + instruction.ToString("X") : "—") +
            "\nAccessed memory: " + result.AccessAddressText;
        CrashModuleArch.Text = result.ModuleToDisplayArchitecture();
        CrashModuleSize.Text = result.ModuleToDisplaySize();
        CrashModuleEvidence.Text = result.ModuleToDisplayEvidence();

        ApplyModuleStateBadge(result);

        CrashFindings.ItemsSource = result.Findings;
        CrashRecommendations.ItemsSource = result.Recommendations;

        bool canOpenCoreFix = !string.IsNullOrWhiteSpace(result.ApplicationPath) &&
                              result.ApplicationPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);
        CrashOpenCoreFixButton.Visibility = canOpenCoreFix ? Visibility.Visible : Visibility.Collapsed;
    }

    /// <summary>Severity-tinted card outline without introducing an effect or a new brush resource.</summary>
    private static Brush TintedBorder(Brush source, double opacity)
    {
        if (source is not SolidColorBrush solid)
        {
            return source;
        }

        var tinted = new SolidColorBrush(Color.FromArgb(
            (byte)Math.Clamp(opacity * 255, 0, 255),
            solid.Color.R,
            solid.Color.G,
            solid.Color.B));

        tinted.Freeze();
        return tinted;
    }

    private void ApplyModuleStateBadge(CrashAnalysisResult result)
    {
        CrashModuleInfo? faulting = result.Modules.FirstOrDefault(m => m.IsFaulting);

        (string Text, Brush Brush) state = faulting switch
        {
            null => (Loc.T("NOT RECORDED"), (Brush)FindResource("TextMutedBrush")),
            { IsDiskIdentityVerified: false } => (Loc.T("IDENTITY UNVERIFIED"), (Brush)FindResource("AccentAmberBrush")),
            { FileExists: false } => (Loc.T("NOT ON DISK"), (Brush)FindResource("AccentRoseBrush")),
            { FileSizeBytes: 0 } => (Loc.T("CORRUPT"), (Brush)FindResource("AccentRoseBrush")),
            { IsValidImage: false } => (Loc.T("INVALID IMAGE"), (Brush)FindResource("AccentRoseBrush")),
            _ when faulting.Architecture != PeArchitecture.Unknown &&
                   result.ProcessArchitecture != PeArchitecture.Unknown &&
                   faulting.Architecture != result.ProcessArchitecture
                => (Loc.T("ARCH MISMATCH"), (Brush)FindResource("AccentRoseBrush")),
            { IsLocalOverlay: true } => (Loc.T("LOCAL OVERLAY"), (Brush)FindResource("AccentAmberBrush")),
            { IsSystemModule: true } => (Loc.T("SYSTEM MODULE"), (Brush)FindResource("AccentAmberBrush")),
            _ => (Loc.T("VALIDATED"), (Brush)FindResource("AccentEmeraldBrush"))
        };

        CrashModuleStateBadge.BorderBrush = state.Brush;
        CrashModuleStateText.Foreground = state.Brush;
        CrashModuleStateText.Text = state.Text;
    }

    private async Task ShowResultsAsync()
    {
        if (CrashResultsScroll.Visibility == Visibility.Visible)
        {
            return;
        }

        CrashResultsScroll.Visibility = Visibility.Visible;
        CrashResultsScroll.Opacity = 0;
        CrashResultsSlide.Y = 18;
        AnimateOpacity(CrashResultsScroll, 0, 1, 200);

        var slide = new DoubleAnimation(18, 0, TimeSpan.FromMilliseconds(220))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };
        Timeline.SetDesiredFrameRate(slide, 60);
        CrashResultsSlide.BeginAnimation(TranslateTransform.YProperty, slide);

        AnimateOpacity(CrashIdleHero, 1, 0, 120);
        await Task.Delay(130);
        CrashIdleHero.Visibility = Visibility.Collapsed;
        CrashIdleHero.Opacity = 1;
    }

    private async void CrashReset_Click(object sender, RoutedEventArgs e)
    {
        CrashIdleHero.Visibility = Visibility.Visible;
        CrashIdleHero.Opacity = 0;
        AnimateOpacity(CrashIdleHero, 0, 1, 180);

        AnimateOpacity(CrashResultsScroll, 1, 0, 120);
        await Task.Delay(130);
        CrashResultsScroll.Visibility = Visibility.Collapsed;
        CrashResultsScroll.Opacity = 1;
    }

    private async void CrashOpenCoreFix_Click(object sender, RoutedEventArgs e)
    {
        if (_result is null || string.IsNullOrWhiteSpace(_result.ApplicationPath))
        {
            return;
        }

        if (OpenInCoreFixRequested is null)
        {
            return;
        }

        await OpenInCoreFixRequested(_result.ApplicationPath);
    }

    // ------------------------------------------------------------------ reports

    private void CrashCopyReport_Click(object sender, RoutedEventArgs e)
    {
        if (_result is null)
        {
            return;
        }

        try
        {
            Clipboard.SetText(CrashReportService.BuildTextReport(_result));
            ToastRequested?.Invoke(Loc.T("Crash report copied to the clipboard."), StatusKind.Success);
        }
        catch (Exception ex)
        {
            ToastRequested?.Invoke(Loc.T("Could not copy the report: ") + ex.Message, StatusKind.Error);
        }
    }

    private void CrashExportReport_Click(object sender, RoutedEventArgs e)
    {
        if (_result is null)
        {
            return;
        }

        var dialog = new SaveFileDialog
        {
            Title = Loc.T("Export crash report"),
            Filter = "Text report (*.txt)|*.txt|JSON report (*.json)|*.json",
            FileName = DiagnosticReportService.BuildSuggestedFileName(
                "CoreFixKit_CrashFix",
                string.IsNullOrWhiteSpace(_result.ApplicationPath) ? _result.InputPath : _result.ApplicationPath,
                "txt")
        };

        Window? owner = Window.GetWindow(this);
        bool? accepted = owner is null ? dialog.ShowDialog() : dialog.ShowDialog(owner);

        if (accepted != true)
        {
            return;
        }

        try
        {
            bool json = dialog.FileName.EndsWith(".json", StringComparison.OrdinalIgnoreCase);
            string content = json
                ? CrashReportService.BuildJsonReport(_result)
                : CrashReportService.BuildTextReport(_result);

            File.WriteAllText(dialog.FileName, content, new UTF8Encoding(false));
            ToastRequested?.Invoke(Loc.T("Crash report exported."), StatusKind.Success);
        }
        catch (Exception ex)
        {
            ToastRequested?.Invoke(Loc.T("Export failed: ") + ex.Message, StatusKind.Error);
        }
    }
}

/// <summary>Small presentation helpers for the faulting-module card.</summary>
file static class CrashAnalysisPresentationExtensions
{
    public static string ModuleToDisplayArchitecture(this CrashAnalysisResult result)
    {
        CrashModuleInfo? module = result.Modules.FirstOrDefault(m => m.IsFaulting);
        return module is null || module.Architecture == PeArchitecture.Unknown
            ? "—"
            : module.ArchitectureText;
    }

    public static string ModuleToDisplaySize(this CrashAnalysisResult result)
    {
        CrashModuleInfo? module = result.Modules.FirstOrDefault(m => m.IsFaulting);
        return module is null ? "—" : module.SizeText;
    }

    public static string ModuleToDisplayEvidence(this CrashAnalysisResult result)
    {
        CrashModuleInfo? module = result.Modules.FirstOrDefault(m => m.IsFaulting);

        if (module is null)
        {
            if (result.IsKernelDump)
            {
                return Loc.T("The dump did not attribute the faulting address to a loaded driver.");
            }

            return result.Source == CrashSourceKind.LiveMonitor
                ? "A live launch cannot report a faulting module: Windows only records it in a .wer report or a minidump."
                : Loc.T("The crash record does not name a faulting module.");
        }

        string evidence = module.EvidenceText;

        if (result.IsKernelDump)
        {
            evidence += module.FileExists && module.IsValidImage
                ? " The driver range and the file on disk were both validated."
                : string.Empty;

            if (result.StackHits.Count > 0)
            {
                evidence += " Kernel stack: " + string.Join(", ", result.StackHits.Take(5).Select(hit => hit.Text)) + ".";
            }

            return evidence;
        }

        if (!string.IsNullOrWhiteSpace(module.ShadowedSystemPath))
        {
            evidence += " Windows would otherwise load " + module.ShadowedSystemPath + ".";
        }

        return evidence;
    }
}

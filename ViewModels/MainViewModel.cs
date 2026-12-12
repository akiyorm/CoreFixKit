using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Runtime.CompilerServices;
using WhyCantIDelete.Models;
using WhyCantIDelete.Models.CoreFix;
using WhyCantIDelete.Services;
using WhyCantIDelete.Services.Localization;

namespace WhyCantIDelete.ViewModels;

/// <summary>The four focused pages of the compact shell.</summary>
public enum AppPage
{
    Home = 0,
    Results = 1,
    Inspector = 2,
    Evidence = 3,
    Settings = 4,
    CoreFixLib = 5,
    CrashFix = 6,
    Updates = 7
}

/// <summary>Visual state of the Page 1 orb.</summary>
public enum OrbVisualState
{
    Idle,
    Scanning,
    Locked,
    Unlocked,
    Warning
}

/// <summary>
/// Page state and presentation data for the compact WHY-CANT-I-DELETE shell.
/// All Windows actions stay in the window/services; this object only describes state.
/// </summary>
public sealed class MainViewModel : INotifyPropertyChanged
{
    private readonly AppSettings _settings;

    private AppPage _currentPage = AppPage.Home;
    private OrbVisualState _orbState = OrbVisualState.Idle;
    private string _orbTitle = "Drop a file or folder here";
    private string _orbSubtitle = "or choose a target below to inspect locks";

    private string _targetPath = string.Empty;
    private string _targetName = string.Empty;
    private bool _targetIsDirectory;

    private bool _isBusy;
    private bool _isScanning;
    private bool _isUpdateBusy;
    private string _statusText = "Ready. Choose a file or folder to inspect.";
    private string _scanMetaText = string.Empty;
    private ScanResult? _lastResult;

    private LockedProcessInfo? _selectedLock;

    private bool _isAdmin;
    private string _privilegeText = "Standard User";
    private string _privilegeDetailText = "Restart to inspect protected processes and services.";

    private string _updateStatusText = "Update status has not been checked.";
    private string? _releaseUrl;
    private string? _releaseDownloadUrl;
    private bool _isUpdateAvailable;
    private string _latestReleaseVersion = string.Empty;
    private double _updateProgress;

    // Single source of truth for the displayed version. Seeded from the update
    // channel and refreshed whenever an update check reports a newer build.
    private string _currentVersion = AppInfo.AppVersion;

    public MainViewModel(AppSettings settings)
    {
        _settings = settings;
        ApplyPendingUpdateState();
    }

    /// <summary>
    /// After a silent install the installer restarts the application. The marker written before
    /// the install tells this start whether the new build arrived, so the update page can finish
    /// its progress bar at 100% or report that the install did not complete.
    /// </summary>
    private void ApplyPendingUpdateState()
    {
        string? expected = UpdateInstaller.TakePendingInstall();

        if (expected is null)
        {
            return;
        }

        UpdateProgress = 100;
        UpdateStatusText = string.Equals(expected, _currentVersion, StringComparison.Ordinal)
            ? Loc.Format("Update installed (v{0}).", _currentVersion)
            : Loc.Format("The update did not finish. This build is still v{0}.", _currentVersion);
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public AppSettings Settings => _settings;

    public ObservableCollection<LockedProcessInfo> Locks { get; } = new();

    public ObservableCollection<ExecutableCandidate> CoreExecutableCandidates { get; } = new();

    // ------------------------------------------------------------------ navigation

    public AppPage CurrentPage
    {
        get => _currentPage;
        set
        {
            if (!SetProperty(ref _currentPage, value))
            {
                return;
            }

            OnPropertyChanged(nameof(IsHomePage));
            OnPropertyChanged(nameof(IsResultsPage));
            OnPropertyChanged(nameof(IsInspectorPage));
            OnPropertyChanged(nameof(IsSettingsPage));
            OnPropertyChanged(nameof(IsSubPage));
            OnPropertyChanged(nameof(PageTitle));
        }
    }

    public bool IsHomePage => _currentPage == AppPage.Home;

    public bool IsResultsPage => _currentPage == AppPage.Results;

    public bool IsInspectorPage => _currentPage == AppPage.Inspector;

    public bool IsSettingsPage => _currentPage == AppPage.Settings;

    public bool IsSubPage => _currentPage != AppPage.Home;

    public string PageTitle => _currentPage switch
    {
        AppPage.Results => Loc.T("Lock Results"),
        AppPage.Inspector => Loc.T("Inspector"),
        AppPage.Evidence => Loc.T("Scan Evidence"),
        AppPage.Settings => Loc.T("Settings"),
        AppPage.CoreFixLib => "CoreFixLib",
        AppPage.CrashFix => "CrashFix",
        AppPage.Updates => "Updates",
        _ => "DeleteFix"
    };

    // ------------------------------------------------------------------ orb

    public OrbVisualState OrbState
    {
        get => _orbState;
        set => SetProperty(ref _orbState, value);
    }

    public string OrbTitle
    {
        get => _orbTitle;
        set => SetProperty(ref _orbTitle, value);
    }

    public string OrbSubtitle
    {
        get => _orbSubtitle;
        set => SetProperty(ref _orbSubtitle, value);
    }

    // ------------------------------------------------------------------ target

    public string TargetPath => _targetPath;

    public string TargetName => _targetName;

    public bool TargetIsDirectory => _targetIsDirectory;

    public bool HasTarget => !string.IsNullOrWhiteSpace(_targetPath);

    public string TargetKindLabel => _targetIsDirectory ? "Folder" : "File";

    public void SetTarget(string path)
    {
        _targetPath = path ?? string.Empty;

        string trimmed = _targetPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string name = Path.GetFileName(trimmed);

        _targetName = string.IsNullOrWhiteSpace(name) ? _targetPath : name;
        _targetIsDirectory = Directory.Exists(_targetPath);

        OnPropertyChanged(nameof(TargetPath));
        OnPropertyChanged(nameof(TargetName));
        OnPropertyChanged(nameof(TargetIsDirectory));
        OnPropertyChanged(nameof(HasTarget));
        OnPropertyChanged(nameof(TargetKindLabel));
        OnPropertyChanged(nameof(CanScheduleRebootDeleteForTarget));
        OnPropertyChanged(nameof(CanExecutePrimaryDeleteAction));
    }

    public void ClearTarget()
    {
        _targetPath = string.Empty;
        _targetName = string.Empty;
        _targetIsDirectory = false;

        OnPropertyChanged(nameof(TargetPath));
        OnPropertyChanged(nameof(TargetName));
        OnPropertyChanged(nameof(TargetIsDirectory));
        OnPropertyChanged(nameof(HasTarget));
        OnPropertyChanged(nameof(TargetKindLabel));
        OnPropertyChanged(nameof(CanScheduleRebootDeleteForTarget));
        OnPropertyChanged(nameof(CanExecutePrimaryDeleteAction));
    }

    // ------------------------------------------------------------------ scanning / status

    public bool IsBusy
    {
        get => _isBusy;
        set
        {
            if (!SetProperty(ref _isBusy, value))
            {
                return;
            }

            OnPropertyChanged(nameof(IsIdle));
            OnPropertyChanged(nameof(CanExecutePrimaryDeleteAction));
        }
    }

    public bool IsIdle => !_isBusy;

    public bool IsScanning
    {
        get => _isScanning;
        set
        {
            if (SetProperty(ref _isScanning, value))
            {
                OnPropertyChanged(nameof(CanExecutePrimaryDeleteAction));
            }
        }
    }

    public string StatusText
    {
        get => _statusText;
        set => SetProperty(ref _statusText, value);
    }

    public string ScanMetaText
    {
        get => _scanMetaText;
        set => SetProperty(ref _scanMetaText, value);
    }

    public ScanResult? LastResult
    {
        get => _lastResult;
        set
        {
            if (!SetProperty(ref _lastResult, value))
            {
                return;
            }

            OnPropertyChanged(nameof(HasScan));
        }
    }

    public bool HasScan => _lastResult is not null;

    // ------------------------------------------------------------------ scan evidence page

    private string _evidenceVerdictText = string.Empty;
    private string _evidenceReadText = string.Empty;
    private string _evidenceDeleteText = string.Empty;
    private string _evidenceLayersText = string.Empty;
    private string _evidenceScaleText = string.Empty;
    private string _evidenceWarningsText = string.Empty;

    public string EvidenceVerdictText
    {
        get => _evidenceVerdictText;
        private set => SetProperty(ref _evidenceVerdictText, value);
    }

    public string EvidenceReadText
    {
        get => _evidenceReadText;
        private set => SetProperty(ref _evidenceReadText, value);
    }

    public string EvidenceDeleteText
    {
        get => _evidenceDeleteText;
        private set => SetProperty(ref _evidenceDeleteText, value);
    }

    public string EvidenceLayersText
    {
        get => _evidenceLayersText;
        private set => SetProperty(ref _evidenceLayersText, value);
    }

    public string EvidenceScaleText
    {
        get => _evidenceScaleText;
        private set => SetProperty(ref _evidenceScaleText, value);
    }

    public string EvidenceWarningsText
    {
        get => _evidenceWarningsText;
        private set => SetProperty(ref _evidenceWarningsText, value);
    }

    /// <summary>
    /// Rebuilds the plain-language evidence shown on the DeleteFix evidence page from the
    /// last scan. Only facts the scan recorded are shown; a skipped layer stays visible as skipped.
    /// </summary>
    public void RefreshEvidence()
    {
        ScanResult? result = _lastResult;

        if (result is null)
        {
            EvidenceVerdictText = Loc.T("No scan result is available yet.");
            EvidenceReadText = Loc.T("Not checked");
            EvidenceDeleteText = Loc.T("Not checked");
            EvidenceLayersText = Loc.T("No scan layer has run.");
            EvidenceScaleText = Loc.T("No target scanned.");
            EvidenceWarningsText = Loc.T("No warnings recorded.");
            return;
        }

        if (result.HasLocks)
        {
            EvidenceVerdictText = $"{result.Processes.Count} lock owner(s) verified for this target.";
        }
        else if (result.ProbeLocked)
        {
            EvidenceVerdictText = Loc.T("The target is locked, but no owner was verified.");
        }
        else if (result.IsIndeterminate)
        {
            EvidenceVerdictText = Loc.T("The result is indeterminate: some evidence could not be read.");
        }
        else
        {
            EvidenceVerdictText = Loc.T("No lock owner was found. The target appears free.");
        }

        EvidenceReadText = result.ProbeErrorText;
        EvidenceDeleteText = result.ProbeDeleteText;
        EvidenceLayersText = BuildLayerText(result);
        double seconds = result.Duration.TotalSeconds;
        var scaleParts = new List<string>
        {
            result.TargetIsDirectory ? $"{result.FilesScanned} file(s) scanned" : "1 file scanned",
            $"Duration {seconds:0.00}s"
        };

        // A rate from one or two files says nothing useful, so it is shown only for a real scan.
        if (seconds > 0.02 && result.FilesScanned >= 5)
        {
            scaleParts.Add($"{result.FilesScanned / seconds:0} files/s");
        }

        scaleParts.Add($"{result.Processes.Count} lock owner(s)");
        EvidenceScaleText = string.Join("  ·  ", scaleParts);
        EvidenceWarningsText = result.Warnings.Count == 0
            ? Loc.T("No warnings recorded.")
            : string.Join(Environment.NewLine, result.Warnings);
    }

    private static string BuildLayerText(ScanResult result)
    {
        static string Line(string name, bool performed)
            => $"{(performed ? "[x]" : "[ ]")} {name}";

        return string.Join(Environment.NewLine, new[]
        {
            Line(Loc.T("NT handle scan"), result.DeepScanPerformed),
            Line(Loc.T("Loaded module scan"), result.ModuleScanPerformed),
            Line(Loc.T("Working directory scan"), result.CwdScanPerformed),
            Line(Loc.T("Windows service scan"), result.ServiceScanPerformed)
        });
    }

    /// <summary>Plain-text copy of the last scan evidence, for a report or a support request.</summary>
    public string BuildEvidenceText()
    {
        var lines = new List<string>
        {
            "CoreFixKit DeleteFix - scan evidence",
            $"Target: {TargetPath}",
            $"Kind: {TargetKindLabel}",
            $"Scale: {EvidenceScaleText}",
            $"Verdict: {EvidenceVerdictText}",
            string.Empty,
            "Read probe: " + EvidenceReadText,
            "Delete probe: " + EvidenceDeleteText,
            string.Empty,
            "Layers:",
            EvidenceLayersText,
            string.Empty,
            "Warnings:",
            EvidenceWarningsText
        };

        if (Locks.Count > 0)
        {
            lines.Add(string.Empty);
            lines.Add("Lock owners:");

            foreach (LockedProcessInfo info in Locks)
            {
                lines.Add($"- {info.DisplayName} (PID {info.ProcessId})");
                lines.Add($"  Method: {info.MethodText}");
                lines.Add($"  Lock type: {info.LockTypeText}");
                lines.Add($"  Handles: {info.HandleCountText}");
                lines.Add($"  Protected: {(info.IsProtected ? "yes" : "no")}");
                lines.Add($"  Reason: {info.LockReasonText}");
            }
        }

        return string.Join(Environment.NewLine, lines);
    }

    // ------------------------------------------------------------------ locks

    public bool HasLocks => Locks.Count > 0;

    public string LockCountText => Locks.Count == 1 ? "1 Lock" : $"{Locks.Count} Locks";

    /// <summary>
    /// True when any lock is DLL/MODULE, WORKING DIR (CWD), RUNNING EXE, or a sharing-violation escalation requires tree kill.
    /// </summary>
    public bool RequiresProcessTreeMode { get; private set; }

    /// <summary>True when every detected lock owner is protected (critical OS or kernel/anti-cheat).</summary>
    public bool AllLocksProtectedOnly { get; private set; }

    public string PrimaryDeleteActionText => RequiresProcessTreeMode ? "Kill Process Tree & Delete" : "Unlock & Delete";

    public string SelectedPerItemActionText => (SelectedLock?.RequiresProcessTreeKill == true || RequiresProcessTreeMode)
        ? "Kill Process Tree"
        : "Unlock";

    public bool CanScheduleRebootDeleteForTarget
        => HasTarget && !CriticalProcessGuard.IsProtectedSystemPath(TargetPath);

    public bool CanExecutePrimaryDeleteAction
        => IsIdle && HasTarget && !CriticalProcessGuard.IsProtectedSystemPath(TargetPath) && !AllLocksProtectedOnly;

    public void SetRequiresProcessTreeMode(bool value)
    {
        if (RequiresProcessTreeMode == value) return;
        RequiresProcessTreeMode = value;
        OnPropertyChanged(nameof(RequiresProcessTreeMode));
        OnPropertyChanged(nameof(PrimaryDeleteActionText));
        OnPropertyChanged(nameof(SelectedPerItemActionText));
        OnPropertyChanged(nameof(CanExecutePrimaryDeleteAction));
    }

    public void SetLocks(IEnumerable<LockedProcessInfo> locks)
    {
        Locks.Clear();

        foreach (LockedProcessInfo info in locks)
        {
            Locks.Add(info);
        }

        bool treeMode = Locks.Any(l => l.LoadedModuleDetected || l.CwdDetected);
        SetRequiresProcessTreeMode(treeMode);

        bool allProtected = Locks.Count > 0 && Locks.All(l => l.IsProtected);
        if (AllLocksProtectedOnly != allProtected)
        {
            AllLocksProtectedOnly = allProtected;
            OnPropertyChanged(nameof(AllLocksProtectedOnly));
            OnPropertyChanged(nameof(CanExecutePrimaryDeleteAction));
        }

        OnPropertyChanged(nameof(HasLocks));
        OnPropertyChanged(nameof(LockCountText));
        OnPropertyChanged(nameof(PrimaryDeleteActionText));
        OnPropertyChanged(nameof(SelectedPerItemActionText));
        OnPropertyChanged(nameof(CanScheduleRebootDeleteForTarget));
    }

    public void ClearLocks()
    {
        SetLocks(Array.Empty<LockedProcessInfo>());
        SetRequiresProcessTreeMode(false);
    }

    public LockedProcessInfo? SelectedLock
    {
        get => _selectedLock;
        set
        {
            if (!SetProperty(ref _selectedLock, value))
            {
                return;
            }

            RaiseSelectionState();
        }
    }

    public bool HasSelectedLock => _selectedLock is not null;

    public bool SelectedIsProtected => _selectedLock?.IsProtected == true;

    public bool SelectedCanCloseHandle => _selectedLock?.CanCloseHandle == true;

    public bool SelectedCanKill => _selectedLock?.CanKill == true;

    public bool SelectedCanStopService => _selectedLock?.CanStopService == true;

    public bool SelectedRequiresProcessTreeKill => _selectedLock?.RequiresProcessTreeKill == true || RequiresProcessTreeMode;

    public bool SelectedHasServices => _selectedLock?.HasServices == true;

    public bool SelectedHasHandleEvidence => _selectedLock?.HasHandleEvidence == true;

    public string SelectedServiceLabel => _selectedLock?.ServiceSummaryText ?? string.Empty;

    private void RaiseSelectionState()
    {
        OnPropertyChanged(nameof(HasSelectedLock));
        OnPropertyChanged(nameof(SelectedIsProtected));
        OnPropertyChanged(nameof(SelectedCanCloseHandle));
        OnPropertyChanged(nameof(SelectedCanKill));
        OnPropertyChanged(nameof(SelectedCanStopService));
        OnPropertyChanged(nameof(SelectedHasServices));
        OnPropertyChanged(nameof(SelectedHasHandleEvidence));
        OnPropertyChanged(nameof(SelectedServiceLabel));
        OnPropertyChanged(nameof(SelectedRequiresProcessTreeKill));
        OnPropertyChanged(nameof(SelectedPerItemActionText));
        OnPropertyChanged(nameof(PrimaryDeleteActionText));
    }

    // ------------------------------------------------------------------ elevation

    public bool IsAdmin
    {
        get => _isAdmin;
        set
        {
            if (!SetProperty(ref _isAdmin, value))
            {
                return;
            }

            OnPropertyChanged(nameof(IsNotAdmin));
            OnPropertyChanged(nameof(AdminPillText));
        }
    }

    public bool IsNotAdmin => !_isAdmin;

    public string AdminPillText => _isAdmin ? "ADMIN" : "USER";

    public string PrivilegeText
    {
        get => _privilegeText;
        set => SetProperty(ref _privilegeText, value);
    }

    public string PrivilegeDetailText
    {
        get => _privilegeDetailText;
        set => SetProperty(ref _privilegeDetailText, value);
    }

    // ------------------------------------------------------------------ settings proxies

    public bool SendToRecycleBin
    {
        get => _settings.SendToRecycleBin;
        set
        {
            if (_settings.SendToRecycleBin == value)
            {
                return;
            }

            _settings.SendToRecycleBin = value;
            OnPropertyChanged();
        }
    }

    public bool ConfirmBeforeKill
    {
        get => _settings.ConfirmBeforeKill;
        set
        {
            if (_settings.ConfirmBeforeKill == value)
            {
                return;
            }

            _settings.ConfirmBeforeKill = value;
            OnPropertyChanged();
        }
    }

    public bool ExplorerContextMenuEnabled
    {
        get => _settings.ExplorerContextMenuEnabled;
        set
        {
            if (_settings.ExplorerContextMenuEnabled == value)
            {
                return;
            }

            _settings.ExplorerContextMenuEnabled = value;
            OnPropertyChanged();
        }
    }

    public bool CrashSentinelEnabled
    {
        get => _settings.CrashSentinelEnabled;
        set
        {
            if (_settings.CrashSentinelEnabled == value)
            {
                return;
            }

            _settings.CrashSentinelEnabled = value;
            OnPropertyChanged();
        }
    }

    public bool MinimizeToTray
    {
        get => _settings.MinimizeToTray;
        set
        {
            if (_settings.MinimizeToTray == value)
            {
                return;
            }

            _settings.MinimizeToTray = value;
            OnPropertyChanged();
        }
    }

    public bool RunAtStartup
    {
        get => _settings.RunAtStartup;
        set
        {
            if (_settings.RunAtStartup == value)
            {
                return;
            }

            _settings.RunAtStartup = value;
            OnPropertyChanged();
        }
    }

    // ------------------------------------------------------------------ language

    public const string TurkishLanguageName = "Türkçe";
    public const string EnglishLanguageName = "English";

    /// <summary>Languages shipped today. Add a new entry here when another language is added.</summary>
    public IReadOnlyList<string> LanguageOptions { get; } = new[] { EnglishLanguageName, TurkishLanguageName };

    private bool _languageRestartPending;

    /// <summary>
    /// True when the saved language differs from the one this session was started with, so the
    /// Settings page can ask for a restart before the new language takes effect.
    /// </summary>
    public bool IsLanguageRestartPending
    {
        get => _languageRestartPending;
        private set => SetProperty(ref _languageRestartPending, value);
    }

    /// <summary>
    /// Language shown in Settings. Reading returns the language in effect for this session;
    /// writing stores the preference that the next start applies.
    /// </summary>
    public string SelectedLanguage
    {
        get => Loc.Language == AppLanguage.Turkish ? TurkishLanguageName : EnglishLanguageName;
        set
        {
            string code = string.Equals(value, TurkishLanguageName, StringComparison.Ordinal)
                ? Loc.TurkishCode
                : Loc.EnglishCode;

            if (_settings.Language == code)
            {
                IsLanguageRestartPending = !string.Equals(code, Loc.LanguageCode, StringComparison.OrdinalIgnoreCase);
                OnPropertyChanged();
                return;
            }

            _settings.Language = code;
            IsLanguageRestartPending = !string.Equals(code, Loc.LanguageCode, StringComparison.OrdinalIgnoreCase);
            OnPropertyChanged();
        }
    }

    // ------------------------------------------------------------------ updates

    public bool IsUpdateBusy
    {
        get => _isUpdateBusy;
        set
        {
            if (!SetProperty(ref _isUpdateBusy, value))
            {
                return;
            }

            OnPropertyChanged(nameof(IsUpdateIdle));
            OnPropertyChanged(nameof(IsUpdateProgressVisible));
        }
    }

    public bool IsUpdateIdle => !_isUpdateBusy;

    /// <summary>Update progress in percent: download fills 0-50, install fills 50-100.</summary>
    public double UpdateProgress
    {
        get => _updateProgress;
        set
        {
            if (!SetProperty(ref _updateProgress, Math.Clamp(value, 0d, 100d)))
            {
                return;
            }

            OnPropertyChanged(nameof(IsUpdateProgressVisible));
        }
    }

    public bool IsUpdateProgressVisible => _updateProgress > 0 || _isUpdateBusy;

    /// <summary>Tag of the newest release, without the leading "v".</summary>
    public string LatestReleaseVersion
    {
        get => _latestReleaseVersion;
        private set => SetProperty(ref _latestReleaseVersion, value);
    }

    public string UpdateStatusText
    {
        get => _updateStatusText;
        set => SetProperty(ref _updateStatusText, value);
    }

    public string? ReleaseUrl
    {
        get => _releaseUrl;
        set
        {
            if (!SetProperty(ref _releaseUrl, value))
            {
                return;
            }

            OnPropertyChanged(nameof(HasReleaseLink));
        }
    }

    public bool HasReleaseLink => !string.IsNullOrWhiteSpace(_releaseUrl);

    /// <summary>Direct installer address reported by the update channel, when the release has one.</summary>
    public string? ReleaseDownloadUrl
    {
        get => _releaseDownloadUrl;
        set
        {
            if (!SetProperty(ref _releaseDownloadUrl, value))
            {
                return;
            }

            OnPropertyChanged(nameof(CanInstallUpdate));
        }
    }

    /// <summary>True when the checked release is newer than this build.</summary>
    public bool IsUpdateAvailable
    {
        get => _isUpdateAvailable;
        private set
        {
            if (!SetProperty(ref _isUpdateAvailable, value))
            {
                return;
            }

            OnPropertyChanged(nameof(CanInstallUpdate));
            OnPropertyChanged(nameof(UpdateActionText));
        }
    }

    /// <summary>True when a newer release offers a file that can be downloaded and installed.</summary>
    public bool CanInstallUpdate => _isUpdateAvailable && !string.IsNullOrWhiteSpace(_releaseDownloadUrl);

    /// <summary>
    /// Text of the one update button. Before a check it only checks; after a newer release it
    /// offers the download and install, so one button never starts an install by accident.
    /// </summary>
    public string UpdateActionText => _isUpdateAvailable
        ? Loc.T("Download & install")
        : Loc.T("Check for updates");

    /// <summary>
    /// Current application version (e.g. "1.0.0").
    /// </summary>
    public string AppVersion => _currentVersion;

    public string CurrentVersionText => $"v{_currentVersion}";

    /// <summary>
    /// Header badge text. Pulled from the same version data the update channel
    /// uses, so a new build automatically shows its real version everywhere.
    /// </summary>
    public string VersionBadgeText => $"Version {_currentVersion}";

    public void ApplyUpdateResult(UpdateCheckResult result)
    {
        if (!string.IsNullOrWhiteSpace(result.CurrentVersion) &&
            !string.Equals(_currentVersion, result.CurrentVersion, StringComparison.Ordinal))
        {
            _currentVersion = result.CurrentVersion;
            OnPropertyChanged(nameof(AppVersion));
            OnPropertyChanged(nameof(CurrentVersionText));
            OnPropertyChanged(nameof(VersionBadgeText));
        }

        UpdateStatusText = result.Summary;
        ReleaseUrl = result.ReleaseUrl;
        ReleaseDownloadUrl = result.DownloadUrl;
        IsUpdateAvailable = result.UpdateAvailable;
        LatestReleaseVersion = result.LatestVersion;
    }

    // ------------------------------------------------------------------ plumbing

    private bool SetProperty<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return false;
        }

        field = value;
        OnPropertyChanged(name);
        return true;
    }

    private void OnPropertyChanged([CallerMemberName] string? name = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

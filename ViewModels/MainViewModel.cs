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
    Settings = 3,
    CoreFixLib = 4,
    CrashFix = 5,
    Updates = 6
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

    // Single source of truth for the displayed version. Seeded from the update
    // channel and refreshed whenever an update check reports a newer build.
    private string _currentVersion = AppInfo.AppVersion;

    public MainViewModel(AppSettings settings)
    {
        _settings = settings;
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
        }
    }

    public bool IsUpdateIdle => !_isUpdateBusy;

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

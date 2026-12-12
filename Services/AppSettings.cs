using System.ComponentModel;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text.Json;
using WhyCantIDelete.Models;

namespace WhyCantIDelete.Services;

/// <summary>
/// Per-user application preferences persisted to
/// <c>%LOCALAPPDATA%\CoreFixKit\settings.json</c>.
/// The settings are intentionally small: only behaviour that changes a real Windows action lives here.
/// </summary>
public sealed class AppSettings : INotifyPropertyChanged
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true
    };

    private bool _sendToRecycleBin = true;
    private bool _confirmBeforeKill = true;
    private bool _explorerContextMenuEnabled;
    private bool _crashSentinelEnabled = true;
    private bool _minimizeToTray;
    private bool _runAtStartup;
    private string _language = string.Empty;
    private List<string> _sentinelFolders = new();

    /// <summary>Raised after the user adds or removes an extra sentinel folder.</summary>
    public static event Action? SentinelFoldersChanged;

    public event PropertyChangedEventHandler? PropertyChanged;
    public event Action<string>? SaveFailed;

    public static string SettingsDirectory => AppInfo.DataDirectory;

    public static string SettingsFilePath => Path.Combine(SettingsDirectory, "settings.json");

    /// <summary>When true, deletions go to the Recycle Bin; when false, they are permanent.</summary>
    public bool SendToRecycleBin
    {
        get => _sendToRecycleBin;
        set
        {
            if (_sendToRecycleBin == value)
            {
                return;
            }

            _sendToRecycleBin = value;
            Save();
            OnPropertyChanged();
        }
    }

    /// <summary>When true, destructive process terminations ask for confirmation first.</summary>
    public bool ConfirmBeforeKill
    {
        get => _confirmBeforeKill;
        set
        {
            if (_confirmBeforeKill == value)
            {
                return;
            }

            _confirmBeforeKill = value;
            Save();
            OnPropertyChanged();
        }
    }

    /// <summary>
    /// When true, the per-user Explorer right-click verb is registered in
    /// <c>HKCU\Software\Classes</c>. Disabled by default: the shell is never
    /// modified until the user opts in.
    /// </summary>
    public bool ExplorerContextMenuEnabled
    {
        get => _explorerContextMenuEnabled;
        set
        {
            if (_explorerContextMenuEnabled == value)
            {
                return;
            }

            _explorerContextMenuEnabled = value;
            Save();
            OnPropertyChanged();
        }
    }

    /// <summary>
    /// When true, the tray sentinel watches the Windows Error Reporting folders and the
    /// CoreFixKit dump folder for new crashes, records them in the crash diary and raises a
    /// notification. Enabled by default because it is the only always-on capability.
    /// </summary>
    public bool CrashSentinelEnabled
    {
        get => _crashSentinelEnabled;
        set
        {
            if (_crashSentinelEnabled == value)
            {
                return;
            }

            _crashSentinelEnabled = value;
            Save();
            OnPropertyChanged();
        }
    }

    /// <summary>When true, closing the window hides it to the tray instead of exiting.</summary>
    public bool MinimizeToTray
    {
        get => _minimizeToTray;
        set
        {
            if (_minimizeToTray == value)
            {
                return;
            }

            _minimizeToTray = value;
            Save();
            OnPropertyChanged();
        }
    }

    /// <summary>
    /// When true, CoreFixKit starts minimised to the tray with the current user's Run key
    /// (<c>HKCU\Software\Microsoft\Windows\CurrentVersion\Run</c>). This is not a shell verb.
    /// </summary>
    public bool RunAtStartup
    {
        get => _runAtStartup;
        set
        {
            if (_runAtStartup == value)
            {
                return;
            }

            _runAtStartup = value;
            Save();
            OnPropertyChanged();
        }
    }

    /// <summary>
    /// Saved user-interface language code (<c>en</c> or <c>tr</c>). An empty value means the user
    /// has not chosen yet, so the Windows display language decides at start-up.
    /// </summary>
    public string Language
    {
        get => _language;
        set
        {
            string normalized = value ?? string.Empty;

            if (_language == normalized)
            {
                return;
            }

            _language = normalized;
            Save();
            OnPropertyChanged();
        }
    }

    /// <summary>Extra folders the crash sentinel watches in addition to the WER and dump folders.</summary>
    public IReadOnlyList<string> SentinelFolders => _sentinelFolders;

    public OperationOutcome AddSentinelFolder(string path)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return OperationOutcome.Fail("Select a folder first.");
            }

            string full = Path.GetFullPath(Environment.ExpandEnvironmentVariables(path.Trim().Trim('"')));

            if (!Directory.Exists(full))
            {
                return OperationOutcome.Fail("The folder does not exist: " + full);
            }

            if (_sentinelFolders.Any(folder => string.Equals(folder, full, StringComparison.OrdinalIgnoreCase)))
            {
                return OperationOutcome.Fail("This folder is already watched.");
            }

            if (_sentinelFolders.Count >= 8)
            {
                return OperationOutcome.Fail("Up to 8 extra sentinel folders are supported.");
            }

            _sentinelFolders.Add(full);
            Save(nameof(SentinelFolders));
            OnPropertyChanged(nameof(SentinelFolders));
            SentinelFoldersChanged?.Invoke();

            return OperationOutcome.Ok("The sentinel now also watches " + full + ".", 1);
        }
        catch (Exception ex)
        {
            return OperationOutcome.Fail("The folder could not be added: " + ex.Message);
        }
    }

    public OperationOutcome RemoveSentinelFolder(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return OperationOutcome.Fail("No folder was selected.");
        }

        int removed = _sentinelFolders.RemoveAll(folder =>
            string.Equals(folder, path, StringComparison.OrdinalIgnoreCase));

        if (removed == 0)
        {
            return OperationOutcome.Fail("This folder is not in the sentinel list.");
        }

        Save(nameof(SentinelFolders));
        OnPropertyChanged(nameof(SentinelFolders));
        SentinelFoldersChanged?.Invoke();

        return OperationOutcome.Ok("The sentinel no longer watches " + path + ".", removed);
    }

    public static AppSettings Load()
    {
        var settings = new AppSettings();

        try
        {
            string source = File.Exists(SettingsFilePath)
                ? SettingsFilePath
                : AppInfo.LegacySettingsFilePath;

            if (!File.Exists(source))
            {
                return settings;
            }

            SettingsData? data = JsonSerializer.Deserialize<SettingsData>(
                File.ReadAllText(source),
                SerializerOptions);

            if (data is not null)
            {
                settings._sendToRecycleBin = data.SendToRecycleBin;
                settings._confirmBeforeKill = data.ConfirmBeforeKill;
                settings._explorerContextMenuEnabled = data.ExplorerContextMenuEnabled;
                settings._crashSentinelEnabled = data.CrashSentinelEnabled;
                settings._minimizeToTray = data.MinimizeToTray;
                settings._runAtStartup = data.RunAtStartup;
                settings._language = data.Language ?? string.Empty;
                settings._sentinelFolders = (data.SentinelFolders ?? new List<string>())
                    .Where(folder => !string.IsNullOrWhiteSpace(folder))
                    .ToList();
            }
        }
        catch
        {
            // A corrupt or unreadable settings file must never block startup; defaults apply.
        }

        return settings;
    }

    public string? LastSaveError { get; private set; }

    public void Save([CallerMemberName] string? changedProperty = null)
    {
        try
        {
            Directory.CreateDirectory(SettingsDirectory);

            using var transaction = PersistentFile.Acquire(SettingsFilePath);
            string source = File.Exists(SettingsFilePath) ? SettingsFilePath : AppInfo.LegacySettingsFilePath;
            var current = File.Exists(source)
                ? JsonSerializer.Deserialize<SettingsData>(File.ReadAllText(source), SerializerOptions)
                    ?? throw new InvalidDataException("The existing preferences could not be read.")
                : new SettingsData();
            var data = new SettingsData
            {
                SendToRecycleBin = _sendToRecycleBin,
                ConfirmBeforeKill = _confirmBeforeKill,
                ExplorerContextMenuEnabled = _explorerContextMenuEnabled,
                CrashSentinelEnabled = _crashSentinelEnabled,
                MinimizeToTray = _minimizeToTray,
                RunAtStartup = _runAtStartup,
                Language = _language,
                SentinelFolders = _sentinelFolders
            };

            // A property setter changes only that property; preserve other instances' preferences.
            if (changedProperty is not null && changedProperty != nameof(Save))
            {
                var property = typeof(SettingsData).GetProperty(changedProperty);
                if (property is not null) property.SetValue(current, property.GetValue(data));
                data = current;
            }
            PersistentFile.Write(SettingsFilePath, JsonSerializer.Serialize(data, SerializerOptions));
            LastSaveError = null;
        }
        catch (Exception ex)
        {
            LastSaveError = ex.Message;
            SaveFailed?.Invoke(ex.Message);
            System.Diagnostics.Trace.TraceError("CoreFixKit settings could not be saved: {0}", ex.Message);
            // Preferences are best effort; a read-only profile must not crash the application.
        }
    }

    private void OnPropertyChanged([CallerMemberName] string? name = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

    private sealed class SettingsData
    {
        public bool SendToRecycleBin { get; set; } = true;

        public bool ConfirmBeforeKill { get; set; } = true;

        public bool ExplorerContextMenuEnabled { get; set; } = false;

        public bool CrashSentinelEnabled { get; set; } = true;

        public bool MinimizeToTray { get; set; } = false;

        public bool RunAtStartup { get; set; } = false;

        public string? Language { get; set; }

        public List<string>? SentinelFolders { get; set; }
    }
}

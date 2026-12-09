using System.ComponentModel;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text.Json;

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

    public event PropertyChangedEventHandler? PropertyChanged;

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
            }
        }
        catch
        {
            // A corrupt or unreadable settings file must never block startup; defaults apply.
        }

        return settings;
    }

    public void Save()
    {
        try
        {
            Directory.CreateDirectory(SettingsDirectory);

            var data = new SettingsData
            {
                SendToRecycleBin = _sendToRecycleBin,
                ConfirmBeforeKill = _confirmBeforeKill
            };

            File.WriteAllText(SettingsFilePath, JsonSerializer.Serialize(data, SerializerOptions));
        }
        catch
        {
            // Preferences are best effort; a read-only profile must not crash the application.
        }
    }

    private void OnPropertyChanged([CallerMemberName] string? name = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

    private sealed class SettingsData
    {
        public bool SendToRecycleBin { get; set; } = true;

        public bool ConfirmBeforeKill { get; set; } = true;
    }
}

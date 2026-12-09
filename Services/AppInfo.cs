using System.IO;

namespace WhyCantIDelete.Services;

/// <summary>
/// Single source of truth for product identity and on-disk locations.
/// The assembly keeps its historic internal namespace; every user-visible string uses CoreFixKit.
/// </summary>
public static class AppInfo
{
    public const string ProductName = "CoreFixKit";

    public const string Tagline = "Windows diagnostics & repair suite";

    public static string ExecutablePath
    {
        get
        {
            string? processPath = Environment.ProcessPath;

            if (!string.IsNullOrWhiteSpace(processPath) && File.Exists(processPath))
            {
                return processPath;
            }

            return Path.Combine(AppContext.BaseDirectory, ProductName + ".exe");
        }
    }

    public static string DataDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        ProductName);

    public static string LogDirectory => Path.Combine(DataDirectory, "logs");

    public static string SettingsFilePath => Path.Combine(DataDirectory, "settings.json");

    /// <summary>Pre-2.1 location, read once so existing preferences survive the rebrand.</summary>
    public static string LegacyDataDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "WhyCantIDelete");

    public static string LegacySettingsFilePath => Path.Combine(LegacyDataDirectory, "settings.json");
}

using System.IO;
using System.Reflection;

namespace WhyCantIDelete.Services;

/// <summary>
/// Single source of truth for product identity and on-disk locations.
/// The assembly keeps its historic internal namespace; every user-visible string uses CoreFixKit.
/// </summary>
public static class AppInfo
{
    public const string ProductName = "CoreFixKit";

    public const string Tagline = "Windows diagnostics & repair suite";

    private static readonly Lazy<string> ResolvedAppVersion = new(ResolveVersion);

    /// <summary>
    /// Application version resolved dynamically from assembly metadata (single source of truth).
    /// </summary>
    public static string AppVersion => ResolvedAppVersion.Value;

    private static string ResolveVersion()
    {
        Assembly assembly = typeof(AppInfo).Assembly;

        // 1. Check AssemblyInformationalVersionAttribute (strip source revision '+...' metadata if present)
        var infoAttr = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>();
        if (infoAttr != null && !string.IsNullOrWhiteSpace(infoAttr.InformationalVersion))
        {
            string raw = infoAttr.InformationalVersion.Trim();
            int plusIndex = raw.IndexOf('+');
            if (plusIndex >= 0)
            {
                raw = raw.Substring(0, plusIndex).Trim();
            }

            if (!string.IsNullOrEmpty(raw))
            {
                return raw;
            }
        }

        // 2. Fallback to Assembly.GetName().Version formatted as Major.Minor.Build
        Version? version = assembly.GetName().Version;
        if (version != null)
        {
            int build = version.Build >= 0 ? version.Build : 0;
            return $"{version.Major}.{version.Minor}.{build}";
        }

        return "0.0.0";
    }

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

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Principal;
using System.Text;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using WhyCantIDelete.Interop;
using WhyCantIDelete.Models;

namespace WhyCantIDelete.Services;

/// <summary>
/// Process metadata helpers: image paths, icons, elevation state and risk classification.
/// All methods are defensive because many Windows processes reject inspection from a standard user.
/// </summary>
internal static class ProcessInspector
{
    private static readonly ConcurrentDictionary<string, ImageSource?> IconCache =
        new(StringComparer.OrdinalIgnoreCase);

    private static readonly Dictionary<string, string> FriendlyNames =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["explorer"] = "Windows Explorer",
            ["csrss"] = "Client Server Runtime Process",
            ["lsass"] = "Local Security Authority Process",
            ["smss"] = "Session Manager Subsystem",
            ["wininit"] = "Windows Start-Up Application",
            ["winlogon"] = "Windows Logon Application",
            ["services"] = "Service Control Manager",
            ["svchost"] = "Service Host Process",
            ["dwm"] = "Desktop Window Manager",
            ["fontdrvhost"] = "Font Driver Host",
            ["sihost"] = "Shell Infrastructure Host",
            ["lsm"] = "Local Session Manager",
            ["registry"] = "Registry",
            ["system"] = "System",
            ["idle"] = "System Idle Process",
            ["runtimebroker"] = "Runtime Broker",
            ["searchindexer"] = "Windows Search Indexer",
            ["searchhost"] = "Windows Search Host",
            ["shellexperiencehost"] = "Shell Experience Host",
            ["startmenuexperiencehost"] = "Start Menu Experience Host",
            ["textinputhost"] = "Input Experience Host",
            ["applicationframehost"] = "Application Frame Host",
            ["onedrive"] = "Microsoft OneDrive",
            ["code"] = "Visual Studio Code",
            ["devenv"] = "Microsoft Visual Studio",
            ["winword"] = "Microsoft Word",
            ["excel"] = "Microsoft Excel",
            ["powerpnt"] = "Microsoft PowerPoint",
            ["outlook"] = "Microsoft Outlook",
            ["chrome"] = "Google Chrome",
            ["msedge"] = "Microsoft Edge",
            ["firefox"] = "Mozilla Firefox",
            ["notepad"] = "Notepad",
            ["notepad++"] = "Notepad++",
            ["powershell"] = "Windows PowerShell",
            ["pwsh"] = "PowerShell 7",
            ["cmd"] = "Command Prompt",
            ["windowsterminal"] = "Windows Terminal",
            ["wt"] = "Windows Terminal",
            ["7zfm"] = "7-Zip File Manager",
            ["winrar"] = "WinRAR",
            ["vlc"] = "VLC media player",
            ["spotify"] = "Spotify",
            ["discord"] = "Discord",
            ["steam"] = "Steam",
            ["taskmgr"] = "Task Manager",
            ["regedit"] = "Registry Editor",
            ["mmc"] = "Microsoft Management Console"
        };

    private static readonly HashSet<string> CriticalProcessNames =
        new(StringComparer.OrdinalIgnoreCase)
        {
            "system",
            "idle",
            "registry",
            "memory compression",
            "secure system",
            "csrss",
            "lsass",
            "smss",
            "wininit",
            "winlogon",
            "services",
            "svchost",
            "dwm",
            "fontdrvhost",
            "sihost",
            "lsm"
        };

    private static readonly HashSet<string> ShellProcessNames =
        new(StringComparer.OrdinalIgnoreCase)
        {
            "explorer"
        };

    public static bool IsAdministrator
    {
        get
        {
            try
            {
                using WindowsIdentity identity = WindowsIdentity.GetCurrent();
                return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch
            {
                return false;
            }
        }
    }

    public static bool IsCriticalProcess(string processName)
    {
        string name = NormalizeName(processName);
        return CriticalProcessNames.Contains(name);
    }

    public static bool IsShellProcess(string processName)
    {
        string name = NormalizeName(processName);
        return ShellProcessNames.Contains(name);
    }

    public static string GetFriendlyName(string processName)
    {
        string name = NormalizeName(processName);
        return FriendlyNames.TryGetValue(name, out string? friendly) ? friendly : processName;
    }

    public static string GetProcessNameSafe(int processId, string? fallback = null)
    {
        try
        {
            using Process process = Process.GetProcessById(processId);
            return process.ProcessName;
        }
        catch
        {
            return fallback ?? $"PID {processId}";
        }
    }

    public static string? GetExecutablePath(int processId)
    {
        IntPtr handle = NativeMethods.OpenProcess(
            NativeMethods.PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            processId);

        if (handle == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            return QueryImagePath(handle);
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }
    }

    public static string? QueryImagePath(IntPtr processHandle)
    {
        const int initialCapacity = 1024;
        var buffer = new StringBuilder(initialCapacity);
        uint size = initialCapacity;

        if (NativeMethods.QueryFullProcessImageNameW(processHandle, 0, buffer, ref size))
        {
            return buffer.ToString();
        }

        return null;
    }

    public static bool IsProcessElevated(IntPtr processHandle)
    {
        if (!NativeMethods.OpenProcessToken(processHandle, NativeMethods.TOKEN_QUERY, out IntPtr token))
        {
            return false;
        }

        try
        {
            IntPtr buffer = System.Runtime.InteropServices.Marshal.AllocHGlobal(sizeof(int));
            try
            {
                if (!NativeMethods.GetTokenInformation(
                        token,
                        NativeMethods.TokenElevationClass,
                        buffer,
                        sizeof(int),
                        out _))
                {
                    return false;
                }

                return System.Runtime.InteropServices.Marshal.ReadInt32(buffer) != 0;
            }
            finally
            {
                System.Runtime.InteropServices.Marshal.FreeHGlobal(buffer);
            }
        }
        finally
        {
            NativeMethods.CloseHandle(token);
        }
    }

    public static bool IsProcessElevated(int processId)
    {
        IntPtr handle = NativeMethods.OpenProcess(
            NativeMethods.PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            processId);

        if (handle == IntPtr.Zero)
        {
            return false;
        }

        try
        {
            return IsProcessElevated(handle);
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }
    }

    public static string? GetWindowTitle(int processId)
    {
        try
        {
            using Process process = Process.GetProcessById(processId);
            string title = process.MainWindowTitle;
            return string.IsNullOrWhiteSpace(title) ? null : title.Trim();
        }
        catch
        {
            return null;
        }
    }

    public static ImageSource? GetProcessIcon(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath) || !File.Exists(executablePath))
        {
            return null;
        }

        return IconCache.GetOrAdd(executablePath, static path =>
        {
            try
            {
                using System.Drawing.Icon? icon = System.Drawing.Icon.ExtractAssociatedIcon(path);
                if (icon is null)
                {
                    return null;
                }

                BitmapSource source = Imaging.CreateBitmapSourceFromHIcon(
                    icon.Handle,
                    Int32Rect.Empty,
                    BitmapSizeOptions.FromEmptyOptions());

                source.Freeze();
                return source;
            }
            catch
            {
                return null;
            }
        });
    }

    public static void Enrich(LockedProcessInfo info)
    {
        string processName = info.ProcessName;

        try
        {
            using Process process = Process.GetProcessById(info.ProcessId);
            processName = process.ProcessName;
            info.IsRunning = true;

            try
            {
                if (!info.IdentityCapturedAtScan) info.StartTimeUtc = process.StartTime.ToUniversalTime();
            }
            catch
            {
                if (!info.IdentityCapturedAtScan) info.StartTimeUtc = null;
            }

            try
            {
                info.SessionId = process.SessionId;
            }
            catch
            {
                info.SessionId = -1;
            }

            if (string.IsNullOrWhiteSpace(info.ExecutablePath))
            {
                info.ExecutablePath = GetExecutablePath(info.ProcessId);
            }

            if (string.IsNullOrWhiteSpace(info.WindowTitle))
            {
                try
                {
                    string title = process.MainWindowTitle;
                    info.WindowTitle = string.IsNullOrWhiteSpace(title) ? null : title.Trim();
                }
                catch
                {
                    // Protected process: title is simply unavailable.
                }
            }

            if (!info.IsElevated)
            {
                info.IsElevated = IsProcessElevated(info.ProcessId);
            }
        }
        catch
        {
            info.IsRunning = false;
        }

        if (string.IsNullOrWhiteSpace(processName))
        {
            processName = string.IsNullOrWhiteSpace(info.RestartManagerAppName)
                ? $"PID {info.ProcessId}"
                : info.RestartManagerAppName!;
        }

        info.ProcessName = processName;
        info.DisplayName = string.IsNullOrWhiteSpace(info.RestartManagerAppName)
            ? GetFriendlyName(processName)
            : info.RestartManagerAppName!;

        bool extendedProtection = CriticalProcessNames.Contains(NormalizeName(processName));
        bool guardrailCritical = CriticalProcessGuard.IsCriticalProcess(
            info.ProcessId,
            processName,
            info.ExecutablePath);

        bool isKernelAntiCheat = CriticalProcessGuard.IsKernelAntiCheatProcess(processName, info.ExecutablePath);
        bool isOsCritical = CriticalProcessGuard.IsCriticalWindowsOsProcess(info.ProcessId, processName, info.ExecutablePath)
                            || (!isKernelAntiCheat && guardrailCritical);

        info.IsKernelAntiCheatProtected = isKernelAntiCheat;
        info.IsCriticalSystemProcess = isOsCritical || guardrailCritical && !isKernelAntiCheat;
        info.IsCritical = guardrailCritical || extendedProtection || isKernelAntiCheat;
        info.ProtectionLabel = CriticalProcessGuard.GetProtectionLabel(info.ProcessId, processName, info.ExecutablePath);
        info.Risk = ClassifyRisk(processName, info.IsElevated, info.IsCritical);

        if (info.Icon is null && !string.IsNullOrWhiteSpace(info.ExecutablePath))
        {
            info.Icon = GetProcessIcon(info.ExecutablePath);
        }
    }

    public static RiskLevel ClassifyRisk(string processName, bool isElevated, bool isCritical)
    {
        string name = NormalizeName(processName);

        if (isCritical || CriticalProcessNames.Contains(name))
        {
            return RiskLevel.CriticalSystem;
        }

        if (ShellProcessNames.Contains(name))
        {
            return RiskLevel.WindowsShell;
        }

        if (isElevated || name is "system" or "idle" or "registry")
        {
            return RiskLevel.ElevatedSystem;
        }

        return RiskLevel.UserProcess;
    }

    public static string NormalizeName(string processName)
    {
        if (string.IsNullOrWhiteSpace(processName))
        {
            return string.Empty;
        }

        string name = processName.Trim();
        if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            name = name[..^4];
        }

        return name;
    }
}

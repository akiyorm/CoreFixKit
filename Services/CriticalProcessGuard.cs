using System.IO;
using System.Runtime.InteropServices;
using WhyCantIDelete.Interop;

namespace WhyCantIDelete.Services;

/// <summary>
/// Zero-touch protection classification for DeleteFix. Critical Windows OS processes and
/// kernel/anti-cheat processes must never be suspended or terminated.
/// </summary>
public static class CriticalProcessGuard
{
    public const string CriticalWindowsOsLabel = "Protected Windows System Component (Cannot Terminate)";
    public const string KernelAntiCheatLabel = "Kernel / Anti-Cheat Protected (Cannot Terminate)";

    private static readonly HashSet<string> CriticalWindowsOsImages = new(StringComparer.OrdinalIgnoreCase)
    {
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "dwm.exe",
        "svchost.exe",
        "sihost.exe",
        "runtimebroker.exe",
        "fontdrvhost.exe",
        "audiodg.exe",
        "ctfmon.exe"
    };

    private static readonly HashSet<string> KernelAntiCheatImages = new(StringComparer.OrdinalIgnoreCase)
    {
        "vgc.exe",
        "vgtray.exe",
        "easyanticheat.exe",
        "easyanticheat_eos.exe",
        "beservice.exe",
        "bedaisy.sys",
        "faceitservice.exe",
        "faceitclient.exe",
        "xhunter1.sys",
        "mhyprot2.sys",
        "hoyokprotect.sys"
    };

    private static readonly HashSet<string> MandatoryCriticalImages =
        new(StringComparer.OrdinalIgnoreCase)
        {
            "smss.exe",
            "csrss.exe",
            "wininit.exe",
            "services.exe",
            "lsass.exe",
            "winlogon.exe",
            "fontdrvhost.exe"
        };

    /// <summary>True for PID 0/4, full critical OS list, or break-on-termination protected processes.</summary>
    public static bool IsCriticalProcess(int processId, string? processName = null, string? imagePath = null)
    {
        if (IsCriticalWindowsOsProcess(processId, processName, imagePath))
        {
            return true;
        }

        if (IsKernelAntiCheatProcess(processName, imagePath))
        {
            return true;
        }

        try
        {
            string name = NormalizeImageName(processName);
            if (string.IsNullOrWhiteSpace(name))
            {
                name = NormalizeImageName(ProcessInspector.GetProcessNameSafe(processId));
            }

            string? path = imagePath;
            if (string.IsNullOrWhiteSpace(path))
            {
                path = ProcessInspector.GetExecutablePath(processId);
            }

            if (MandatoryCriticalImages.Contains(name) && IsSystem32Image(path))
            {
                return true;
            }

            if (IsBreakOnTermination(processId))
            {
                return true;
            }
        }
        catch
        {
            // Conservative handling by callers.
        }

        return false;
    }

    public static bool IsCriticalWindowsOsProcess(int processId, string? processName = null, string? imagePath = null)
    {
        if (processId <= 0 || processId == 4)
        {
            return true;
        }

        string name = NormalizeImageName(processName);
        if (string.IsNullOrWhiteSpace(name) && processId > 0)
        {
            name = NormalizeImageName(ProcessInspector.GetProcessNameSafe(processId));
        }

        if (CriticalWindowsOsImages.Contains(name))
        {
            return true;
        }

        // "System" process special case (name may be "System")
        string bare = NormalizeBareName(processName);
        if (string.Equals(bare, "system", StringComparison.OrdinalIgnoreCase) && processId == 4)
        {
            return true;
        }

        return false;
    }

    public static bool IsKernelAntiCheatProcess(string? processName = null, string? imagePath = null)
    {
        string name = NormalizeImageName(processName);
        if (KernelAntiCheatImages.Contains(name))
        {
            return true;
        }

        // Also match by image filename when process name is unavailable.
        if (!string.IsNullOrWhiteSpace(imagePath))
        {
            string fileName = NormalizeImageName(Path.GetFileName(imagePath));
            if (KernelAntiCheatImages.Contains(fileName))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsProtectedFromTermination(int processId, string? processName = null, string? imagePath = null)
        => IsCriticalWindowsOsProcess(processId, processName, imagePath)
           || IsKernelAntiCheatProcess(processName, imagePath)
           || (processId > 4 && IsBreakOnTermination(processId));

    public static string? GetProtectionLabel(int processId, string? processName = null, string? imagePath = null)
    {
        if (IsCriticalWindowsOsProcess(processId, processName, imagePath))
        {
            return CriticalWindowsOsLabel;
        }

        if (IsKernelAntiCheatProcess(processName, imagePath))
        {
            return KernelAntiCheatLabel;
        }

        if (IsCriticalProcess(processId, processName, imagePath))
        {
            return CriticalWindowsOsLabel;
        }

        return null;
    }

    public static bool IsProtectedSystemPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string stripped = NativeMethods.StripLongPathPrefix(path.Trim());
        if (string.IsNullOrWhiteSpace(stripped))
        {
            return false;
        }

        // Drive/volume root protection (e.g. C:\, \\server\share\ root). Treat root paths as protected.
        string? rootCandidate = Path.GetPathRoot(stripped);
        if (!string.IsNullOrWhiteSpace(rootCandidate) &&
            string.Equals(stripped.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                          rootCandidate.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                          StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string full;
        try
        {
            full = Path.GetFullPath(stripped);
        }
        catch
        {
            return false;
        }

        string normalized = full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        // Drive root (e.g. C:\) after normalization
        string? root = Path.GetPathRoot(normalized);
        if (!string.IsNullOrWhiteSpace(root))
        {
            string rootNorm = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (string.Equals(normalized, rootNorm, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        string systemRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        string programDataMicrosoft = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft");
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string localWindows = string.IsNullOrWhiteSpace(localAppData)
            ? string.Empty
            : Path.Combine(localAppData, "Microsoft", "Windows");

        if (IsSameOrUnder(normalized, systemRoot)) return true;
        if (IsSameOrUnder(normalized, Path.Combine(systemRoot, "System32"))) return true;
        if (IsSameOrUnder(normalized, Path.Combine(systemRoot, "SysWOW64"))) return true;
        if (IsSameOrUnder(normalized, Path.Combine(systemRoot, "WinSxS"))) return true;
        if (IsSameOrUnder(normalized, Path.Combine(systemRoot, "Boot"))) return true;
        if (IsSameOrUnder(normalized, Path.Combine(systemRoot, "Fonts"))) return true;
        if (IsSameOrUnder(normalized, Path.Combine(systemRoot, "servicing"))) return true;
        if (IsSameOrUnder(normalized, programFiles)) return true;
        if (!string.IsNullOrWhiteSpace(programFilesX86) && IsSameOrUnder(normalized, programFilesX86)) return true;
        if (IsSameOrUnder(normalized, programDataMicrosoft)) return true;
        if (!string.IsNullOrWhiteSpace(localWindows) && IsSameOrUnder(normalized, localWindows)) return true;

        return false;
    }

    public static bool IsBreakOnTermination(int processId)
    {
        if (processId <= 4)
        {
            return processId == 4;
        }

        IntPtr handle = NativeMethods.OpenProcess(
            NativeMethods.PROCESS_QUERY_INFORMATION,
            false,
            processId);

        if (handle == IntPtr.Zero)
        {
            handle = NativeMethods.OpenProcess(
                NativeMethods.PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                processId);
        }

        if (handle == IntPtr.Zero)
        {
            return false;
        }

        IntPtr buffer = IntPtr.Zero;

        try
        {
            buffer = Marshal.AllocHGlobal(sizeof(uint));
            Marshal.WriteInt32(buffer, 0);

            int status = NativeMethods.NtQueryInformationProcess(
                handle,
                NativeMethods.ProcessBreakOnTermination,
                buffer,
                sizeof(uint),
                out _);

            return status >= 0 && Marshal.ReadInt32(buffer) != 0;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(buffer);
            }

            NativeMethods.CloseHandle(handle);
        }
    }

    public static string NormalizeImageName(string? name)
    {
        string bare = NormalizeBareName(name);
        if (string.IsNullOrWhiteSpace(bare))
        {
            return string.Empty;
        }

        return bare.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
               bare.EndsWith(".sys", StringComparison.OrdinalIgnoreCase)
            ? bare
            : bare + ".exe";
    }

    public static string NormalizeBareName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return string.Empty;
        }

        string value = name.Trim();
        int slash = value.LastIndexOfAny(new[] { '\\', '/' });
        if (slash >= 0)
        {
            value = value.Substring(slash + 1);
        }

        return value;
    }

    private static bool IsSameOrUnder(string path, string directory)
    {
        if (string.IsNullOrWhiteSpace(path) || string.IsNullOrWhiteSpace(directory))
        {
            return false;
        }

        string normalizedDirectory = directory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string normalizedPath = path.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        if (string.Equals(normalizedPath, normalizedDirectory, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return normalizedPath.StartsWith(
            normalizedDirectory + Path.DirectorySeparatorChar,
            StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsSystem32Image(string? imagePath)
    {
        if (string.IsNullOrWhiteSpace(imagePath))
        {
            // Protected process: the image path is unavailable, so the name alone is sufficient
            // to keep Windows stable.
            return true;
        }

        try
        {
            string path = NativeMethods.StripLongPathPrefix(imagePath.Trim());
            string system32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

            return IsSameOrUnder(path, system32) ||
                   IsSameOrUnder(path, Path.Combine(windows, "System32")) ||
                   IsSameOrUnder(path, Path.Combine(windows, "SysWOW64"));
        }
        catch
        {
            return true;
        }
    }
}

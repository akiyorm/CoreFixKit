using System.Diagnostics;
using System.Runtime.InteropServices;
using WhyCantIDelete.Interop;

namespace WhyCantIDelete.Services;

/// <summary>
/// Multi-layered anti-BSOD guardrail. Windows bugchecks immediately with
/// CRITICAL_PROCESS_DIED (0xEF) when a break-on-termination process exits, so these
/// processes must never be killed or have their handles closed by the UI or backend.
/// </summary>
public static class CriticalProcessGuard
{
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

    public static bool IsCriticalProcess(int processId, string? processName = null, string? imagePath = null)
    {
        if (processId <= 0 || processId == 4)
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
            // A protected/exiting process is treated conservatively by the caller's static checks.
        }

        return false;
    }

    public static bool IsBreakOnTermination(int processId)
    {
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

        if (!value.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            value += ".exe";
        }

        return value;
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

            return IsUnderDirectory(path, system32) ||
                   IsUnderDirectory(path, Path.Combine(windows, "System32")) ||
                   IsUnderDirectory(path, Path.Combine(windows, "SysWOW64"));
        }
        catch
        {
            return true;
        }
    }

    private static bool IsUnderDirectory(string path, string directory)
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
}

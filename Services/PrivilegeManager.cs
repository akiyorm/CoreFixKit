using System.ComponentModel;
using System.Runtime.InteropServices;
using WhyCantIDelete.Interop;

namespace WhyCantIDelete.Services;

/// <summary>
/// Best-effort token privilege management. SeDebugPrivilege is required to open protected
/// processes for PEB inspection and to duplicate handles inside elevated processes.
/// A standard user simply continues without the privilege; no scan is aborted.
/// </summary>
public static class PrivilegeManager
{
    private static int _attempted;
    private static int _debugPrivilegeEnabled;

    public static bool DebugPrivilegeEnabled => Volatile.Read(ref _debugPrivilegeEnabled) != 0;

    public static string StatusText { get; private set; } = "not attempted";

    public static void EnsureDebugPrivilege()
    {
        if (Interlocked.Exchange(ref _attempted, 1) != 0)
        {
            return;
        }

        IntPtr token = IntPtr.Zero;

        try
        {
            if (!NativeMethods.OpenProcessToken(
                    NativeMethods.GetCurrentProcess(),
                    NativeMethods.TOKEN_ADJUST_PRIVILEGES | NativeMethods.TOKEN_QUERY,
                    out token))
            {
                StatusText = "unavailable (OpenProcessToken: " +
                             NativeMethods.FormatWin32Error(Marshal.GetLastWin32Error()) + ")";
                return;
            }

            if (!NativeMethods.LookupPrivilegeValueW(null, "SeDebugPrivilege", out NativeMethods.LUID luid))
            {
                StatusText = "unavailable (LookupPrivilegeValue: " +
                             NativeMethods.FormatWin32Error(Marshal.GetLastWin32Error()) + ")";
                return;
            }

            var privileges = new NativeMethods.TOKEN_PRIVILEGES
            {
                PrivilegeCount = 1,
                Luid = luid,
                Attributes = NativeMethods.SE_PRIVILEGE_ENABLED
            };

            if (!NativeMethods.AdjustTokenPrivileges(
                    token,
                    false,
                    ref privileges,
                    0,
                    IntPtr.Zero,
                    IntPtr.Zero))
            {
                StatusText = "unavailable (AdjustTokenPrivileges: " +
                             NativeMethods.FormatWin32Error(Marshal.GetLastWin32Error()) + ")";
                return;
            }

            int error = Marshal.GetLastWin32Error();
            if (error == NativeMethods.ERROR_NOT_ALL_ASSIGNED)
            {
                StatusText = "not assigned to this token (run as Administrator)";
                return;
            }

            Volatile.Write(ref _debugPrivilegeEnabled, 1);
            StatusText = "enabled";
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or EntryPointNotFoundException)
        {
            StatusText = "unavailable (" + ex.Message + ")";
        }
        catch (Exception ex)
        {
            StatusText = "unavailable (" + ex.Message + ")";
        }
        finally
        {
            if (token != IntPtr.Zero)
            {
                NativeMethods.CloseHandle(token);
            }
        }
    }
}

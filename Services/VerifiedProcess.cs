using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using WhyCantIDelete.Interop;

namespace WhyCantIDelete.Services;

/// <summary>A process handle whose identity and protection were checked on that same handle.</summary>
internal sealed class VerifiedProcess : IDisposable
{
    public IntPtr Handle { get; }
    public int Pid { get; }
    private bool _suspended;
    private readonly bool _queryOnly;

    private VerifiedProcess(IntPtr handle, int pid, bool queryOnly)
    {
        Handle = handle;
        Pid = pid;
        _queryOnly = queryOnly;
    }

    public static VerifiedProcess Open(int pid, long creationFileTime, uint access, bool serviceHostQuery = false,
        int? expectedParentPid = null)
    {
        if (serviceHostQuery && access != 0)
            throw new ArgumentException("Service-host verification only permits query access.", nameof(access));
        if (pid <= 4 || pid == Environment.ProcessId || creationFileTime <= 0)
            throw new InvalidOperationException("Process identity is unavailable. Rescan the target.");
        IntPtr handle = NativeMethods.OpenProcess(access | NativeMethods.PROCESS_QUERY_LIMITED_INFORMATION |
            NativeMethods.SYNCHRONIZE, false, pid);
        if (handle == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            if (!NativeMethods.GetProcessTimes(handle, out var created, out _, out _, out _) ||
                NativeMethods.FileTimeToLong(created) != creationFileTime)
                throw new InvalidOperationException("Process identity changed. Rescan before acting.");
            if (expectedParentPid.HasValue)
            {
                int size = Marshal.SizeOf<NativeMethods.PROCESS_BASIC_INFORMATION>();
                IntPtr buffer = Marshal.AllocHGlobal(size);
                try
                {
                    int status = NativeMethods.NtQueryInformationProcess(handle,
                        NativeMethods.ProcessBasicInformation, buffer, size, out _);
                    if (status < 0 || Marshal.PtrToStructure<NativeMethods.PROCESS_BASIC_INFORMATION>(buffer)
                            .InheritedFromUniqueProcessId.ToInt64() != expectedParentPid.Value)
                        throw new InvalidOperationException("Process ancestry could not be verified. Rescan before acting.");
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            var path = new StringBuilder(32768);
            uint length = (uint)path.Capacity;
            if (!NativeMethods.QueryFullProcessImageNameW(handle, 0, path, ref length) ||
                !IsProcessCritical(handle, out bool critical))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            string image = path.ToString();
            if (!serviceHostQuery && (critical || ProcessTreeService.IsProtectedName(Path.GetFileName(image)) ||
                CriticalProcessGuard.IsCriticalWindowsOsProcess(pid, Path.GetFileName(image), image) ||
                CriticalProcessGuard.IsKernelAntiCheatProcess(Path.GetFileName(image), image)))
                throw new InvalidOperationException("The process is protected from destructive actions.");
            return new VerifiedProcess(handle, pid, serviceHostQuery);
        }
        catch { NativeMethods.CloseHandle(handle); throw; }
    }

    public void Suspend()
    {
        VerifySafeToMutate();
        int status = NativeMethods.NtSuspendProcess(Handle);
        if (status < 0) throw new InvalidOperationException("Could not suspend PID " + Pid + " (NTSTATUS 0x" + status.ToString("X8") + ").");
        _suspended = true;
        VerifySafeToMutate();
    }

    public bool RequestTermination()
    {
        VerifySafeToMutate();
        return NativeMethods.TerminateProcess(Handle, 1) || NativeMethods.NtTerminateProcess(Handle, 1) >= 0;
    }

    private void VerifySafeToMutate()
    {
        if (_queryOnly || !IsProcessCritical(Handle, out bool critical) || critical)
            throw new InvalidOperationException("Process protection is active or could not be verified.");
    }

    public bool Resume()
    {
        if (!_suspended) return true;
        if (NativeMethods.WaitForSingleObject(Handle, 0) == NativeMethods.WAIT_OBJECT_0)
        {
            _suspended = false;
            return true;
        }
        if (NtResumeProcess(Handle) < 0) return false;
        _suspended = false;
        return true;
    }

    public void Dispose()
    {
        Resume();
        NativeMethods.CloseHandle(Handle);
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsProcessCritical(IntPtr process, [MarshalAs(UnmanagedType.Bool)] out bool critical);

    [DllImport("ntdll.dll")]
    private static extern int NtResumeProcess(IntPtr process);
}

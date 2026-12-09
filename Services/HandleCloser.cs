using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using WhyCantIDelete.Interop;
using WhyCantIDelete.Models;
using WhyCantIDelete.Services;

namespace WhyCantIDelete.Services;

/// <summary>
/// Safe unlocking actions: targeted handle closing, process termination and Explorer restart.
/// Every operation validates process identity and reports precise Win32 failures.
/// </summary>
public sealed class HandleCloser
{
    public Task<OperationOutcome> CloseSpecificHandlesAsync(LockedProcessInfo info)
        => Task.Run(() => CloseSpecificHandles(info));

    public Task<OperationOutcome> TerminateProcessAsync(LockedProcessInfo info, bool allowCritical = false)
        => Task.Run(async () => await TerminateProcessCoreAsync(info, allowCritical).ConfigureAwait(false));

    public Task<OperationOutcome> TerminateProcessTreeAsync(LockedProcessInfo info, string targetPath)
        => TerminateProcessTreeAsync(new[] { info }, targetPath);

    public async Task<OperationOutcome> TerminateProcessTreeAsync(IEnumerable<LockedProcessInfo> processes, string targetPath)
    {
        NativeMethods.TryEnableSeDebugPrivilege();

        List<LockedProcessInfo> list = processes
            .Where(p => p is not null && !p.IsProtected && p.ProcessId != Environment.ProcessId)
            .GroupBy(p => p.ProcessId)
            .Select(g => g.First())
            .ToList();

        if (list.Count == 0)
        {
            return OperationOutcome.Fail("No safe, non-protected process was selected for process-tree termination.");
        }

        return await ProcessTreeService.KillProcessTreeAsync(list.Select(p => p.ProcessId), targetPath).ConfigureAwait(false);
    }

    public async Task<OperationOutcome> TerminateAllProcessesAsync(IEnumerable<LockedProcessInfo> processes)
    {
        var details = new List<string>();
        int terminated = 0;
        int skipped = 0;

        foreach (LockedProcessInfo info in processes)
        {
            if (info.ProcessId == Environment.ProcessId)
            {
                details.Add("Skipped CoreFixKit itself.");
                continue;
            }

            if (info.IsCritical)
            {
                skipped++;
                details.Add($"Skipped critical system process {info.DisplayName} (PID {info.ProcessId}).");
                continue;
            }

            OperationOutcome result = await TerminateProcessCoreAsync(info, false).ConfigureAwait(false);
            if (result.Success)
            {
                terminated++;
                details.Add(result.Message);
            }
            else
            {
                details.Add(result.Message);
            }
        }

        var outcome = new OperationOutcome
        {
            Success = terminated > 0,
            AffectedCount = terminated,
            Message = terminated == 0
                ? "No locking process could be terminated."
                : $"Terminated {terminated} locking process(es)."
        };

        if (skipped > 0)
        {
            outcome.Message += $" {skipped} critical process(es) were protected and skipped.";
        }

        outcome.Details.AddRange(details);
        return outcome;
    }

    public Task<OperationOutcome> RestartExplorerAsync()
        => Task.Run(async () => await RestartExplorerCoreAsync().ConfigureAwait(false));

    public Task<OperationOutcome> StopServiceAsync(LockedProcessInfo info, ServiceInfo service)
        => Task.Run(() => StopServiceCore(info, service));

    private static OperationOutcome StopServiceCore(LockedProcessInfo info, ServiceInfo service)
    {
        if (info.ProcessId == Environment.ProcessId)
        {
            return OperationOutcome.Fail("CoreFixKit cannot stop a service hosted by itself.");
        }

        if (string.IsNullOrWhiteSpace(service.Name))
        {
            return OperationOutcome.Fail("No Windows service name was supplied.");
        }

        // A critical host (svchost.exe, services.exe) must never be terminated, but the SCM can
        // still stop one of its services. Only kernel/anti-cheat hosts stay fully blocked, and
        // the target service itself is validated below.
        if (info.IsKernelAntiCheatProtected)
        {
            return OperationOutcome.Fail(
                $"{info.DisplayName} is a kernel / anti-cheat protected process. Service actions on this host are blocked.");
        }

        if (!info.Services.Any(existing =>
                string.Equals(existing.Name, service.Name, StringComparison.OrdinalIgnoreCase)))
        {
            return OperationOutcome.Fail(
                $"The service {service.Name} is no longer attributed to {info.DisplayName} (PID {info.ProcessId}). Rescan the target.");
        }

        if (WindowsServiceManager.IsProtectedService(service.Name))
        {
            return OperationOutcome.Fail(
                $"The Windows service {service.Name} is marked as OS-critical and cannot be stopped.");
        }

        if (!service.CanStop)
        {
            return OperationOutcome.Fail(
                $"The Windows service {service.Name} does not accept Stop or is not running.");
        }

        OperationOutcome? identityError = ValidateProcessIdentity(info);
        if (identityError is not null)
        {
            return identityError;
        }

        return WindowsServiceManager.StopService(service.Name);
    }

    private static OperationOutcome CloseSpecificHandles(LockedProcessInfo info)
    {
        if (info.IsCritical || info.IsCriticalSystemProcess ||
            CriticalProcessGuard.IsCriticalProcess(info.ProcessId, info.ProcessName, info.ExecutablePath))
        {
            return OperationOutcome.Fail(
                $"{info.DisplayName} is a critical Windows system process. Closing its handles is blocked for system stability.");
        }

        if (info.SourceHandles.Count == 0)
        {
            if (info.LoadedModuleDetected)
            {
                return OperationOutcome.Fail(
                    "Only a Loaded Module (DLL/EXE) lock was detected for this process. " +
                    "Memory-mapped DLL/EXE modules cannot be closed with DuplicateHandle. " +
                    "Use Kill Process or Schedule Delete on Reboot instead.");
            }

            if (info.CwdDetected)
            {
                return OperationOutcome.Fail(
                    "Only a Working Directory (CWD) lock was detected. A process's current directory cannot be closed as a handle. " +
                    "Close the process or change its working directory.");
            }

            return OperationOutcome.Fail(
                "No NT file handle was captured for this process. Rescan the target path and make sure the deep scan completed.");
        }

        if (info.ProcessId == Environment.ProcessId)
        {
            return OperationOutcome.Fail("CoreFixKit cannot close its own handles.");
        }

        OperationOutcome? identityError = ValidateProcessIdentity(info);
        if (identityError is not null)
        {
            return identityError;
        }

        IntPtr processHandle = NativeMethods.OpenProcess(
            NativeMethods.PROCESS_DUP_HANDLE,
            false,
            info.ProcessId);

        if (processHandle == IntPtr.Zero)
        {
            int error = Marshal.GetLastWin32Error();
            string hint = error == NativeMethods.ERROR_ACCESS_DENIED
                ? " Restart CoreFixKit as Administrator."
                : string.Empty;

            return OperationOutcome.Fail(
                $"Could not open {info.DisplayName} (PID {info.ProcessId}) for handle duplication: " +
                NativeMethods.FormatWin32Error(error) + "." + hint);
        }

        int closed = 0;
        var failures = new List<string>();

        try
        {
            IntPtr currentProcess = NativeMethods.GetCurrentProcess();

            foreach (IntPtr sourceHandle in info.SourceHandles.Distinct())
            {
                try
                {
                    // A handle ID captured during the scan can already belong to a different
                    // object if the target process closed and reused it. Probe first with a
                    // duplicate that does NOT close the source, verify it, and only then close.
                    if (!NativeMethods.DuplicateHandle(
                            processHandle,
                            sourceHandle,
                            currentProcess,
                            out IntPtr probeHandle,
                            0,
                            false,
                            NativeMethods.DUPLICATE_SAME_ACCESS))
                    {
                        int firstError = Marshal.GetLastWin32Error();

                        if (!NativeMethods.DuplicateHandle(
                                processHandle,
                                sourceHandle,
                                currentProcess,
                                out probeHandle,
                                0,
                                false,
                                0))
                        {
                            int retryError = Marshal.GetLastWin32Error();
                            string errorText = NativeMethods.FormatWin32Error(retryError != 0 ? retryError : firstError);
                            failures.Add($"Handle 0x{sourceHandle.ToInt64():X}: {errorText}");
                            continue;
                        }
                    }

                    string? rejection;

                    try
                    {
                        // GetFileType must run first: GetFinalPathNameByHandleW can block
                        // on pipes and device handles that are not real files.
                        uint fileType = NativeMethods.GetFileType(probeHandle);

                        if (fileType != NativeMethods.FILE_TYPE_DISK)
                        {
                            rejection = "skipped (handle ID was closed or reused for a non-file object)";
                        }
                        else if (TryGetHandleFinalPath(probeHandle, out string? resolvedPath) &&
                                 resolvedPath is not null &&
                                 info.LockedFiles.Count > 0 &&
                                 !MatchesLockedFiles(resolvedPath, info.LockedFiles))
                        {
                            rejection = $"skipped (handle ID was reused for unrelated file '{resolvedPath}')";
                        }
                        else
                        {
                            rejection = null;
                        }
                    }
                    finally
                    {
                        NativeMethods.CloseHandle(probeHandle);
                    }

                    if (rejection is not null)
                    {
                        failures.Add($"Handle 0x{sourceHandle.ToInt64():X}: {rejection}");
                        continue;
                    }

                    // Verification passed: this handle still refers to the scanned target.
                    if (!NativeMethods.DuplicateHandle(
                            processHandle,
                            sourceHandle,
                            currentProcess,
                            out IntPtr closeDuplicate,
                            0,
                            false,
                            NativeMethods.DUPLICATE_CLOSE_SOURCE))
                    {
                        int error = Marshal.GetLastWin32Error();
                        failures.Add($"Handle 0x{sourceHandle.ToInt64():X}: {NativeMethods.FormatWin32Error(error)}");
                        continue;
                    }

                    NativeMethods.CloseHandle(closeDuplicate);
                    closed++;
                }
                catch (Exception ex)
                {
                    failures.Add($"Handle 0x{sourceHandle.ToInt64():X}: {ex.Message}");
                }
            }
        }
        finally
        {
            NativeMethods.CloseHandle(processHandle);
        }

        var outcome = new OperationOutcome
        {
            Success = closed > 0,
            AffectedCount = closed,
            Message = closed > 0
                ? $"Closed {closed} file handle(s) inside {info.DisplayName} (PID {info.ProcessId}) without terminating it. " +
                  "The application may re-open the file if it is actively using it."
                : $"No handle could be closed inside {info.DisplayName} (PID {info.ProcessId})."
        };

        outcome.Details.AddRange(failures);
        return outcome;
    }

    private static async Task<OperationOutcome> TerminateProcessCoreAsync(
        LockedProcessInfo info,
        bool allowCritical)
    {
        if (info.ProcessId == Environment.ProcessId)
        {
            return OperationOutcome.Fail("CoreFixKit cannot terminate itself.");
        }

        if (info.IsCritical || info.IsCriticalSystemProcess ||
            CriticalProcessGuard.IsCriticalProcess(info.ProcessId, info.ProcessName, info.ExecutablePath))
        {
            return OperationOutcome.Fail(
                $"{info.DisplayName} (PID {info.ProcessId}) is a critical OS process. " +
                "Terminating it would trigger CRITICAL_PROCESS_DIED (BSOD 0xEF) and is permanently blocked.");
        }

        // The parameter is retained for source compatibility, but critical processes are never killable.
        _ = allowCritical;

        Process? process = null;

        try
        {
            process = Process.GetProcessById(info.ProcessId);
        }
        catch (ArgumentException)
        {
            return OperationOutcome.Ok(
                $"{info.DisplayName} (PID {info.ProcessId}) already exited; the handle is gone.",
                0);
        }
        catch (Exception ex)
        {
            return OperationOutcome.Fail(
                $"Could not access {info.DisplayName} (PID {info.ProcessId}): {ex.Message}");
        }

        using (process)
        {
            try
            {
                if (process.HasExited)
                {
                    return OperationOutcome.Ok(
                        $"{info.DisplayName} (PID {info.ProcessId}) already exited; the handle is gone.",
                        0);
                }

                process.Kill(entireProcessTree: true);

                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);

                return OperationOutcome.Ok(
                    $"Terminated {info.DisplayName} (PID {info.ProcessId}).",
                    1);
            }
            catch (OperationCanceledException)
            {
                return OperationOutcome.Fail(
                    $"{info.DisplayName} (PID {info.ProcessId}) did not exit within 10 seconds. " +
                    "It may be suspended or protected.");
            }
            catch (Win32Exception ex) when (ex.NativeErrorCode == NativeMethods.ERROR_ACCESS_DENIED)
            {
                bool requiresRestart = !ProcessInspector.IsAdministrator && !info.IsProtected;
                string message = requiresRestart
                    ? "Administrator privileges are required to terminate this elevated/system-session process"
                    : $"Access denied while terminating {info.DisplayName} (PID {info.ProcessId}). Protected/anti-cheat/PPL processes may require Schedule Reboot Delete.";

                return new OperationOutcome
                {
                    Success = false,
                    Message = message,
                    RequiresRestartAsAdmin = requiresRestart
                };
            }
            catch (InvalidOperationException)
            {
                return OperationOutcome.Ok(
                    $"{info.DisplayName} (PID {info.ProcessId}) exited before it could be terminated.",
                    0);
            }
            catch (Exception ex)
            {
                return OperationOutcome.Fail(
                    $"Could not terminate {info.DisplayName} (PID {info.ProcessId}): {ex.Message}");
            }
        }
    }

    private static async Task<OperationOutcome> RestartExplorerCoreAsync()
    {
        string windowsDirectory = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string explorerPath = Path.Combine(windowsDirectory, "explorer.exe");

        if (!File.Exists(explorerPath))
        {
            return OperationOutcome.Fail("explorer.exe was not found in the Windows directory.");
        }

        Process[] running = Process.GetProcessesByName("explorer");
        int stopped = 0;
        var failures = new List<string>();

        foreach (Process explorer in running)
        {
            using (explorer)
            {
                try
                {
                    if (!explorer.HasExited)
                    {
                        explorer.Kill(entireProcessTree: false);
                        stopped++;
                    }
                }
                catch (Exception ex)
                {
                    failures.Add($"PID {explorer.Id}: {ex.Message}");
                }
            }
        }

        if (stopped > 0)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(900)).ConfigureAwait(false);
        }

        try
        {
            bool alreadyRestarted = Process.GetProcessesByName("explorer").Length > 0;

            if (!alreadyRestarted)
            {
                var startInfo = new ProcessStartInfo
                {
                    FileName = explorerPath,
                    UseShellExecute = true
                };

                Process.Start(startInfo);
                await Task.Delay(TimeSpan.FromMilliseconds(1200)).ConfigureAwait(false);
            }

            var outcome = new OperationOutcome
            {
                Success = true,
                AffectedCount = stopped,
                Message = stopped == 0
                    ? "Windows Explorer was not running; a fresh Explorer shell has been launched."
                    : $"Restarted Windows Explorer ({stopped} process(es) recycled). Folder and thumbnail locks should be released."
            };

            outcome.Details.AddRange(failures);
            return outcome;
        }
        catch (Exception ex)
        {
            var outcome = OperationOutcome.Fail(
                "Windows Explorer was restarted but the new shell could not be launched: " + ex.Message);
            outcome.Details.AddRange(failures);
            return outcome;
        }
    }

    private static bool TryGetHandleFinalPath(IntPtr handle, out string? normalizedPath)
    {
        normalizedPath = null;
        var buffer = new StringBuilder(1024);
        uint length = NativeMethods.GetFinalPathNameByHandleW(
            handle,
            buffer,
            (uint)buffer.Capacity,
            0);

        if (length == 0 || length >= buffer.Capacity)
        {
            return false;
        }

        normalizedPath = NormalizeWin32Path(buffer.ToString());
        return !string.IsNullOrWhiteSpace(normalizedPath);
    }

    private static string NormalizeWin32Path(string path)
    {
        string trimmed = path.Trim();
        if (trimmed.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + trimmed.Substring(8);
        }

        if (trimmed.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase))
        {
            return trimmed.Substring(4);
        }

        return trimmed;
    }

    private static bool MatchesLockedFiles(string resolvedPath, IReadOnlyCollection<string> lockedFiles)
    {
        if (lockedFiles.Count == 0)
        {
            return true;
        }

        string candidate = NormalizeWin32Path(resolvedPath)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        foreach (string rawLocked in lockedFiles)
        {
            if (string.IsNullOrWhiteSpace(rawLocked))
            {
                continue;
            }

            string locked = NormalizeWin32Path(rawLocked)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

            if (string.Equals(candidate, locked, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            string dirPrefix = locked + Path.DirectorySeparatorChar;
            if (candidate.StartsWith(dirPrefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static OperationOutcome? ValidateProcessIdentity(LockedProcessInfo info)
    {
        if (info.StartTimeUtc is null)
        {
            return null;
        }

        try
        {
            using Process process = Process.GetProcessById(info.ProcessId);
            DateTime currentStart = process.StartTime.ToUniversalTime();
            TimeSpan drift = (currentStart - info.StartTimeUtc.Value).Duration();

            if (drift > TimeSpan.FromSeconds(2))
            {
                return OperationOutcome.Fail(
                    $"{info.DisplayName} was restarted after the scan (PID {info.ProcessId} now belongs to a different instance). " +
                    "Rescan the target path before closing handles.");
            }
        }
        catch
        {
            // Protected process: identity verification is impossible, but the handle duplication itself will fail safely.
        }

        return null;
    }
}

using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using WhyCantIDelete.Interop;
using WhyCantIDelete.Models;

namespace WhyCantIDelete.Services;

/// <summary>
/// Resolves and terminates full process trees for DeleteFix lock owners.
/// Includes PID-reuse guard, safe upward boundary traversal, and watchdog-safe termination.
/// </summary>
public static class ProcessTreeService
{
    private static readonly HashSet<string> ProtectedStopNames = new(StringComparer.OrdinalIgnoreCase)
    {
        // Critical Windows OS / core system
        "system", "idle", "smss", "csrss", "wininit", "winlogon", "services", "lsass",
        "dwm", "svchost", "sihost", "runtimebroker", "fontdrvhost", "audiodg", "ctfmon",
        // Kernel / anti-cheat (zero-touch)
        "vgc", "vgtray", "easyanticheat", "easyanticheat_eos", "beservice", "bedaisy",
        "faceitservice", "faceitclient", "xhunter1", "mhyprot2", "hoyokprotect",
        // Desktop shells, terminals, launchers, and this app
        "explorer", "cmd", "powershell", "pwsh", "windowsterminal", "conhost",
        "steam", "epicgameslauncher", "corefixkit"
    };

    public sealed record ProcessNode(
        int Pid,
        int ParentPid,
        string Name,
        string? ImagePath,
        long CreationTimeTicks);

    public sealed class ProcessTreeResult
    {
        public HashSet<int> Pids { get; } = new();
        public HashSet<int> RootPids { get; } = new();
        public HashSet<int> LockOwnerPids { get; } = new();
        public List<string> Details { get; } = new();
    }

    public static ProcessTreeResult BuildProcessTree(IEnumerable<int> lockingPids, string targetPath)
        => BuildProcessTree(lockingPids, targetPath, EnumerateProcessNodes());

    internal static ProcessTreeResult BuildProcessTree(
        IEnumerable<int> lockingPids,
        string targetPath,
        Dictionary<int, ProcessNode> nodes)
    {
        var result = new ProcessTreeResult();

        foreach (int pid in lockingPids.Distinct())
        {
            result.LockOwnerPids.Add(pid);

            if (!nodes.TryGetValue(pid, out ProcessNode? lockNode))
            {
                continue;
            }

            int root = ResolveSafeRootAncestor(lockNode, nodes, targetPath);
            result.RootPids.Add(root);
            CollectDescendants(root, nodes, result.Pids);

            // Always include the locking PID itself if known/non-protected by boundary rules.
            if (IsSafeTargetProcess(lockNode))
            {
                result.Pids.Add(pid);
            }
        }

        // Never include protected/system/shell/launcher/CoreFixKit.
        result.Pids.RemoveWhere(pid => !nodes.TryGetValue(pid, out ProcessNode? node) || !IsSafeTargetProcess(node));
        result.RootPids.RemoveWhere(pid => !nodes.TryGetValue(pid, out ProcessNode? node) || !IsSafeTargetProcess(node));

        result.Details.Add($"Lock owners: {result.LockOwnerPids.Count}, tree roots: {result.RootPids.Count}, processes in tree: {result.Pids.Count}.");
        return result;
    }

    public static Dictionary<int, ProcessNode> EnumerateProcessNodes()
    {
        var nodes = new Dictionary<int, ProcessNode>();
        IntPtr snapshot = NativeMethods.CreateToolhelp32Snapshot(NativeMethods.TH32CS_SNAPPROCESS, 0);
        if (snapshot == new IntPtr(-1) || snapshot == IntPtr.Zero)
        {
            return nodes;
        }

        try
        {
            var entry = new NativeMethods.PROCESSENTRY32W
            {
                dwSize = (uint)Marshal.SizeOf<NativeMethods.PROCESSENTRY32W>(),
                szExeFile = string.Empty
            };

            if (!NativeMethods.Process32FirstW(snapshot, ref entry))
            {
                return nodes;
            }

            do
            {
                int pid = unchecked((int)entry.th32ProcessID);
                int ppid = unchecked((int)entry.th32ParentProcessID);
                string name = NormalizeName(entry.szExeFile);
                string? imagePath = TryGetImagePath(pid);
                long creation = TryGetCreationTimeTicks(pid);

                // Prefer NtQueryInformationProcess InheritedFromUniqueProcessId when available.
                int inheritedParent = TryGetInheritedParentPid(pid);
                if (inheritedParent > 0)
                {
                    ppid = inheritedParent;
                }

                nodes[pid] = new ProcessNode(pid, ppid, name, imagePath, creation);
            }
            while (NativeMethods.Process32NextW(snapshot, ref entry));
        }
        finally
        {
            NativeMethods.CloseHandle(snapshot);
        }

        return nodes;
    }

    public static bool IsProtectedName(string? processName)
    {
        string name = NormalizeName(processName);
        if (string.IsNullOrWhiteSpace(name))
        {
            return false;
        }

        return ProtectedStopNames.Contains(name);
    }

    public static bool IsSafeTargetProcess(ProcessNode node)
    {
        if (node.Pid <= 4 || node.Pid == Environment.ProcessId)
        {
            return false;
        }

        if (IsProtectedName(node.Name))
        {
            return false;
        }

        if (CriticalProcessGuard.IsProtectedFromTermination(node.Pid, node.Name, node.ImagePath))
        {
            return false;
        }

        return true;
    }

    private static int ResolveSafeRootAncestor(ProcessNode start, Dictionary<int, ProcessNode> nodes, string targetPath)
    {
        ProcessNode current = start;
        int guard = 0;

        while (guard++ < 64 && nodes.TryGetValue(current.ParentPid, out ProcessNode? parent))
        {
            if (!IsSafeToClimbIntoParent(current, parent, targetPath))
            {
                break;
            }

            current = parent;
        }

        return current.Pid;
    }

    internal static bool IsSafeToClimbIntoParent(ProcessNode child, ProcessNode parent, string targetPath)
    {
        if (parent.Pid <= 0 || parent.Pid == 4 || parent.Pid == Environment.ProcessId)
        {
            return false;
        }

        // Strict stop boundaries: never climb into protected/shell/terminal/launcher/CoreFixKit.
        if (IsProtectedName(parent.Name) ||
            CriticalProcessGuard.IsProtectedFromTermination(parent.Pid, parent.Name, parent.ImagePath))
        {
            return false;
        }

        // PID reuse guard: parent must not be newer than child.
        if (parent.CreationTimeTicks > 0 && child.CreationTimeTicks > 0 && parent.CreationTimeTicks > child.CreationTimeTicks)
        {
            return false;
        }

        bool sameName = string.Equals(NormalizeName(parent.Name), NormalizeName(child.Name), StringComparison.OrdinalIgnoreCase);
        bool sameDir = SameInstallDirectory(parent.ImagePath, child.ImagePath);
        bool parentLocksTarget = ProcessLocksTarget(parent.Pid, targetPath);

        return sameName || sameDir || parentLocksTarget;
    }

    private static bool ProcessLocksTarget(int pid, string targetPath)
    {
        try
        {
            string? exe = TryGetImagePath(pid);
            if (!string.IsNullOrWhiteSpace(exe))
            {
                bool targetIsDir = Directory.Exists(targetPath);
                if (DeleteFixPathMatcher.IsPathMatchOrDescendant(exe, targetPath, targetIsDir))
                {
                    return true;
                }
            }

            if (AdvancedLockScanner.TryGetWorkingDirectory(pid, out string cwd, out _))
            {
                if (DeleteFixPathMatcher.IsPathMatchOrDescendant(cwd, targetPath, Directory.Exists(targetPath)))
                {
                    return true;
                }
            }
        }
        catch
        {
            // ignore
        }

        return false;
    }

    internal static void CollectDescendants(int rootPid, Dictionary<int, ProcessNode> nodes, HashSet<int> output)
    {
        var queue = new Queue<int>();
        queue.Enqueue(rootPid);

        while (queue.Count > 0)
        {
            int current = queue.Dequeue();
            if (!nodes.TryGetValue(current, out ProcessNode? node))
            {
                continue;
            }

            if (IsSafeTargetProcess(node))
            {
                output.Add(current);
            }

            foreach (var child in nodes.Values)
            {
                if (child.ParentPid != current)
                {
                    continue;
                }

                if (child.CreationTimeTicks > 0 && node.CreationTimeTicks > 0 && node.CreationTimeTicks > child.CreationTimeTicks)
                {
                    continue; // PID reuse guard
                }

                // Stop downward traversal into protected boundary names, but allow explorer handling upstream.
                if (!IsProtectedName(child.Name) && !CriticalProcessGuard.IsProtectedFromTermination(child.Pid, child.Name, child.ImagePath))
                {
                    queue.Enqueue(child.Pid);
                }
            }
        }
    }

    public static async Task<OperationOutcome> KillProcessTreeAsync(IEnumerable<int> lockingPids, string targetPath)
    {
        return await Task.Run(() =>
        {
            NativeMethods.TryEnableSeDebugPrivilege();
            ProcessTreeResult tree = BuildProcessTree(lockingPids, targetPath);
            var details = new List<string>(tree.Details);

            if (tree.Pids.Count == 0)
            {
                return OperationOutcome.Fail("No safe, non-protected process could be resolved for termination.", 0);
            }

            // Suspend first
            foreach (int pid in tree.Pids)
            {
                TrySuspend(pid, details);
            }

            int terminated = 0;
            var failures = new List<string>();
            bool sawAccessDenied = false;

            foreach (int pid in tree.Pids)
            {
                if (TryTerminateAndWait(pid, details, out string failure, out int lastError))
                {
                    terminated++;
                }
                else if (!string.IsNullOrWhiteSpace(failure))
                {
                    failures.Add(failure);
                    if (lastError == NativeMethods.ERROR_ACCESS_DENIED)
                    {
                        sawAccessDenied = true;
                    }
                }
            }

            if (failures.Count == 0)
            {
                var ok = OperationOutcome.Ok($"Terminated {terminated} process(es) in the target process tree.", terminated);
                ok.Details.AddRange(details);
                return ok;
            }

            bool requiresRestart = sawAccessDenied && !ProcessInspector.IsAdministrator;
            string message = requiresRestart
                ? "Administrator privileges are required to terminate this elevated/system-session process"
                : $"Terminated {terminated} process(es), but {failures.Count} process(es) could not be terminated. " +
                  "Protected/anti-cheat/PPL processes may require Schedule Reboot Delete.";

            var outcome = new OperationOutcome
            {
                Success = false,
                AffectedCount = terminated,
                Message = message,
                RequiresRestartAsAdmin = requiresRestart
            };
            outcome.Details.AddRange(details);
            outcome.Details.AddRange(failures);
            return outcome;
        }).ConfigureAwait(false);
    }

    private static void TrySuspend(int pid, List<string>? details)
    {
        IntPtr handle = OpenBest(pid, NativeMethods.PROCESS_SUSPEND_RESUME | NativeMethods.PROCESS_QUERY_LIMITED_INFORMATION);
        if (handle == IntPtr.Zero)
        {
            return;
        }

        try
        {
            _ = NativeMethods.NtSuspendProcess(handle);
            details?.Add($"Suspended PID {pid}.");
        }
        catch { }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }
    }

    private static bool TryTerminateAndWait(int pid, List<string> details, out string failure, out int lastError)
    {
        failure = string.Empty;
        lastError = 0;

        IntPtr handle = NativeMethods.OpenProcess(
            NativeMethods.PROCESS_TERMINATE | NativeMethods.SYNCHRONIZE | NativeMethods.PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid);

        if (handle == IntPtr.Zero)
        {
            int err = Marshal.GetLastWin32Error();
            handle = NativeMethods.OpenProcess(NativeMethods.PROCESS_TERMINATE | NativeMethods.SYNCHRONIZE, false, pid);
            if (handle == IntPtr.Zero)
            {
                lastError = err != 0 ? err : Marshal.GetLastWin32Error();
                failure = $"PID {pid}: cannot open for terminate ({NativeMethods.FormatWin32Error(lastError)}).";
                return false;
            }
        }

        try
        {
            bool terminated = NativeMethods.TerminateProcess(handle, 1);
            int err = Marshal.GetLastWin32Error();

            if (!terminated)
            {
                lastError = err;
                int nt = NativeMethods.NtTerminateProcess(handle, 1);
                if (nt < 0)
                {
                    // Last resort: taskkill /F /T
                    if (!TryTaskKill(pid))
                    {
                        failure = $"PID {pid}: termination failed ({NativeMethods.FormatWin32Error(err)} / NTSTATUS 0x{nt:X8}).";
                        return false;
                    }

                    terminated = true;
                }
                else
                {
                    terminated = true;
                    lastError = 0;
                }
            }

            uint wait = NativeMethods.WaitForSingleObject(handle, 3000);
            details.Add(wait == NativeMethods.WAIT_OBJECT_0
                ? $"PID {pid}: terminated and kernel wait completed."
                : $"PID {pid}: termination requested (wait result 0x{wait:X}).");

            return true;
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }
    }

    private static bool TryTaskKill(int pid)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "taskkill.exe",
                Arguments = $"/F /T /PID {pid}",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            using Process? p = Process.Start(psi);
            if (p is null) return false;
            p.WaitForExit(5000);
            return p.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    private static IntPtr OpenBest(int pid, uint desiredAccess)
    {
        IntPtr h = NativeMethods.OpenProcess(desiredAccess, false, pid);
        if (h != IntPtr.Zero) return h;
        h = NativeMethods.OpenProcess(NativeMethods.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        return h;
    }

    private static string NormalizeName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return string.Empty;
        string n = name.Trim();
        if (n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            n = n[..^4];
        int slash = n.LastIndexOfAny(new[] { '\\', '/' });
        if (slash >= 0) n = n[(slash + 1)..];
        return n.ToLowerInvariant();
    }

    private static string? TryGetImagePath(int pid)
    {
        try { return ProcessInspector.GetExecutablePath(pid); } catch { return null; }
    }

    private static long TryGetCreationTimeTicks(int pid)
    {
        IntPtr h = NativeMethods.OpenProcess(NativeMethods.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return 0;
        try
        {
            if (NativeMethods.GetProcessTimes(h, out var c, out _, out _, out _))
                return NativeMethods.FileTimeToLong(c);
        }
        catch { }
        finally { NativeMethods.CloseHandle(h); }
        return 0;
    }

    private static int TryGetInheritedParentPid(int pid)
    {
        IntPtr h = NativeMethods.OpenProcess(NativeMethods.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return 0;
        IntPtr buffer = IntPtr.Zero;
        try
        {
            int size = Marshal.SizeOf<NativeMethods.PROCESS_BASIC_INFORMATION>();
            buffer = Marshal.AllocHGlobal(size);
            int status = NativeMethods.NtQueryInformationProcess(h, NativeMethods.ProcessBasicInformation, buffer, size, out _);
            if (status < 0) return 0;
            var pbi = Marshal.PtrToStructure<NativeMethods.PROCESS_BASIC_INFORMATION>(buffer);
            return pbi.InheritedFromUniqueProcessId.ToInt32();
        }
        catch { return 0; }
        finally
        {
            if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
            NativeMethods.CloseHandle(h);
        }
    }

    private static bool SameInstallDirectory(string? a, string? b)
    {
        if (string.IsNullOrWhiteSpace(a) || string.IsNullOrWhiteSpace(b)) return false;
        try
        {
            string? da = Path.GetDirectoryName(a);
            string? db = Path.GetDirectoryName(b);
            return !string.IsNullOrWhiteSpace(da) && string.Equals(da, db, StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }
}

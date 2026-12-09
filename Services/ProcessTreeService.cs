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
        var visited = new HashSet<int>();
        queue.Enqueue(rootPid);

        while (queue.Count > 0)
        {
            int current = queue.Dequeue();
            if (!visited.Add(current)) continue;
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

    public sealed class TerminationPlan
    {
        public IReadOnlyList<ProcessNode> Processes { get; }
        public string? Error { get; }
        public string Description => Error ?? string.Join(Environment.NewLine,
            Processes.Select(node => $"{node.Name} (PID {node.Pid}) — {node.ImagePath}"));

        internal TerminationPlan(IEnumerable<ProcessNode> nodes, string? error = null)
        {
            Processes = Array.AsReadOnly(nodes.ToArray());
            Error = error;
        }
    }

    public static TerminationPlan PrepareTermination(IEnumerable<LockedProcessInfo> owners)
        => PrepareTermination(owners, EnumerateProcessNodes());

    internal static TerminationPlan PrepareTermination(IEnumerable<LockedProcessInfo> owners,
        Dictionary<int, ProcessNode> nodes)
    {
        var selected = new HashSet<int>();
        foreach (LockedProcessInfo owner in owners)
        {
            if (owner.IsProtected || owner.StartTimeUtc is null ||
                !nodes.TryGetValue(owner.ProcessId, out ProcessNode? node) ||
                node.CreationTimeTicks <= 0 ||
                owner.StartTimeUtc.Value.ToFileTimeUtc() != node.CreationTimeTicks ||
                !IsSafeTargetProcess(node))
                return new TerminationPlan(Array.Empty<ProcessNode>(), "Lock owner identity changed or is unverified. Rescan the target.");
            // The approved scope starts at each actual lock owner. Shared install directories
            // alone do not justify terminating its parent or siblings.
            CollectDescendants(node.Pid, nodes, selected);
        }
        if (selected.Count == 0)
            return new TerminationPlan(Array.Empty<ProcessNode>(), "No verified process is available for termination.");
        if (selected.Any(pid => nodes[pid].CreationTimeTicks <= 0))
            return new TerminationPlan(Array.Empty<ProcessNode>(), "A descendant's identity is unavailable. Rescan the target.");
        return new TerminationPlan(selected.Select(pid => nodes[pid]).OrderBy(node => node.Pid));
    }

    public static Task<OperationOutcome> KillProcessTreeAsync(IEnumerable<int> lockingPids, string targetPath)
        => Task.FromResult(OperationOutcome.Fail("A verified process identity and approved termination plan are required. Rescan the target."));

    public static Task<OperationOutcome> KillProcessTreeAsync(TerminationPlan plan)
        => Task.Run(() =>
        {
            if (plan.Error is not null) return OperationOutcome.Fail(plan.Error);
            var opened = new List<VerifiedProcess>();
            var details = new List<string>();
            var failures = new List<string>();
            int terminated = 0;
            bool requiresAdministrator = false;
            try
            {
                // Validate and open the entire approved scope before the first suspension.
                foreach (ProcessNode node in plan.Processes)
                    opened.Add(VerifiedProcess.Open(node.Pid, node.CreationTimeTicks,
                        NativeMethods.PROCESS_TERMINATE | NativeMethods.PROCESS_SUSPEND_RESUME,
                        expectedParentPid: node.ParentPid));
                foreach (VerifiedProcess process in opened) process.Suspend();
                foreach (VerifiedProcess process in opened)
                {
                    if (!process.RequestTermination())
                    {
                        failures.Add($"PID {process.Pid}: termination was rejected.");
                        continue;
                    }
                    if (NativeMethods.WaitForSingleObject(process.Handle, 3000) != NativeMethods.WAIT_OBJECT_0)
                    {
                        failures.Add($"PID {process.Pid}: exit is still unconfirmed.");
                        continue;
                    }
                    terminated++;
                    details.Add($"PID {process.Pid}: exit confirmed.");
                    if (!ActionLog.Default.Record(ActionKinds.ProcessKill, $"PID {process.Pid}", "Verified process exit confirmed."))
                        details.Add($"PID {process.Pid}: exit confirmed, but journal write failed.");
                }
            }
            catch (Exception ex)
            {
                failures.Add(ex.Message);
                requiresAdministrator = ex is System.ComponentModel.Win32Exception { NativeErrorCode: NativeMethods.ERROR_ACCESS_DENIED }
                    && !ProcessInspector.IsAdministrator;
            }
            finally
            {
                foreach (VerifiedProcess process in opened)
                {
                    if (!process.Resume()) failures.Add($"PID {process.Pid}: resume failed; the process may remain suspended.");
                    process.Dispose();
                }
            }
            var outcome = new OperationOutcome
            {
                Success = failures.Count == 0,
                AffectedCount = terminated,
                RequiresRestartAsAdmin = requiresAdministrator,
                Message = $"Confirmed {terminated} process exit(s). " + string.Join(" ", failures) +
                    (details.Any(detail => detail.Contains("journal write failed", StringComparison.Ordinal)) ? " Journal records could not all be saved." : "")
            };
            outcome.Details.AddRange(details);
            outcome.Details.AddRange(failures);
            return outcome;
        });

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

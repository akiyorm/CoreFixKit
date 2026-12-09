using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using WhyCantIDelete.Interop;
using WhyCantIDelete.Models;

namespace WhyCantIDelete.Services;

/// <summary>
/// 4-layer lock scanner:
/// Layer A: NT kernel handle table (SystemExtendedHandleInformation, class 64)
/// Layer B: Process Current Working Directory (PEB/WoW64 PEB)
/// Layer C: Loaded modules and running executables (Toolhelp + image path)
/// Layer D: Windows Restart Manager
/// Plus a direct exclusive CreateFile probe. Failures in one layer never abort others.
/// </summary>
public sealed class FileLockDetector
{
    private const int RestartManagerBatchSize = 250;
    private const int RestartManagerMaxFiles = 512;
    private const int HandleQueryTimeoutMs = 50;
    private static readonly SemaphoreSlim NameQuerySlots = new(4, 4);
    private const int InitialHandleBufferSize = 1 << 20;

    public Task<ScanResult> ScanPathAsync(
        string path, IProgress<string>? progress = null, CancellationToken cancellationToken = default)
        => Task.Run(() => ScanCoreAsync(path, progress, cancellationToken), cancellationToken);

    private async Task<ScanResult> ScanCoreAsync(
        string path,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        string normalizedPath = NormalizeInputPath(path);
        bool targetIsDirectory = Directory.Exists(normalizedPath);
        bool targetExists = targetIsDirectory || File.Exists(normalizedPath);

        var result = new ScanResult
        {
            TargetPath = normalizedPath,
            TargetExists = targetExists,
            TargetIsDirectory = targetIsDirectory
        };

        if (!targetExists)
        {
            result.Warnings.Add("The target path does not exist. Nothing can be scanned.");
            return result;
        }

        var sw = Stopwatch.StartNew();

        try
        {
            // Enable SeDebugPrivilege once before scanning/termination-sensitive operations.
            NativeMethods.TryEnableSeDebugPrivilege();

            progress?.Report("Probing target access...");
            (result.ProbeLocked, result.ProbeErrorCode) = ProbeExclusiveAccess(normalizedPath, targetIsDirectory);

            progress?.Report("Collecting files for Restart Manager and probe...");
            List<string> files = CollectCandidateFiles(normalizedPath, targetIsDirectory, progress, result.Warnings, cancellationToken);
            result.FilesScanned = Math.Min(files.Count, RestartManagerMaxFiles);

            var processMap = new Dictionary<int, LockedProcessInfo>();
            object mergeLock = new();

            // Layer D: Restart Manager
            progress?.Report("Running Restart Manager scan...");
            try
            {
                Dictionary<int, RmHit> rmHits = ScanWithRestartManager(files, result.Warnings, progress, cancellationToken);
                lock (mergeLock)
                {
                    foreach (var hit in rmHits.Values)
                    {
                        if (ShouldSkipPid(hit.ProcessId)) continue;
                        LockedProcessInfo info = GetOrCreate(processMap, hit.ProcessId, hit.AppName ?? hit.ServiceName);
                        info.StartTimeUtc = hit.StartTimeUtc;
                        info.RestartManagerDetected = true;
                        info.RestartManagerAppName = hit.AppName;
                        info.RestartManagerServiceName = hit.ServiceName;
                    }
                }
            }
            catch (Exception ex)
            {
                result.Warnings.Add("Restart Manager layer failed: " + ex.Message);
            }

            // Layers A/B/C in parallel-ish best effort
            progress?.Report("Running deep lock scans (NT handles, modules, working directories)...");
            Task layerA = Task.Run(() =>
            {
                try
                {
                    bool performed = ScanWithNtHandles(normalizedPath, targetIsDirectory, processMap, result.Warnings, progress, cancellationToken, mergeLock);
                    lock (mergeLock) result.DeepScanPerformed = performed || result.DeepScanPerformed;
                }
                catch (Exception ex) { lock (mergeLock) result.Warnings.Add("NT handle layer failed: " + ex.Message); }
            }, cancellationToken);

            Task layerB = Task.Run(() =>
            {
                try
                {
                    bool performed = ScanWorkingDirectoriesLayer(normalizedPath, targetIsDirectory, processMap, result.Warnings, progress, cancellationToken, mergeLock);
                    lock (mergeLock) result.CwdScanPerformed = performed || result.CwdScanPerformed;
                }
                catch (Exception ex) { lock (mergeLock) result.Warnings.Add("Working directory layer failed: " + ex.Message); }
            }, cancellationToken);

            Task layerC = Task.Run(() =>
            {
                try
                {
                    bool performed = ScanModulesAndExecutablesLayer(normalizedPath, targetIsDirectory, processMap, result.Warnings, progress, cancellationToken, mergeLock);
                    lock (mergeLock) result.ModuleScanPerformed = performed || result.ModuleScanPerformed;
                }
                catch (Exception ex) { lock (mergeLock) result.Warnings.Add("Loaded module/executable layer failed: " + ex.Message); }
            }, cancellationToken);

            await Task.WhenAll(layerA, layerB, layerC).ConfigureAwait(false);

            cancellationToken.ThrowIfCancellationRequested();

            progress?.Report("Attributing Windows services...");
            try
            {
                result.ServiceScanPerformed = WindowsServiceManager.AttachAttribution(processMap, result.Warnings);
            }
            catch (Exception ex)
            {
                result.Warnings.Add("Service attribution failed: " + ex.Message);
            }

            progress?.Report("Resolving process details and process trees...");
            foreach (LockedProcessInfo info in processMap.Values)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    ProcessInspector.Enrich(info);
                    PopulateProcessTreeMetadata(info, normalizedPath);
                }
                catch { }
            }

            result.Processes = processMap.Values
                .Where(info => !ShouldSkipPid(info.ProcessId))
                .OrderByDescending(info => info.IsCritical)
                .ThenByDescending(info => info.IsElevated)
                .ThenBy(info => info.ProcessName, StringComparer.OrdinalIgnoreCase)
                .ToList();

            progress?.Report($"Scan complete. {result.Processes.Count} process(es) identified.");
        }
        finally
        {
            sw.Stop();
            result.Duration = sw.Elapsed;
        }

        return result;
    }

    private static bool ShouldSkipPid(int pid)
        => pid <= 0 || pid == 4 || pid == Environment.ProcessId;

    private static string NormalizeInputPath(string path)
    {
        return DeleteFixPathMatcher.Normalize(path.Trim().Trim('"'));
    }

    private static void PopulateProcessTreeMetadata(LockedProcessInfo info, string targetPath)
    {
        try
        {
            var tree = ProcessTreeService.BuildProcessTree(new[] { info.ProcessId }, targetPath);
            info.ProcessTreeProcessCount = tree.Pids.Count;
            info.ProcessTreeRootCount = tree.RootPids.Count;
        }
        catch
        {
            info.ProcessTreeProcessCount = 0;
            info.ProcessTreeRootCount = 0;
        }
    }

    private static (bool Locked, int ErrorCode) ProbeExclusiveAccess(string path, bool isDirectory)
    {
        uint flags = NativeMethods.FILE_ATTRIBUTE_NORMAL;
        if (isDirectory) flags |= NativeMethods.FILE_FLAG_BACKUP_SEMANTICS;

        try
        {
            using var handle = NativeMethods.CreateFileW(
                path,
                NativeMethods.GENERIC_READ,
                NativeMethods.FILE_SHARE_NONE,
                IntPtr.Zero,
                NativeMethods.OPEN_EXISTING,
                flags,
                IntPtr.Zero);

            if (!handle.IsInvalid)
                return (false, 0);

            int error = Marshal.GetLastWin32Error();
            bool locked = error is NativeMethods.ERROR_SHARING_VIOLATION
                or NativeMethods.ERROR_LOCK_VIOLATION;
            return (locked, error);
        }
        catch (Exception ex)
        {
            return (false, ex.HResult & 0xFFFF);
        }
    }

    private static List<string> CollectCandidateFiles(
        string path,
        bool isDirectory,
        IProgress<string>? progress,
        List<string> warnings,
        CancellationToken cancellationToken)
    {
        var files = new List<string>();
        if (!isDirectory)
        {
            files.Add(path);
            return files;
        }

        var pending = new Stack<string>();
        pending.Push(path);
        int directories = 0, entries = 0, reparsePoints = 0, skippedDirectories = 0, enumerationFailures = 0;
        var enumerationErrors = new List<string>();
        while (pending.Count > 0 && files.Count <= RestartManagerMaxFiles)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (++directories > 4096 || entries > 65536)
            {
                warnings.Add("Restart Manager candidate enumeration reached its directory/entry budget.");
                break;
            }
            string directory = pending.Pop();
            try
            {
                if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0) { reparsePoints++; continue; }
                foreach (string entry in Directory.EnumerateFileSystemEntries(directory))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (++entries > 65536) break;
                    FileAttributes attributes = File.GetAttributes(entry);
                    if ((attributes & FileAttributes.ReparsePoint) != 0) { reparsePoints++; continue; }
                    if ((attributes & FileAttributes.Directory) != 0)
                    {
                        if (pending.Count < 4096) pending.Push(entry);
                        else skippedDirectories++;
                    }
                    else files.Add(entry);
                    if (files.Count > RestartManagerMaxFiles) break;
                }
                progress?.Report($"Collecting Restart Manager samples: {Math.Min(files.Count, RestartManagerMaxFiles)} file(s)...");
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                enumerationFailures++;
                if (enumerationErrors.Count < 3) enumerationErrors.Add(ex.Message);
            }
        }
        if (enumerationFailures > 0) warnings.Add($"Restart Manager enumeration could not read {enumerationFailures} branch(es): " + string.Join("; ", enumerationErrors));
        if (skippedDirectories > 0) warnings.Add($"Restart Manager queue excluded {skippedDirectories} directory branch(es).");
        if (entries > 65536) warnings.Add("Restart Manager candidate entry budget reached; coverage is partial.");
        if (reparsePoints > 0) warnings.Add($"Restart Manager excluded {reparsePoints} reparse point(s).");

        return files;
    }

    // ------------------------------------------------------------------ Layer D: Restart Manager
    private sealed class RmHit
    {
        public int ProcessId { get; init; }
        public string? AppName { get; set; }
        public string? ServiceName { get; set; }
        public DateTime? StartTimeUtc { get; init; }
    }

    private static Dictionary<int, RmHit> ScanWithRestartManager(
        IReadOnlyList<string> files,
        List<string> warnings,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        var hits = new Dictionary<int, RmHit>();
        if (files.Count == 0) return hits;

        int limit = Math.Min(files.Count, RestartManagerMaxFiles);
        for (int offset = 0; offset < limit; offset += RestartManagerBatchSize)
        {
            cancellationToken.ThrowIfCancellationRequested();

            string[] batch = files.Skip(offset).Take(Math.Min(RestartManagerBatchSize, limit - offset)).ToArray();
            var sessionKey = new StringBuilder(NativeMethods.CCH_RM_SESSION_KEY + 1);

            int status = NativeMethods.RmStartSession(out uint sessionHandle, 0, sessionKey);
            if (status != 0)
            {
                warnings.Add("Restart Manager could not start a session: " + NativeMethods.FormatWin32Error(status));
                return hits;
            }

            try
            {
                status = NativeMethods.RmRegisterResources(sessionHandle, (uint)batch.Length, batch, 0, null, 0, null);
                if (status != 0)
                {
                    warnings.Add("Restart Manager could not register resources: " + NativeMethods.FormatWin32Error(status));
                    continue;
                }

                uint needed = 0, count = 0;
                status = NativeMethods.RmGetList(sessionHandle, out needed, ref count, null, out _);
                if (status == 0 && needed == 0) continue;
                if (status != 0 && status != NativeMethods.ERROR_MORE_DATA)
                {
                    warnings.Add("Restart Manager could not list locking processes: " + NativeMethods.FormatWin32Error(status));
                    continue;
                }

                for (int attempt = 0; attempt < 4; attempt++)
                {
                    uint capacity = Math.Max(needed, 1);
                    var infos = new NativeMethods.RM_PROCESS_INFO[capacity];
                    count = capacity;
                    status = NativeMethods.RmGetList(sessionHandle, out needed, ref count, infos, out _);
                    if (status == NativeMethods.ERROR_MORE_DATA) continue;
                    if (status != 0) break;

                    for (int i = 0; i < count && i < infos.Length; i++)
                    {
                        int pid = infos[i].Process.dwProcessId;
                        if (ShouldSkipPid(pid)) continue;
                        if (!hits.TryGetValue(pid, out RmHit? hit))
                        {
                            long created = NativeMethods.FileTimeToLong(infos[i].Process.ProcessStartTime);
                            hit = new RmHit { ProcessId = pid, StartTimeUtc = created > 0 ? DateTime.FromFileTimeUtc(created) : null };
                            hits[pid] = hit;
                        }
                        if (!string.IsNullOrWhiteSpace(infos[i].strAppName)) hit.AppName ??= infos[i].strAppName.Trim();
                        if (!string.IsNullOrWhiteSpace(infos[i].strServiceShortName)) hit.ServiceName ??= infos[i].strServiceShortName.Trim();
                    }
                    break;
                }
            }
            catch (Exception ex)
            {
                warnings.Add("Restart Manager scan failed: " + ex.Message);
            }
            finally
            {
                NativeMethods.RmEndSession(sessionHandle);
            }
        }

        if (files.Count > RestartManagerMaxFiles)
        {
            warnings.Add($"Restart Manager registration capped at {RestartManagerMaxFiles} files for stability; remaining paths are unverified by this layer. Reparse-point subtrees are excluded.");
        }

        return hits;
    }

    // ------------------------------------------------------------------ Layer A: NT kernel handles
    private static bool ScanWithNtHandles(
        string targetPath,
        bool isDirectory,
        Dictionary<int, LockedProcessInfo> processMap,
        List<string> warnings,
        IProgress<string>? progress,
        CancellationToken cancellationToken,
        object mergeLock)
    {
        Dictionary<string, string> volumeMap = BuildVolumeMap();
        ushort fileTypeIndex = ResolveFileObjectTypeIndex();
        if (fileTypeIndex == 0)
        {
            lock (mergeLock) warnings.Add("NT kernel scan skipped: File object type index could not be resolved.");
            return false;
        }

        IntPtr buffer = IntPtr.Zero;
        int bufferLength = InitialHandleBufferSize;
        bool success = false;

        for (int attempt = 0; attempt < 8; attempt++)
        {
            buffer = Marshal.AllocHGlobal(bufferLength);
            int status = NativeMethods.NtQuerySystemInformation(NativeMethods.SystemExtendedHandleInformation, buffer, bufferLength, out int returnLength);
            if (status == NativeMethods.STATUS_INFO_LENGTH_MISMATCH)
            {
                Marshal.FreeHGlobal(buffer);
                buffer = IntPtr.Zero;
                bufferLength = Math.Max(bufferLength * 2, returnLength + (256 * 1024));
                continue;
            }
            if (status < 0)
            {
                Marshal.FreeHGlobal(buffer);
                buffer = IntPtr.Zero;
                lock (mergeLock) warnings.Add("NT kernel handle enumeration failed (NTSTATUS 0x" + status.ToString("X8") + ").");
                return false;
            }
            success = true;
            break;
        }

        if (!success || buffer == IntPtr.Zero)
        {
            lock (mergeLock) warnings.Add("NT kernel handle enumeration could not allocate a sufficient buffer.");
            return false;
        }

        var openProcessHandles = new Dictionary<int, IntPtr>();
        var inaccessible = new HashSet<int>();
        int uncertainQueries = 0, duplicateFailures = 0;
        int entrySize = Marshal.SizeOf<NativeMethods.SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>();
        IntPtr currentProcess = NativeMethods.GetCurrentProcess();

        try
        {
            long handleCount = Marshal.ReadIntPtr(buffer).ToInt64();
            IntPtr entriesStart = IntPtr.Add(buffer, IntPtr.Size * 2);
            long maxEntries = Math.Min(handleCount, Math.Min(8_000_000, (bufferLength - IntPtr.Size * 2L) / entrySize));
            if (handleCount < 0) throw new InvalidDataException("The NT handle table count is invalid.");
            if (maxEntries < handleCount) lock (mergeLock) warnings.Add("The NT handle table was bounded; coverage is incomplete.");

            for (long i = 0; i < maxEntries; i++)
            {
                if ((i & 0xFFF) == 0)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    progress?.Report($"NT handles: inspected {i:N0}/{maxEntries:N0}...");
                }

                var entry = Marshal.PtrToStructure<NativeMethods.SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>(IntPtr.Add(entriesStart, checked((int)(i * entrySize))));
                if (entry.ObjectTypeIndex != fileTypeIndex || entry.GrantedAccess == 0) continue;

                int pid = entry.UniqueProcessId.ToInt32();
                if (ShouldSkipPid(pid)) continue;

                if (!openProcessHandles.TryGetValue(pid, out IntPtr sourceProcess))
                {
                    sourceProcess = OpenProcessTieredForDuplicate(pid);
                    openProcessHandles[pid] = sourceProcess;
                    if (sourceProcess == IntPtr.Zero) inaccessible.Add(pid);
                }
                if (sourceProcess == IntPtr.Zero) continue;

                if (!NativeMethods.DuplicateHandle(sourceProcess, entry.HandleValue, currentProcess, out IntPtr dup, 0, false, NativeMethods.DUPLICATE_SAME_ACCESS))
                {
                    duplicateFailures++;
                    continue;
                }

                {
                    // Ownership transfers to the bounded worker, including after timeout.
                    string? objectName = QueryObjectNameWithTimeout(dup, out bool incomplete);
                    if (incomplete) uncertainQueries++;
                    if (string.IsNullOrWhiteSpace(objectName)) continue;

                    string normalized = NormalizeObjectPath(objectName, volumeMap);
                    if (!DeleteFixPathMatcher.IsPathMatchOrDescendant(normalized, targetPath, isDirectory)) continue;

                    lock (mergeLock)
                    {
                        LockedProcessInfo info = GetOrCreate(processMap, pid, null);
                        info.NtHandleDetected = true;
                        info.LockedFiles.Add(normalized);
                        info.SourceHandles.Add(entry.HandleValue);
                        info.HandleDetails.Add($"0x{entry.HandleValue.ToInt64():X} · access 0x{entry.GrantedAccess:X8} · {normalized}");
                    }
                }

            }

            if (uncertainQueries > 0 || duplicateFailures > 0)
                lock (mergeLock) warnings.Add($"NT coverage incomplete: {uncertainQueries} name queries timed out or were unavailable; {duplicateFailures} handle duplications failed.");

            if (inaccessible.Count > 0)
            {
                lock (mergeLock) warnings.Add($"{inaccessible.Count} process(es) refused handle duplication; their file handles were not fully inspected.");
            }

            return true;
        }
        finally
        {
            foreach (var kv in openProcessHandles) { if (kv.Value != IntPtr.Zero) NativeMethods.CloseHandle(kv.Value); }
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static IntPtr OpenProcessTieredForDuplicate(int pid)
    {
        uint[] masks =
        {
            NativeMethods.PROCESS_QUERY_INFORMATION | NativeMethods.PROCESS_VM_READ | NativeMethods.PROCESS_DUP_HANDLE,
            NativeMethods.PROCESS_QUERY_LIMITED_INFORMATION | NativeMethods.PROCESS_DUP_HANDLE
        };

        foreach (uint mask in masks)
        {
            IntPtr h = NativeMethods.OpenProcess(mask, false, pid);
            if (h != IntPtr.Zero) return h;
        }

        return IntPtr.Zero;
    }

    private static ushort ResolveFileObjectTypeIndex()
    {
        // Same probe approach as before (kept compact)
        string probePath = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "CoreFixKit.exe");
        if (!File.Exists(probePath)) probePath = Path.Combine(AppContext.BaseDirectory, "CoreFixKit.dll");
        if (!File.Exists(probePath)) return 0;

        using var handle = NativeMethods.CreateFileW(probePath, NativeMethods.GENERIC_READ,
            NativeMethods.FILE_SHARE_READ | NativeMethods.FILE_SHARE_WRITE | NativeMethods.FILE_SHARE_DELETE,
            IntPtr.Zero, NativeMethods.OPEN_EXISTING, NativeMethods.FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
        if (handle.IsInvalid) return 0;

        IntPtr probe = handle.DangerousGetHandle();
        IntPtr buffer = IntPtr.Zero;
        int len = InitialHandleBufferSize;
        try
        {
            for (int attempt = 0; attempt < 6; attempt++)
            {
                buffer = Marshal.AllocHGlobal(len);
                int status = NativeMethods.NtQuerySystemInformation(NativeMethods.SystemExtendedHandleInformation, buffer, len, out int needed);
                if (status == NativeMethods.STATUS_INFO_LENGTH_MISMATCH)
                {
                    Marshal.FreeHGlobal(buffer); buffer = IntPtr.Zero; len = Math.Max(len * 2, needed + 256 * 1024); continue;
                }
                if (status < 0) return 0;
                long count = Marshal.ReadIntPtr(buffer).ToInt64();
                IntPtr entries = IntPtr.Add(buffer, IntPtr.Size * 2);
                int es = Marshal.SizeOf<NativeMethods.SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>();
                for (long i = 0; i < Math.Min(count, Math.Min(8_000_000, (len - IntPtr.Size * 2L) / es)); i++)
                {
                    var e = Marshal.PtrToStructure<NativeMethods.SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>(IntPtr.Add(entries, checked((int)(i * es))));
                    if (e.UniqueProcessId.ToInt32() == Environment.ProcessId && e.HandleValue == probe) return e.ObjectTypeIndex;
                }
                return 0;
            }
        }
        finally { if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer); }
        return 0;
    }

    private static string? QueryObjectNameWithTimeout(IntPtr handle, out bool incomplete)
    {
        incomplete = true;
        if (!NameQuerySlots.Wait(0))
        {
            NativeMethods.CloseHandle(handle);
            return null;
        }
        Task<string?> task;
        try
        {
            task = Task.Factory.StartNew(() =>
            {
                try { return QueryObjectName(handle); }
                finally { NativeMethods.CloseHandle(handle); NameQuerySlots.Release(); }
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }
        catch { NativeMethods.CloseHandle(handle); NameQuerySlots.Release(); return null; }
        try
        {
            if (!task.Wait(HandleQueryTimeoutMs)) return null;
            string? name = task.GetAwaiter().GetResult();
            incomplete = name is null;
            return name;
        }
        catch { return null; }
    }

    private static string? QueryObjectName(IntPtr handle)
    {
        int size = 2048;
        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            int status = NativeMethods.NtQueryObject(handle, NativeMethods.ObjectNameInformation, buffer, size, out int needed);
            if (status == NativeMethods.STATUS_INFO_LENGTH_MISMATCH || status == NativeMethods.STATUS_BUFFER_TOO_SMALL || status == NativeMethods.STATUS_BUFFER_OVERFLOW)
            {
                Marshal.FreeHGlobal(buffer);
                size = Math.Max(needed + 2, size * 2);
                buffer = Marshal.AllocHGlobal(size);
                status = NativeMethods.NtQueryObject(handle, NativeMethods.ObjectNameInformation, buffer, size, out _);
            }
            if (status < 0) return null;

            var unicode = Marshal.PtrToStructure<NativeMethods.UNICODE_STRING>(buffer);
            if (unicode.Length == 0 || unicode.Buffer == IntPtr.Zero) return null;
            return Marshal.PtrToStringUni(unicode.Buffer, unicode.Length / 2);
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    // ------------------------------------------------------------------ Layers B/C
    private static bool ScanWorkingDirectoriesLayer(
        string targetPath,
        bool targetIsDirectory,
        Dictionary<int, LockedProcessInfo> processMap,
        List<string> warnings,
        IProgress<string>? progress,
        CancellationToken cancellationToken,
        object mergeLock)
    {
        int inspected = 0, matches = 0, inaccessible = 0;
        Process[] processes;
        try { processes = Process.GetProcesses(); }
        catch (Exception ex) { lock (mergeLock) warnings.Add("CWD scan could not enumerate processes: " + ex.Message); return false; }

        foreach (Process p in processes)
        {
            using (p)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (ShouldSkipPid(p.Id)) continue;
                inspected++;

                if (!AdvancedLockScanner.TryGetWorkingDirectory(p.Id, out string cwd, out bool denied))
                {
                    if (denied) inaccessible++;
                    continue;
                }

                if (!DeleteFixPathMatcher.IsPathMatchOrDescendant(cwd, targetPath, targetIsDirectory))
                    continue;

                lock (mergeLock)
                {
                    LockedProcessInfo info = GetOrCreate(processMap, p.Id, ProcessInspector.GetProcessNameSafe(p.Id));
                    info.CwdDetected = true;
                    if (!info.WorkingDirectories.Contains(cwd, StringComparer.OrdinalIgnoreCase))
                    {
                        info.WorkingDirectories.Add(cwd);
                        info.LockedFiles.Add(cwd);
                        matches++;
                    }
                }
            }
        }

        if (inaccessible > 0)
            lock (mergeLock) warnings.Add($"{inaccessible} process(es) refused CWD access; their Current Working Directory could not be inspected.");
        progress?.Report($"Working directories: {inspected} process(es) inspected, {matches} match(es).");
        return true;
    }

    private static bool ScanModulesAndExecutablesLayer(
        string targetPath,
        bool targetIsDirectory,
        Dictionary<int, LockedProcessInfo> processMap,
        List<string> warnings,
        IProgress<string>? progress,
        CancellationToken cancellationToken,
        object mergeLock)
    {
        int inspected = 0, matches = 0, inaccessible = 0;
        Process[] processes;
        try { processes = Process.GetProcesses(); }
        catch (Exception ex) { lock (mergeLock) warnings.Add("Module scan could not enumerate processes: " + ex.Message); return false; }

        foreach (Process p in processes)
        {
            using (p)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (ShouldSkipPid(p.Id)) continue;
                inspected++;

                var matched = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                // Running executable path
                string? exe = ProcessInspector.GetExecutablePath(p.Id);
                if (!string.IsNullOrWhiteSpace(exe) && DeleteFixPathMatcher.IsPathMatchOrDescendant(exe, targetPath, targetIsDirectory))
                    matched.Add(DeleteFixPathMatcher.Normalize(exe));

                // Loaded modules
                IntPtr snapshot = CreateModuleSnapshot(p.Id, out int snapErr);
                if (snapshot == IntPtr.Zero)
                {
                    if (snapErr != 0) inaccessible++;
                }
                else
                {
                    try
                    {
                        var entry = new NativeMethods.MODULEENTRY32W { dwSize = (uint)Marshal.SizeOf<NativeMethods.MODULEENTRY32W>(), szModule = string.Empty, szExePath = string.Empty };
                        if (NativeMethods.Module32FirstW(snapshot, ref entry))
                        {
                            do
                            {
                                string mod = DeleteFixPathMatcher.Normalize(entry.szExePath);
                                if (!string.IsNullOrWhiteSpace(mod) && DeleteFixPathMatcher.IsPathMatchOrDescendant(mod, targetPath, targetIsDirectory))
                                    matched.Add(mod);
                            } while (NativeMethods.Module32NextW(snapshot, ref entry));
                        }
                    }
                    catch { }
                    finally { NativeMethods.CloseHandle(snapshot); }
                }

                if (matched.Count == 0) continue;

                lock (mergeLock)
                {
                    LockedProcessInfo info = GetOrCreate(processMap, p.Id, ProcessInspector.GetProcessNameSafe(p.Id));
                    info.LoadedModuleDetected = true;
                    foreach (string m in matched)
                    {
                        if (!info.LoadedModules.Contains(m, StringComparer.OrdinalIgnoreCase))
                        {
                            info.LoadedModules.Add(m);
                            info.LockedFiles.Add(m);
                            matches++;
                        }
                    }
                }
            }
        }

        if (inaccessible > 0)
            lock (mergeLock) warnings.Add($"{inaccessible} process(es) had unavailable module snapshots; their loaded modules were not fully inspected.");
        progress?.Report($"Modules/EXEs: {inspected} process(es) inspected, {matches} matching path(s).");
        return true;
    }

    private static IntPtr CreateModuleSnapshot(int processId, out int error)
    {
        error = 0;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            IntPtr snapshot = NativeMethods.CreateToolhelp32Snapshot(NativeMethods.TH32CS_SNAPMODULE | NativeMethods.TH32CS_SNAPMODULE32, (uint)processId);
            if (snapshot != new IntPtr(-1)) return snapshot;
            error = Marshal.GetLastWin32Error();
            if (error != NativeMethods.ERROR_PARTIAL_COPY) return IntPtr.Zero;
            Thread.Sleep(5);
        }
        return IntPtr.Zero;
    }

    // ------------------------------------------------------------------ path helpers
    private static LockedProcessInfo GetOrCreate(Dictionary<int, LockedProcessInfo> map, int pid, string? fallbackName)
    {
        if (!map.TryGetValue(pid, out LockedProcessInfo? info))
        {
            string name = string.IsNullOrWhiteSpace(fallbackName) ? ProcessInspector.GetProcessNameSafe(pid) : fallbackName!;
            info = new LockedProcessInfo
            {
                ProcessId = pid,
                ProcessName = name,
                DisplayName = ProcessInspector.GetFriendlyName(name)
            };
            info.IdentityCapturedAtScan = true;
            try
            {
                using Process process = Process.GetProcessById(pid);
                info.StartTimeUtc = process.StartTime.ToUniversalTime();
            }
            catch { info.StartTimeUtc = null; }
            map[pid] = info;
        }
        return info;
    }

    private static Dictionary<string, string> BuildVolumeMap()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (string drive in Environment.GetLogicalDrives())
            {
                string letter = drive.TrimEnd('\\');
                var target = new StringBuilder(1024);
                if (NativeMethods.QueryDosDeviceW(letter, target, (uint)target.Capacity) != 0)
                {
                    map[target.ToString().TrimEnd('\\')] = letter;
                }
            }
        }
        catch { }
        return map;
    }

    private static string NormalizeObjectPath(string ntPath, Dictionary<string, string> volumeMap)
    {
        if (string.IsNullOrWhiteSpace(ntPath)) return string.Empty;
        string value = ntPath.Trim();
        if (value.StartsWith(@"\Device\Mup\", StringComparison.OrdinalIgnoreCase))
            return DeleteFixPathMatcher.Normalize(@"\\" + value[12..]);
        foreach (var kvp in volumeMap.OrderByDescending(k => k.Key.Length))
        {
            if (value.StartsWith(kvp.Key, StringComparison.OrdinalIgnoreCase) &&
                (value.Length == kvp.Key.Length || value[kvp.Key.Length] == '\\'))
            {
                string rest = value[kvp.Key.Length..];
                value = kvp.Value + rest;
                break;
            }
        }
        return DeleteFixPathMatcher.Normalize(value);
    }
}

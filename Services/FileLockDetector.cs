using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using WhyCantIDelete.Interop;
using WhyCantIDelete.Models;

namespace WhyCantIDelete.Services;

/// <summary>
/// Dual-engine lock scanner.
/// Engine 1: Windows Restart Manager (fast, application-level).
/// Engine 2: NT system handle table (deep, file-level, also finds directory/CWD handles).
/// A direct exclusive CreateFile probing pass validates real sharing violations.
/// </summary>
public sealed class FileLockDetector
{
    private const int RestartManagerBatchSize = 250;
    private const int HandleQueryTimeoutMs = 40;
    private const int InitialHandleBufferSize = 1 << 20;

    // Classic named-pipe deadlock access masks used by handle scanners. They are intentionally
    // NOT applied to entries whose ObjectTypeIndex has already been verified as "File": real
    // file handles frequently carry these exact masks (for example FileStream with FileShare.None),
    // and skipping them would hide the very locks this tool must release. The 40 ms NtQueryObject
    // timeout below is the safety net against unusual drivers / named-pipe objects.
    private static readonly HashSet<uint> DeadlockProneAccessMasks = new()
    {
        0x0012019F,
        0x001A019F,
        0x00120189,
        0x00100000
    };

    public Task<ScanResult> ScanPathAsync(
        string path,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() => ScanPath(path, progress, cancellationToken), cancellationToken);
    }

    private ScanResult ScanPath(string path, IProgress<string>? progress, CancellationToken cancellationToken)
    {
        PrivilegeManager.EnsureDebugPrivilege();
        Stopwatch stopwatch = Stopwatch.StartNew();
        string fullPath = NormalizeInputPath(path);

        bool isDirectory = Directory.Exists(fullPath);
        bool isFile = File.Exists(fullPath);
        bool exists = isDirectory || isFile;

        var result = new ScanResult
        {
            TargetPath = fullPath,
            TargetExists = exists,
            TargetIsDirectory = isDirectory
        };

        if (!exists)
        {
            result.Warnings.Add($"The path does not exist: {fullPath}");
            result.Duration = stopwatch.Elapsed;
            return result;
        }

        cancellationToken.ThrowIfCancellationRequested();
        progress?.Report("Probing the target with an exclusive file handle...");

        (bool probeLocked, int probeError) = ProbeTarget(fullPath);
        result.ProbeLocked = probeLocked;
        result.ProbeErrorCode = probeError;

        progress?.Report("Collecting files for analysis...");
        List<string> files = EnumerateTargetFiles(fullPath, isDirectory, result.Warnings);

        result.FilesScanned = files.Count;

        cancellationToken.ThrowIfCancellationRequested();
        progress?.Report(
            files.Count == 1
                ? "Asking the Restart Manager which processes hold the file..."
                : $"Asking the Restart Manager about {files.Count} file(s)...");

        Dictionary<int, RmHit> restartManagerHits = ScanWithRestartManager(
            files,
            result.Warnings,
            progress,
            cancellationToken);

        var processMap = new Dictionary<int, LockedProcessInfo>();

        foreach (RmHit hit in restartManagerHits.Values)
        {
            LockedProcessInfo info = GetOrCreate(processMap, hit.ProcessId, hit.AppName);
            info.RestartManagerDetected = true;

            if (!string.IsNullOrWhiteSpace(hit.AppName))
            {
                info.RestartManagerAppName ??= hit.AppName;
            }

            if (!string.IsNullOrWhiteSpace(hit.ServiceName))
            {
                info.RestartManagerServiceName ??= hit.ServiceName;
            }

            if (!isDirectory)
            {
                info.LockedFiles.Add(fullPath);
            }
        }

        bool needsDeepScan = isDirectory || probeLocked || restartManagerHits.Count == 0;
        if (needsDeepScan)
        {
            cancellationToken.ThrowIfCancellationRequested();
            progress?.Report("Deep scan: inspecting NT kernel handles...");

            result.DeepScanPerformed = ScanWithNtHandles(
                fullPath,
                isDirectory,
                processMap,
                result.Warnings,
                progress,
                cancellationToken);
        }

        cancellationToken.ThrowIfCancellationRequested();
        progress?.Report("Deep scan: inspecting loaded DLL/EXE modules (x64 & WOW64)...");
        result.ModuleScanPerformed = AdvancedLockScanner.ScanLoadedModules(
            fullPath,
            isDirectory,
            processMap,
            result.Warnings,
            progress,
            cancellationToken);
        result.DeepScanPerformed |= result.ModuleScanPerformed;

        if (isDirectory)
        {
            cancellationToken.ThrowIfCancellationRequested();
            progress?.Report("Deep scan: reading Current Working Directories from process PEBs...");
            result.CwdScanPerformed = AdvancedLockScanner.ScanWorkingDirectories(
                fullPath,
                processMap,
                result.Warnings,
                progress,
                cancellationToken);
            result.DeepScanPerformed |= result.CwdScanPerformed;
        }

        // The probe and the Restart Manager session itself can make this process look like a lock owner.
        processMap.Remove(Environment.ProcessId);

        cancellationToken.ThrowIfCancellationRequested();
        progress?.Report("Resolving process metadata...");

        foreach (LockedProcessInfo info in processMap.Values)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ProcessInspector.Enrich(info);
        }

        cancellationToken.ThrowIfCancellationRequested();
        progress?.Report("Attributing Windows services (SCM)...");
        result.ServiceScanPerformed = WindowsServiceManager.AttachAttribution(
            processMap,
            result.Warnings);

        if (probeLocked && processMap.Count == 0)
        {
            result.Warnings.Add(
                "A sharing violation was detected, but no matching process handle could be resolved. " +
                "The lock may be held by a protected kernel or system process.");
        }

        int inaccessible = processMap.Values.Count(p => !p.IsRunning);
        if (inaccessible > 0 && !ProcessInspector.IsAdministrator)
        {
            result.Warnings.Add(
                $"{inaccessible} process(es) could not be fully inspected. " +
                "Restart WhyCan'tIDelete as Administrator for complete visibility.");
        }

        if (!ProcessInspector.IsAdministrator && processMap.Values.Any(p => p.IsElevated))
        {
            result.Warnings.Add(
                "One or more locking processes run elevated. Some actions (kill, close handle) will require Administrator rights.");
        }

        result.Processes = processMap.Values
            .OrderByDescending(p => (int)p.Risk)
            .ThenBy(p => p.DisplayName, StringComparer.CurrentCultureIgnoreCase)
            .ThenBy(p => p.ProcessId)
            .ToList();

        result.Duration = stopwatch.Elapsed;
        progress?.Report(
            $"Scan complete: {result.Processes.Count} process(es), {files.Count} file(s) in {result.Duration.TotalSeconds:0.0}s.");

        return result;
    }

    private static string NormalizeInputPath(string path)
    {
        string trimmed = (path ?? string.Empty).Trim().Trim('"');

        if (trimmed.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            trimmed = trimmed.Substring(4);
        }

        try
        {
            string full = Path.GetFullPath(trimmed);
            if (full.Length > 3)
            {
                full = full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            }

            return full;
        }
        catch
        {
            return trimmed.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }
    }

    private static (bool Locked, int ErrorCode) ProbeTarget(string path)
    {
        uint flags = NativeMethods.FILE_FLAG_BACKUP_SEMANTICS | NativeMethods.FILE_FLAG_OPEN_REPARSE_POINT;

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
            {
                return (false, 0);
            }

            int error = Marshal.GetLastWin32Error();
            bool locked = error is NativeMethods.ERROR_SHARING_VIOLATION or NativeMethods.ERROR_LOCK_VIOLATION;
            return (locked, error);
        }
        catch (Exception ex)
        {
            return (false, ex.HResult & 0xFFFF);
        }
    }

    private static List<string> EnumerateTargetFiles(string fullPath, bool isDirectory, List<string> warnings)
    {
        var files = new List<string>();

        if (!isDirectory)
        {
            files.Add(fullPath);
            return files;
        }

        try
        {
            var options = new EnumerationOptions
            {
                RecurseSubdirectories = true,
                IgnoreInaccessible = true,
                ReturnSpecialDirectories = false,
                AttributesToSkip = 0
            };

            foreach (string file in Directory.EnumerateFiles(fullPath, "*", options))
            {
                files.Add(file);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            warnings.Add($"Directory enumeration was partially blocked: {ex.Message}");
        }

        return files;
    }

    // ------------------------------------------------------------------ Restart Manager

    private sealed class RmHit
    {
        public int ProcessId { get; init; }
        public string? AppName { get; set; }
        public string? ServiceName { get; set; }
    }

    private static Dictionary<int, RmHit> ScanWithRestartManager(
        IReadOnlyList<string> files,
        List<string> warnings,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        var hits = new Dictionary<int, RmHit>();

        if (files.Count == 0)
        {
            return hits;
        }

        for (int offset = 0; offset < files.Count; offset += RestartManagerBatchSize)
        {
            cancellationToken.ThrowIfCancellationRequested();

            string[] batch = files
                .Skip(offset)
                .Take(RestartManagerBatchSize)
                .ToArray();

            var sessionKey = new StringBuilder(NativeMethods.CCH_RM_SESSION_KEY + 1);

            int status = NativeMethods.RmStartSession(out uint sessionHandle, 0, sessionKey);
            if (status != 0)
            {
                warnings.Add(
                    "Restart Manager could not start a session: " + NativeMethods.FormatWin32Error(status));
                return hits;
            }

            try
            {
                status = NativeMethods.RmRegisterResources(
                    sessionHandle,
                    (uint)batch.Length,
                    batch,
                    0,
                    null,
                    0,
                    null);

                if (status != 0)
                {
                    warnings.Add(
                        "Restart Manager could not register resources: " + NativeMethods.FormatWin32Error(status));
                    continue;
                }

                uint needed = 0;
                uint count = 0;
                status = NativeMethods.RmGetList(
                    sessionHandle,
                    out needed,
                    ref count,
                    null,
                    out _);

                if (status == 0 && needed == 0)
                {
                    continue;
                }

                if (status != 0 && status != NativeMethods.ERROR_MORE_DATA)
                {
                    warnings.Add(
                        "Restart Manager could not list locking processes: " + NativeMethods.FormatWin32Error(status));
                    continue;
                }

                for (int attempt = 0; attempt < 4; attempt++)
                {
                    uint capacity = Math.Max(needed, 1);
                    var processInfos = new NativeMethods.RM_PROCESS_INFO[capacity];
                    count = capacity;

                    status = NativeMethods.RmGetList(
                        sessionHandle,
                        out needed,
                        ref count,
                        processInfos,
                        out _);

                    if (status == NativeMethods.ERROR_MORE_DATA)
                    {
                        continue;
                    }

                    if (status != 0)
                    {
                        warnings.Add(
                            "Restart Manager returned an error while collecting processes: " +
                            NativeMethods.FormatWin32Error(status));
                        break;
                    }

                    for (int index = 0; index < count && index < processInfos.Length; index++)
                    {
                        int processId = processInfos[index].Process.dwProcessId;
                        if (processId <= 0)
                        {
                            continue;
                        }

                        if (!hits.TryGetValue(processId, out RmHit? hit))
                        {
                            hit = new RmHit { ProcessId = processId };
                            hits[processId] = hit;
                        }

                        if (!string.IsNullOrWhiteSpace(processInfos[index].strAppName))
                        {
                            hit.AppName ??= processInfos[index].strAppName.Trim();
                        }

                        if (!string.IsNullOrWhiteSpace(processInfos[index].strServiceShortName))
                        {
                            hit.ServiceName ??= processInfos[index].strServiceShortName.Trim();
                        }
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

            int processed = Math.Min(offset + batch.Length, files.Count);
            progress?.Report($"Restart Manager: {processed}/{files.Count} file(s) checked...");
        }

        return hits;
    }

    // ------------------------------------------------------------------ NT kernel handles

    private static bool ScanWithNtHandles(
        string targetPath,
        bool isDirectory,
        Dictionary<int, LockedProcessInfo> processMap,
        List<string> warnings,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        string target = targetPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (target.Length == 2 && target[1] == ':')
        {
            target += Path.DirectorySeparatorChar;
        }

        Dictionary<string, string> volumeMap = BuildVolumeMap();
        ushort fileTypeIndex = ResolveFileObjectTypeIndex();

        if (fileTypeIndex == 0)
        {
            warnings.Add("NT kernel scan skipped: the File object type index could not be resolved on this system.");
            return false;
        }

        IntPtr buffer = IntPtr.Zero;
        int bufferLength = InitialHandleBufferSize;
        int status;
        int lastReturnLength = 0;
        bool success = false;

        for (int attempt = 0; attempt < 8; attempt++)
        {
            buffer = Marshal.AllocHGlobal(bufferLength);
            status = NativeMethods.NtQuerySystemInformation(
                NativeMethods.SystemExtendedHandleInformation,
                buffer,
                bufferLength,
                out int returnLength);

            if (status == NativeMethods.STATUS_INFO_LENGTH_MISMATCH)
            {
                Marshal.FreeHGlobal(buffer);
                buffer = IntPtr.Zero;
                lastReturnLength = returnLength;
                bufferLength = Math.Max(bufferLength * 2, returnLength + (256 * 1024));
                continue;
            }

            if (status < 0)
            {
                Marshal.FreeHGlobal(buffer);
                buffer = IntPtr.Zero;
                warnings.Add(
                    "NT kernel handle enumeration failed (NTSTATUS 0x" +
                    status.ToString("X8") + "). Run as Administrator for complete results.");
                return false;
            }

            success = true;
            break;
        }

        if (!success || buffer == IntPtr.Zero)
        {
            warnings.Add(
                "NT kernel handle enumeration could not allocate a large enough buffer." +
                (lastReturnLength > 0 ? $" Last reported size: {lastReturnLength:N0} bytes." : string.Empty));
            return false;
        }

        var openProcessHandles = new Dictionary<int, IntPtr>();
        var inaccessibleProcesses = new HashSet<int>();
        int currentProcessId = Environment.ProcessId;
        int entrySize = Marshal.SizeOf<NativeMethods.SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>();
        IntPtr currentProcessPseudoHandle = NativeMethods.GetCurrentProcess();

        try
        {
            long handleCount = Marshal.ReadIntPtr(buffer).ToInt64();
            if (handleCount <= 0)
            {
                return true;
            }

            IntPtr entriesStart = IntPtr.Add(buffer, IntPtr.Size * 2);
            long maxEntries = Math.Min(handleCount, 8_000_000);

            for (long index = 0; index < maxEntries; index++)
            {
                if ((index & 0xFFF) == 0)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    progress?.Report($"NT kernel: inspected {index:N0}/{maxEntries:N0} handles...");
                }

                var entry = Marshal.PtrToStructure<NativeMethods.SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>(
                    IntPtr.Add(entriesStart, checked((int)(index * entrySize))));

                if (entry.ObjectTypeIndex != fileTypeIndex)
                {
                    continue;
                }

                // Only zero-access entries are unusable. DeadlockProneAccessMasks is documented above and
                // deliberately bypassed after the File type-index verification.
                if (entry.GrantedAccess == 0)
                {
                    continue;
                }

                int processId = entry.UniqueProcessId.ToInt32();
                if (processId <= 0 || processId == currentProcessId || processId == 4)
                {
                    continue;
                }

                if (!openProcessHandles.TryGetValue(processId, out IntPtr sourceProcess))
                {
                    sourceProcess = NativeMethods.OpenProcess(NativeMethods.PROCESS_DUP_HANDLE, false, processId);
                    openProcessHandles[processId] = sourceProcess;

                    if (sourceProcess == IntPtr.Zero)
                    {
                        inaccessibleProcesses.Add(processId);
                    }
                }

                if (sourceProcess == IntPtr.Zero)
                {
                    continue;
                }

                if (!NativeMethods.DuplicateHandle(
                        sourceProcess,
                        entry.HandleValue,
                        currentProcessPseudoHandle,
                        out IntPtr duplicate,
                        0,
                        false,
                        NativeMethods.DUPLICATE_SAME_ACCESS))
                {
                    continue;
                }

                try
                {
                    string? objectName = QueryObjectNameWithTimeout(duplicate);
                    if (string.IsNullOrWhiteSpace(objectName))
                    {
                        continue;
                    }

                    string normalized = NormalizeObjectPath(objectName, volumeMap);
                    if (!IsPathMatch(normalized, target, isDirectory))
                    {
                        continue;
                    }

                    string processName = ProcessInspector.GetProcessNameSafe(processId);
                    LockedProcessInfo info = GetOrCreate(processMap, processId, processName);
                    info.NtHandleDetected = true;
                    info.LockedFiles.Add(normalized);
                    info.SourceHandles.Add(entry.HandleValue);
                    info.HandleDetails.Add(
                        $"0x{entry.HandleValue.ToInt64():X} · access 0x{entry.GrantedAccess:X8} · {normalized}");
                }
                finally
                {
                    NativeMethods.CloseHandle(duplicate);
                }
            }

            if (inaccessibleProcesses.Count > 0)
            {
                warnings.Add(
                    $"{inaccessibleProcesses.Count} process(es) refused PROCESS_DUP_HANDLE access; " +
                    "their file handles were not inspected.");
            }

            return true;
        }
        finally
        {
            foreach (IntPtr processHandle in openProcessHandles.Values)
            {
                if (processHandle != IntPtr.Zero)
                {
                    NativeMethods.CloseHandle(processHandle);
                }
            }

            Marshal.FreeHGlobal(buffer);
        }
    }

    private static LockedProcessInfo GetOrCreate(
        Dictionary<int, LockedProcessInfo> map,
        int processId,
        string? fallbackName)
    {
        if (!map.TryGetValue(processId, out LockedProcessInfo? info))
        {
            info = new LockedProcessInfo
            {
                ProcessId = processId,
                ProcessName = string.IsNullOrWhiteSpace(fallbackName) ? $"PID {processId}" : fallbackName!,
                DisplayName = string.IsNullOrWhiteSpace(fallbackName)
                    ? $"PID {processId}"
                    : ProcessInspector.GetFriendlyName(fallbackName!)
            };

            map[processId] = info;
        }

        return info;
    }

    private static ushort ResolveFileObjectTypeIndex()
    {
        string? probePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(probePath) || !File.Exists(probePath))
        {
            string candidate = Path.Combine(AppContext.BaseDirectory, "WhyCantIDelete.dll");
            probePath = File.Exists(candidate)
                ? candidate
                : Path.Combine(AppContext.BaseDirectory, "WhyCantIDelete.exe");
        }

        int currentProcessId = Environment.ProcessId;

        if (!File.Exists(probePath))
        {
            return 0;
        }

        using var probeHandle = NativeMethods.CreateFileW(
            probePath,
            NativeMethods.GENERIC_READ,
            NativeMethods.FILE_SHARE_READ | NativeMethods.FILE_SHARE_WRITE | NativeMethods.FILE_SHARE_DELETE,
            IntPtr.Zero,
            NativeMethods.OPEN_EXISTING,
            NativeMethods.FILE_ATTRIBUTE_NORMAL,
            IntPtr.Zero);

        if (probeHandle.IsInvalid)
        {
            return 0;
        }

        IntPtr probeValue = probeHandle.DangerousGetHandle();
        IntPtr buffer = IntPtr.Zero;
        int length = InitialHandleBufferSize;

        try
        {
            for (int attempt = 0; attempt < 6; attempt++)
            {
                buffer = Marshal.AllocHGlobal(length);
                int status = NativeMethods.NtQuerySystemInformation(
                    NativeMethods.SystemExtendedHandleInformation,
                    buffer,
                    length,
                    out int needed);

                if (status == NativeMethods.STATUS_INFO_LENGTH_MISMATCH)
                {
                    Marshal.FreeHGlobal(buffer);
                    buffer = IntPtr.Zero;
                    length = Math.Max(length * 2, needed + (256 * 1024));
                    continue;
                }

                if (status < 0)
                {
                    return 0;
                }

                long count = Marshal.ReadIntPtr(buffer).ToInt64();
                IntPtr entries = IntPtr.Add(buffer, IntPtr.Size * 2);
                int entrySize = Marshal.SizeOf<NativeMethods.SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>();

                for (long index = 0; index < Math.Min(count, 8_000_000); index++)
                {
                    var entry = Marshal.PtrToStructure<NativeMethods.SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>(
                        IntPtr.Add(entries, checked((int)(index * entrySize))));

                    if (entry.UniqueProcessId.ToInt32() == currentProcessId &&
                        entry.HandleValue == probeValue)
                    {
                        return entry.ObjectTypeIndex;
                    }
                }

                return 0;
            }

            return 0;
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }

    private static string? QueryObjectNameWithTimeout(IntPtr handle)
    {
        Task<string?> query = Task.Run(() => QueryObjectName(handle));

        try
        {
            if (!query.Wait(HandleQueryTimeoutMs))
            {
                // The named-pipe / driver deadlock guard: abandon the query and continue.
                return null;
            }

            return query.Result;
        }
        catch
        {
            return null;
        }
    }

    private static string? QueryObjectName(IntPtr handle)
    {
        int size = 2048;
        IntPtr buffer = Marshal.AllocHGlobal(size);

        try
        {
            int status = NativeMethods.NtQueryObject(
                handle,
                NativeMethods.ObjectNameInformation,
                buffer,
                size,
                out int needed);

            if (status == NativeMethods.STATUS_INFO_LENGTH_MISMATCH ||
                status == NativeMethods.STATUS_BUFFER_OVERFLOW ||
                status == NativeMethods.STATUS_BUFFER_TOO_SMALL)
            {
                Marshal.FreeHGlobal(buffer);
                size = Math.Max(size * 2, needed + 256);
                buffer = Marshal.AllocHGlobal(size);

                status = NativeMethods.NtQueryObject(
                    handle,
                    NativeMethods.ObjectNameInformation,
                    buffer,
                    size,
                    out _);
            }

            if (status < 0)
            {
                return null;
            }

            var unicode = Marshal.PtrToStructure<NativeMethods.UNICODE_STRING>(buffer);
            if (unicode.Buffer == IntPtr.Zero || unicode.Length == 0 || (unicode.Length & 1) != 0)
            {
                return null;
            }

            string? name = Marshal.PtrToStringUni(unicode.Buffer, unicode.Length / 2);
            return string.IsNullOrWhiteSpace(name) ? null : name;
        }
        catch
        {
            return null;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static Dictionary<string, string> BuildVolumeMap()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            foreach (DriveInfo drive in DriveInfo.GetDrives())
            {
                try
                {
                    string letter = drive.Name.TrimEnd(Path.DirectorySeparatorChar);
                    if (letter.Length != 2 || letter[1] != ':')
                    {
                        continue;
                    }

                    var target = new StringBuilder(1024);
                    uint result = NativeMethods.QueryDosDeviceW(letter, target, (uint)target.Capacity);
                    if (result == 0)
                    {
                        continue;
                    }

                    string device = target.ToString();
                    int terminator = device.IndexOf('\0');
                    if (terminator >= 0)
                    {
                        device = device.Substring(0, terminator);
                    }

                    if (!string.IsNullOrWhiteSpace(device) && !map.ContainsKey(device))
                    {
                        map[device] = letter;
                    }
                }
                catch
                {
                    // A disconnected or inaccessible drive is simply skipped.
                }
            }
        }
        catch
        {
            // Drive enumeration can fail on heavily restricted systems; path matching then falls back.
        }

        return map;
    }

    private static string NormalizeObjectPath(string rawPath, Dictionary<string, string> volumeMap)
    {
        string path = rawPath.Replace('/', '\\');

        if (path.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            path = path.Substring(4);
        }

        if (path.Length >= 2 && char.IsLetter(path[0]) && path[1] == ':')
        {
            return path;
        }

        foreach (KeyValuePair<string, string> pair in volumeMap)
        {
            if (path.StartsWith(pair.Key, StringComparison.OrdinalIgnoreCase))
            {
                string remainder = path.Substring(pair.Key.Length);
                return pair.Value + remainder;
            }
        }

        return path;
    }

    private static bool IsPathMatch(string objectPath, string target, bool isDirectory)
    {
        if (string.Equals(objectPath, target, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!isDirectory)
        {
            return false;
        }

        string prefix = target.EndsWith(Path.DirectorySeparatorChar)
            ? target
            : target + Path.DirectorySeparatorChar;

        return objectPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }
}

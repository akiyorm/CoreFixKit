using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using WhyCantIDelete.Interop;
using WhyCantIDelete.Models;

namespace WhyCantIDelete.Services;

/// <summary>
/// Phase 2 deep process inspection:
///  * loaded module / DLL / EXE mappings via Toolhelp32 (x64 and WOW64),
///  * Current Working Directory via the PEB (native 64-bit and WOW64 layouts).
/// All cross-process reads are defensive: a process exiting or mutating its PEB simply
/// produces no result instead of an unhandled exception.
/// </summary>
public static class AdvancedLockScanner
{
    private const int ModuleSnapshotRetryCount = 3;
    private const int ModuleSnapshotRetryDelayMs = 5;
    private const int MaximumModulesPerProcess = 8192;

    public static bool ScanLoadedModules(
        string targetPath,
        bool isDirectory,
        Dictionary<int, LockedProcessInfo> processMap,
        List<string> warnings,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        string target = NormalizePath(targetPath);
        int inspected = 0;
        int inaccessible = 0;
        int matches = 0;
        Process[] processes;

        try
        {
            processes = Process.GetProcesses();
        }
        catch (Exception ex)
        {
            warnings.Add("Loaded module scan could not enumerate processes: " + ex.Message);
            return false;
        }

        foreach (Process process in processes)
        {
            using (process)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (process.Id <= 4 || process.Id == Environment.ProcessId)
                {
                    continue;
                }

                inspected++;
                IntPtr snapshot = CreateModuleSnapshot(process.Id, out int snapshotError);

                if (snapshot == IntPtr.Zero)
                {
                    if (snapshotError == NativeMethods.ERROR_ACCESS_DENIED)
                    {
                        inaccessible++;
                    }

                    continue;
                }

                var modulePaths = new List<string>();

                try
                {
                    var entry = new NativeMethods.MODULEENTRY32W
                    {
                        dwSize = (uint)Marshal.SizeOf<NativeMethods.MODULEENTRY32W>(),
                        szModule = string.Empty,
                        szExePath = string.Empty
                    };

                    if (NativeMethods.Module32FirstW(snapshot, ref entry))
                    {
                        int moduleCount = 0;

                        do
                        {
                            moduleCount++;
                            if (moduleCount > MaximumModulesPerProcess)
                            {
                                break;
                            }

                            string modulePath = NormalizePath(entry.szExePath);
                            if (string.IsNullOrWhiteSpace(modulePath))
                            {
                                continue;
                            }

                            if (IsPathMatch(modulePath, target, isDirectory))
                            {
                                modulePaths.Add(modulePath);
                            }
                        }
                        while (NativeMethods.Module32NextW(snapshot, ref entry));
                    }
                }
                catch
                {
                    // Loader lock / process exit while enumerating: keep the previous matches.
                }
                finally
                {
                    NativeMethods.CloseHandle(snapshot);
                }

                if (modulePaths.Count == 0)
                {
                    continue;
                }

                string processName = ProcessInspector.GetProcessNameSafe(process.Id);
                LockedProcessInfo info = GetOrCreate(processMap, process.Id, processName);
                info.LoadedModuleDetected = true;

                foreach (string modulePath in modulePaths)
                {
                    if (!info.LoadedModules.Contains(modulePath, StringComparer.OrdinalIgnoreCase))
                    {
                        info.LoadedModules.Add(modulePath);
                        info.LockedFiles.Add(modulePath);
                        matches++;
                    }
                }
            }

            if ((inspected & 0xF) == 0)
            {
                progress?.Report($"Loaded modules: inspected {inspected} process(es)...");
            }
        }

        if (inaccessible > 0)
        {
            warnings.Add(
                $"{inaccessible} process(es) refused Toolhelp module access; " +
                "their loaded DLL/EXE mappings could not be inspected.");
        }

        progress?.Report(
            $"Loaded modules: {inspected} process(es) inspected, {matches} matching module path(s).");

        return true;
    }

    public static bool ScanWorkingDirectories(
        string targetDirectory,
        Dictionary<int, LockedProcessInfo> processMap,
        List<string> warnings,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        string target = NormalizeDirectoryPath(targetDirectory);
        if (string.IsNullOrWhiteSpace(target))
        {
            return false;
        }

        int inspected = 0;
        int inaccessible = 0;
        int matches = 0;
        Process[] processes;

        try
        {
            processes = Process.GetProcesses();
        }
        catch (Exception ex)
        {
            warnings.Add("Working-directory scan could not enumerate processes: " + ex.Message);
            return false;
        }

        foreach (Process process in processes)
        {
            using (process)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (process.Id <= 4 || process.Id == Environment.ProcessId)
                {
                    continue;
                }

                inspected++;

                if (!TryGetWorkingDirectory(process.Id, out string workingDirectory, out bool accessDenied))
                {
                    if (accessDenied)
                    {
                        inaccessible++;
                    }

                    continue;
                }

                if (!IsSameOrSubdirectory(workingDirectory, target))
                {
                    continue;
                }

                string processName = ProcessInspector.GetProcessNameSafe(process.Id);
                LockedProcessInfo info = GetOrCreate(processMap, process.Id, processName);
                info.CwdDetected = true;

                if (!info.WorkingDirectories.Contains(workingDirectory, StringComparer.OrdinalIgnoreCase))
                {
                    info.WorkingDirectories.Add(workingDirectory);
                    info.LockedFiles.Add(workingDirectory);
                    matches++;
                }
            }

            if ((inspected & 0xF) == 0)
            {
                progress?.Report($"Working directories: inspected {inspected} process(es)...");
            }
        }

        if (inaccessible > 0)
        {
            warnings.Add(
                $"{inaccessible} process(es) refused PROCESS_QUERY_INFORMATION | PROCESS_VM_READ access; " +
                "their Current Working Directory could not be read from the PEB.");
        }

        progress?.Report(
            $"Working directories: {inspected} process(es) inspected, {matches} match(es) inside the target folder.");

        return true;
    }

    public static bool TryGetWorkingDirectory(int processId, out string workingDirectory, out bool accessDenied)
    {
        workingDirectory = string.Empty;
        accessDenied = false;

        IntPtr process = NativeMethods.OpenProcess(
            NativeMethods.PROCESS_QUERY_INFORMATION_AND_VM_READ,
            false,
            processId);

        if (process == IntPtr.Zero)
        {
            accessDenied = Marshal.GetLastWin32Error() == NativeMethods.ERROR_ACCESS_DENIED;
            return false;
        }

        try
        {
            if (TryGetWow64WorkingDirectory(process, out workingDirectory))
            {
                return true;
            }

            return TryGetNativeWorkingDirectory(process, out workingDirectory);
        }
        catch
        {
            workingDirectory = string.Empty;
            return false;
        }
        finally
        {
            NativeMethods.CloseHandle(process);
        }
    }

    private static bool TryGetNativeWorkingDirectory(IntPtr process, out string workingDirectory)
    {
        workingDirectory = string.Empty;
        int size = Marshal.SizeOf<NativeMethods.PROCESS_BASIC_INFORMATION>();
        IntPtr buffer = IntPtr.Zero;

        try
        {
            buffer = Marshal.AllocHGlobal(size);

            int status = NativeMethods.NtQueryInformationProcess(
                process,
                NativeMethods.ProcessBasicInformation,
                buffer,
                size,
                out _);

            if (status < 0)
            {
                return false;
            }

            var basic = Marshal.PtrToStructure<NativeMethods.PROCESS_BASIC_INFORMATION>(buffer);
            if (basic.PebBaseAddress == IntPtr.Zero)
            {
                return false;
            }

            // PEB->ProcessParameters at +0x20 (x64).
            if (!ReadPointer(process, IntPtr.Add(basic.PebBaseAddress, 0x20), out IntPtr processParameters) ||
                processParameters == IntPtr.Zero)
            {
                return false;
            }

            // RTL_USER_PROCESS_PARAMETERS->CurrentDirectory.DosPath at +0x38.
            if (!ReadUInt16(process, IntPtr.Add(processParameters, 0x38), out ushort length) ||
                !ReadPointer(process, IntPtr.Add(processParameters, 0x40), out IntPtr stringBuffer))
            {
                return false;
            }

            return TryReadUnicodeString(process, length, stringBuffer, out workingDirectory);
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }

    private static bool TryGetWow64WorkingDirectory(IntPtr process, out string workingDirectory)
    {
        workingDirectory = string.Empty;
        IntPtr buffer = IntPtr.Zero;

        try
        {
            buffer = Marshal.AllocHGlobal(IntPtr.Size);
            Marshal.WriteIntPtr(buffer, IntPtr.Zero);

            int status = NativeMethods.NtQueryInformationProcess(
                process,
                NativeMethods.ProcessWow64Information,
                buffer,
                IntPtr.Size,
                out _);

            if (status < 0)
            {
                return false;
            }

            IntPtr wow64Peb = Marshal.ReadIntPtr(buffer);
            if (wow64Peb == IntPtr.Zero)
            {
                return false;
            }

            // WOW64 PEB->ProcessParameters at +0x10 (32-bit pointer).
            if (!ReadUInt32(process, IntPtr.Add(wow64Peb, 0x10), out uint parameters32) ||
                parameters32 == 0)
            {
                return false;
            }

            var parametersAddress = new IntPtr(parameters32);

            // 32-bit RTL_USER_PROCESS_PARAMETERS->CurrentDirectory.DosPath at +0x24.
            if (!ReadUInt16(process, IntPtr.Add(parametersAddress, 0x24), out ushort length) ||
                !ReadUInt32(process, IntPtr.Add(parametersAddress, 0x28), out uint buffer32) ||
                buffer32 == 0)
            {
                return false;
            }

            return TryReadUnicodeString(process, length, new IntPtr(buffer32), out workingDirectory);
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }

    private static bool TryReadUnicodeString(
        IntPtr process,
        ushort length,
        IntPtr buffer,
        out string value)
    {
        value = string.Empty;

        // Defensive validation before any cross-process read.
        if (length == 0 || (length & 1) != 0 || length > 65534 || buffer == IntPtr.Zero)
        {
            return false;
        }

        byte[] bytes = new byte[length];

        if (!NativeMethods.ReadProcessMemory(
                process,
                buffer,
                bytes,
                (IntPtr)bytes.Length,
                out IntPtr bytesRead))
        {
            return false;
        }

        int count = (int)bytesRead;
        if (count <= 0)
        {
            return false;
        }

        count = Math.Min(count, bytes.Length);
        string raw = Encoding.Unicode.GetString(bytes, 0, count);
        int terminator = raw.IndexOf('\0');
        if (terminator >= 0)
        {
            raw = raw.Substring(0, terminator);
        }

        string normalized = NormalizeDirectoryPath(raw);
        if (string.IsNullOrWhiteSpace(normalized))
        {
            return false;
        }

        value = normalized;
        return true;
    }

    private static bool ReadPointer(IntPtr process, IntPtr address, out IntPtr value)
    {
        value = IntPtr.Zero;
        byte[] buffer = new byte[IntPtr.Size];

        if (!NativeMethods.ReadProcessMemory(process, address, buffer, (IntPtr)buffer.Length, out IntPtr read) ||
            (int)read != buffer.Length)
        {
            return false;
        }

        value = IntPtr.Size == 8
            ? new IntPtr(BitConverter.ToInt64(buffer, 0))
            : new IntPtr(BitConverter.ToInt32(buffer, 0));

        return true;
    }

    private static bool ReadUInt32(IntPtr process, IntPtr address, out uint value)
    {
        value = 0;
        byte[] buffer = new byte[4];

        if (!NativeMethods.ReadProcessMemory(process, address, buffer, (IntPtr)buffer.Length, out IntPtr read) ||
            (int)read != buffer.Length)
        {
            return false;
        }

        value = BitConverter.ToUInt32(buffer, 0);
        return true;
    }

    private static bool ReadUInt16(IntPtr process, IntPtr address, out ushort value)
    {
        value = 0;
        byte[] buffer = new byte[2];

        if (!NativeMethods.ReadProcessMemory(process, address, buffer, (IntPtr)buffer.Length, out IntPtr read) ||
            (int)read != buffer.Length)
        {
            return false;
        }

        value = BitConverter.ToUInt16(buffer, 0);
        return true;
    }

    private static IntPtr CreateModuleSnapshot(int processId, out int error)
    {
        error = 0;

        for (int attempt = 0; attempt < ModuleSnapshotRetryCount; attempt++)
        {
            IntPtr snapshot = NativeMethods.CreateToolhelp32Snapshot(
                NativeMethods.TH32CS_SNAPMODULE | NativeMethods.TH32CS_SNAPMODULE32,
                (uint)processId);

            if (snapshot != new IntPtr(-1))
            {
                return snapshot;
            }

            error = Marshal.GetLastWin32Error();
            if (error == 0)
            {
                error = NativeMethods.ERROR_PARTIAL_COPY;
            }

            if (error != NativeMethods.ERROR_PARTIAL_COPY)
            {
                return IntPtr.Zero;
            }

            // The target is still initializing its loader lock: retry briefly.
            Thread.Sleep(ModuleSnapshotRetryDelayMs);
        }

        return IntPtr.Zero;
    }

    private static LockedProcessInfo GetOrCreate(
        Dictionary<int, LockedProcessInfo> map,
        int processId,
        string? fallbackName)
    {
        if (!map.TryGetValue(processId, out LockedProcessInfo? info))
        {
            string name = string.IsNullOrWhiteSpace(fallbackName) ? $"PID {processId}" : fallbackName!;
            info = new LockedProcessInfo
            {
                ProcessId = processId,
                ProcessName = name,
                DisplayName = ProcessInspector.GetFriendlyName(name)
            };

            map[processId] = info;
        }

        return info;
    }

    private static string NormalizePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        string value = NativeMethods.StripLongPathPrefix(path.Trim());
        return value.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    }

    private static string NormalizeDirectoryPath(string? path)
    {
        string value = NormalizePath(path);
        if (string.IsNullOrWhiteSpace(value))
        {
            return string.Empty;
        }

        if (value.Length == 2 && value[1] == ':')
        {
            return value + Path.DirectorySeparatorChar;
        }

        if (value.Length == 3 && value[1] == ':' && value[2] == Path.DirectorySeparatorChar)
        {
            return value;
        }

        return value;
    }

    private static bool IsPathMatch(string candidate, string target, bool isDirectory)
    {
        if (string.IsNullOrWhiteSpace(candidate) || string.IsNullOrWhiteSpace(target))
        {
            return false;
        }

        if (string.Equals(candidate, target, StringComparison.OrdinalIgnoreCase))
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

        return candidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsSameOrSubdirectory(string candidate, string target)
    {
        if (string.IsNullOrWhiteSpace(candidate) || string.IsNullOrWhiteSpace(target))
        {
            return false;
        }

        if (string.Equals(candidate, target, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string prefix = target.EndsWith(Path.DirectorySeparatorChar)
            ? target
            : target + Path.DirectorySeparatorChar;

        return candidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }
}

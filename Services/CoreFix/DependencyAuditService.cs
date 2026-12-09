using System.IO;
using Microsoft.Win32;
using WhyCantIDelete.Models;
using WhyCantIDelete.Models.CoreFix;

namespace WhyCantIDelete.Services.CoreFix;

/// <summary>
/// Deterministic dependency audit service implementing the Windows DLL Search Order,
/// KnownDLLs resolution, 0xc000007b architecture mismatch detection, and recursive
/// traversal of local application DLLs.
/// </summary>
public sealed class DependencyAuditService
{
    private static readonly Lazy<HashSet<string>> KnownDllsCache = new(LoadKnownDlls);

    public static HashSet<string> KnownDlls => KnownDllsCache.Value;

    private static HashSet<string> LoadKnownDlls()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // ntdll.dll is mapped by the kernel into every process before KnownDLLs is
        // consulted, so it must always be treated as a system DLL.
        set.Add("ntdll.dll");

        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs");

            if (key is not null)
            {
                foreach (string valName in key.GetValueNames())
                {
                    // DllDirectory / DllDirectory32 hold directory paths, not DLL names.
                    if (valName.Equals("DllDirectory", StringComparison.OrdinalIgnoreCase) ||
                        valName.Equals("DllDirectory32", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    if (key.GetValue(valName) is string dllName && !string.IsNullOrWhiteSpace(dllName))
                    {
                        set.Add(Path.GetFileName(dllName).Trim());
                    }
                }
            }
        }
        catch
        {
            // Fallback default KnownDLLs if registry reading fails
            string[] defaults = new[]
            {
                "kernel32.dll", "kernelbase.dll", "user32.dll", "gdi32.dll", "gdiplus.dll",
                "advapi32.dll", "ole32.dll", "oleaut32.dll", "shell32.dll", "shlwapi.dll",
                "shcore.dll", "combase.dll", "rpcrt4.dll", "sechost.dll", "ws2_32.dll",
                "msvcrt.dll", "imm32.dll", "msctf.dll", "comdlg32.dll", "psapi.dll",
                "ntdll.dll"
            };
            foreach (string d in defaults) set.Add(d);
        }
        return set;
    }

    /// <summary>
    /// Virtual API Set contracts (api-ms-*, ext-ms-*) are resolved by the OS schema,
    /// not by a file on disk, so a missing file is never a real defect.
    /// </summary>
    private static bool IsVirtualApiSet(string dllName)
        => dllName.StartsWith("api-ms-", StringComparison.OrdinalIgnoreCase) ||
           dllName.StartsWith("ext-ms-", StringComparison.OrdinalIgnoreCase);

    public DependencyAuditResult Audit(string inputPath, string? explicitExe = null)
    {
        var start = DateTime.UtcNow;
        var result = new DependencyAuditResult
        {
            InputPath = inputPath
        };

        if (string.IsNullOrWhiteSpace(inputPath))
        {
            result.Error = "Input path is empty.";
            return result;
        }

        string fullPath = Path.GetFullPath(inputPath);
        bool isDir = Directory.Exists(fullPath);
        result.InputIsDirectory = isDir;

        string targetExe;

        if (isDir)
        {
            var candidates = DiscoverExecutables(fullPath);
            foreach (var c in candidates)
            {
                result.ExecutableCandidates.Add(c);
            }

            if (candidates.Count == 0)
            {
                result.Error = "No executable (.exe) files found in directory: " + fullPath;
                return result;
            }

            if (!string.IsNullOrWhiteSpace(explicitExe) && File.Exists(explicitExe))
            {
                targetExe = explicitExe;
            }
            else
            {
                targetExe = candidates[0].FullPath;
            }
        }
        else if (File.Exists(fullPath))
        {
            targetExe = fullPath;
            result.ExecutableCandidates.Add(new ExecutableCandidate
            {
                FullPath = fullPath,
                SizeBytes = new FileInfo(fullPath).Length
            });
        }
        else
        {
            result.Error = "Path does not exist: " + fullPath;
            return result;
        }

        result.TargetExecutable = targetExe;

        // Parse target PE
        PeImageInfo rootPe = PeBinaryParser.Parse(targetExe);
        result.TargetImage = rootPe;

        if (!rootPe.IsValid)
        {
            result.Error = "Target is not a valid PE binary: " + rootPe.Error;
            return result;
        }

        PeArchitecture targetArch = rootPe.Architecture;
        string appDir = Path.GetDirectoryName(targetExe) ?? string.Empty;

        // System directories
        string sysDir = targetArch == PeArchitecture.X64
            ? Environment.SystemDirectory
            : Environment.GetFolderPath(Environment.SpecialFolder.SystemX86);

        if (string.IsNullOrWhiteSpace(sysDir) || !Directory.Exists(sysDir))
        {
            sysDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SysWOW64");
        }

        bool appDirIsSystem = string.Equals(
                Path.GetFullPath(appDir).TrimEnd(Path.DirectorySeparatorChar),
                Path.GetFullPath(sysDir).TrimEnd(Path.DirectorySeparatorChar),
                StringComparison.OrdinalIgnoreCase) ||
            string.Equals(
                Path.GetFullPath(appDir).TrimEnd(Path.DirectorySeparatorChar),
                Path.GetFullPath(Environment.SystemDirectory).TrimEnd(Path.DirectorySeparatorChar),
                StringComparison.OrdinalIgnoreCase) ||
            string.Equals(
                Path.GetFullPath(appDir).TrimEnd(Path.DirectorySeparatorChar),
                Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.SystemX86)).TrimEnd(Path.DirectorySeparatorChar),
                StringComparison.OrdinalIgnoreCase);

        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string[] pathDirs = (Environment.GetEnvironmentVariable("PATH") ?? "")
            .Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Where(Directory.Exists)
            .ToArray();

        // Check ucrtbase in target arch system dir
        bool ucrtbaseExists = File.Exists(Path.Combine(sysDir, "ucrtbase.dll"));

        // Walk dependencies recursively with cycle detection. Each queue entry remembers whether
        // its parent chain was reachable only through delay-load edges, so every discovery below
        // it can be labelled correctly.
        var findingsMap = new Dictionary<string, DependencyFinding>(StringComparer.OrdinalIgnoreCase);
        var visitedDllFiles = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        var queue = new Queue<(string DllOrExePath, PeImageInfo PeInfo, bool IsDelayOnly)>();

        queue.Enqueue((targetExe, rootPe, false));

        while (queue.Count > 0)
        {
            var (currentFilePath, currentPe, currentIsDelayOnly) = queue.Dequeue();
            string currentFileName = Path.GetFileName(currentFilePath);

            foreach ((string importMod, bool edgeIsDelayLoad) in EnumerateImports(currentPe, currentIsDelayOnly))
            {
                string dllName = importMod.Trim();
                if (string.IsNullOrWhiteSpace(dllName)) continue;

                if (!findingsMap.TryGetValue(dllName, out DependencyFinding? finding))
                {
                    finding = new DependencyFinding
                    {
                        DllName = dllName,
                        ExpectedArchitecture = targetArch,
                        IsDelayLoad = edgeIsDelayLoad
                    };
                    findingsMap[dllName] = finding;
                }
                else if (!edgeIsDelayLoad)
                {
                    // An eager import always wins: a missing eager import stops the process
                    // before main(), while the same DLL reached through a delay-load edge
                    // only fails on demand.
                    finding.IsDelayLoad = false;
                }

                finding.RequiredBy.Add(currentFileName);

                // If already resolved, continue
                if (finding.Status != DependencyStatus.Missing && finding.ResolvedPath != null)
                {
                    continue;
                }

                // Handle Virtual API Sets
                if (IsVirtualApiSet(dllName))
                {
                    result.ApiSetCount++;
                    if (dllName.StartsWith("api-ms-win-crt-", StringComparison.OrdinalIgnoreCase))
                    {
                        if (ucrtbaseExists)
                        {
                            finding.Status = DependencyStatus.ApiSetUcrt;
                            finding.ResolvedPath = Path.Combine(sysDir, "ucrtbase.dll");
                        }
                        else
                        {
                            finding.Status = DependencyStatus.Missing;
                            finding.Runtime = RuntimeKnowledgeBase.Resolve(dllName, targetArch);
                            finding.Guidance = "Universal C Runtime (UCRT) / Visual C++ 2015–2022 is missing.";
                        }
                    }
                    else
                    {
                        finding.Status = DependencyStatus.ApiSetOs;
                        finding.ResolvedPath = "Windows Virtual API Set (resolved by OS kernel)";
                    }
                    continue;
                }

                // Resolution Logic:
                // 1. KnownDLLs: resolve directly against target system folder
                if (KnownDlls.Contains(dllName))
                {
                    string sysPath = Path.Combine(sysDir, dllName);
                    if (File.Exists(sysPath))
                    {
                        finding.Status = DependencyStatus.OkSystem;
                        finding.ResolvedPath = sysPath;
                        continue;
                    }
                }

                // 2. Step 1: Executable's own directory
                string localPath = Path.Combine(appDir, dllName);
                if (!appDirIsSystem && File.Exists(localPath))
                {
                    AuditFoundDll(finding, localPath, targetArch, isLocal: true);
                    if (finding.Status == DependencyStatus.OkLocal &&
                        ShouldTraverseLocalDll(visitedDllFiles, localPath, edgeIsDelayLoad))
                    {
                        // Recursively audit valid local DLL dependencies with the same
                        // eager/delay-load propagation rule.
                        PeImageInfo localPe = PeBinaryParser.Parse(localPath);
                        if (localPe.IsValid)
                        {
                            result.LocalDependencyCount++;
                            queue.Enqueue((localPath, localPe, edgeIsDelayLoad));
                        }
                    }
                    continue;
                }

                // 3. Step 2: Architecture-matched Windows System directory
                string matchedSysPath = Path.Combine(sysDir, dllName);
                if (File.Exists(matchedSysPath))
                {
                    AuditFoundDll(finding, matchedSysPath, targetArch, isLocal: false);
                    continue;
                }

                // 4. Step 3: Windows root directory
                string rootWinPath = Path.Combine(winDir, dllName);
                if (File.Exists(rootWinPath))
                {
                    AuditFoundDll(finding, rootWinPath, targetArch, isLocal: false);
                    continue;
                }

                // 5. Step 4: System PATH directories
                string? inPathFound = null;
                foreach (string p in pathDirs)
                {
                    string candidate = Path.Combine(p, dllName);
                    if (File.Exists(candidate))
                    {
                        inPathFound = candidate;
                        break;
                    }
                }

                if (inPathFound != null)
                {
                    AuditFoundDll(finding, inPathFound, targetArch, isLocal: false);
                    continue;
                }

                // Not found anywhere -> Missing!
                finding.Status = DependencyStatus.Missing;
                finding.Runtime = RuntimeKnowledgeBase.Resolve(dllName, targetArch);
            }
        }

        result.ImportCount = findingsMap.Count;
        foreach (var finding in findingsMap.Values)
        {
            // Keep remediation knowledge attached even when Windows already
            // resolves a legacy runtime from the machine. This lets the UI
            // explain the owning package without falsely calling an installed
            // system DLL missing.
            finding.Runtime ??= RuntimeKnowledgeBase.Resolve(finding.DllName, targetArch);
            result.Findings.Add(finding);
        }

        result.DelayLoadCount = result.Findings.Count(finding => finding.IsDelayLoad);

        // Run installed runtimes inventory
        try
        {
            result.InstalledRuntimes.AddRange(InstalledRuntimeScanner.Scan());
        }
        catch
        {
            // Best effort
        }

        result.Duration = DateTime.UtcNow - start;
        result.Success = true;
        return result;
    }

    /// <summary>
    /// Enumerates every import edge of one module together with its eager/delay classification.
    /// Standard imports inherit the parent's delay-only state, while Data Directory #13 entries
    /// are always delay-loaded.
    /// </summary>
    private static IEnumerable<(string Module, bool IsDelayLoad)> EnumerateImports(
        PeImageInfo pe,
        bool parentIsDelayOnly)
    {
        foreach (string module in pe.ImportModules)
        {
            yield return (module, parentIsDelayOnly);
        }

        foreach (string module in pe.DelayLoadModules)
        {
            yield return (module, true);
        }
    }

    /// <summary>
    /// Local DLL traversal guard. A delay-only visit is upgraded once when the same file is
    /// later reached through an eager edge, so its own imports are not mislabelled.
    /// </summary>
    private static bool ShouldTraverseLocalDll(
        Dictionary<string, bool> visited,
        string localPath,
        bool edgeIsDelayLoad)
    {
        if (!visited.TryGetValue(localPath, out bool alreadyEager))
        {
            visited[localPath] = !edgeIsDelayLoad;
            return true;
        }

        if (!alreadyEager && !edgeIsDelayLoad)
        {
            visited[localPath] = true;
            return true;
        }

        return false;
    }

    private static void AuditFoundDll(
        DependencyFinding finding,
        string dllPath,
        PeArchitecture expectedArch,
        bool isLocal)
    {
        finding.ResolvedPath = dllPath;
        finding.IsLocalFile = isLocal;

        var fi = new FileInfo(dllPath);
        if (fi.Length == 0)
        {
            finding.Status = DependencyStatus.CorruptedImage;
            finding.Guidance = "Zero-byte file on disk.";
            return;
        }

        PeArchitecture foundArch = PeBinaryParser.ReadArchitecture(dllPath);
        finding.FoundArchitecture = foundArch;

        if (foundArch == PeArchitecture.Unknown)
        {
            finding.Status = DependencyStatus.CorruptedImage;
            finding.Guidance = "Invalid PE image header.";
            return;
        }

        if (foundArch != expectedArch)
        {
            finding.Status = DependencyStatus.ArchitectureMismatch;
            finding.Guidance = $"Expected {expectedArch} but found {foundArch}. Causes 0xc000007b.";
            return;
        }

        finding.Status = isLocal ? DependencyStatus.OkLocal : DependencyStatus.OkSystem;
    }

    public static List<ExecutableCandidate> DiscoverExecutables(string folder)
    {
        var list = new List<ExecutableCandidate>();
        try
        {
            var files = Directory.EnumerateFiles(folder, "*.exe", SearchOption.TopDirectoryOnly);
            foreach (string file in files)
            {
                string name = Path.GetFileName(file);
                // Exclude helper/installer/crash handler binaries from primary ranking
                if (IsHelperExecutable(name)) continue;

                var fi = new FileInfo(file);
                list.Add(new ExecutableCandidate
                {
                    FullPath = file,
                    SizeBytes = fi.Length
                });
            }

            // If everything was excluded, include all .exe files
            if (list.Count == 0)
            {
                foreach (string file in Directory.EnumerateFiles(folder, "*.exe", SearchOption.TopDirectoryOnly))
                {
                    var fi = new FileInfo(file);
                    list.Add(new ExecutableCandidate
                    {
                        FullPath = file,
                        SizeBytes = fi.Length
                    });
                }
            }

            // Rank by size descending so main executable is first
            list.Sort((a, b) => b.SizeBytes.CompareTo(a.SizeBytes));
        }
        catch
        {
            // Best effort
        }
        return list;
    }

    private static bool IsHelperExecutable(string name)
    {
        string n = name.ToLowerInvariant();
        return n.StartsWith("unitycrashhandler") ||
               n.StartsWith("ue4prereq") ||
               n.StartsWith("ueprereq") ||
               n.StartsWith("unins") ||
               n.StartsWith("setup") ||
               n.StartsWith("install") ||
               n.StartsWith("crashreport") ||
               n.StartsWith("vcredist") ||
               n.StartsWith("dxsetup");
    }

    /// <summary>
    /// Safely moves a bad local DLL into &lt;AppDir&gt;\.corefix_quarantine\
    /// </summary>
    public static OperationOutcome QuarantineBadDll(string dllPath)
    {
        try
        {
            if (!File.Exists(dllPath))
            {
                return OperationOutcome.Fail("File does not exist: " + dllPath);
            }

            string? dir = Path.GetDirectoryName(dllPath);
            if (string.IsNullOrWhiteSpace(dir))
            {
                return OperationOutcome.Fail("Invalid directory for file: " + dllPath);
            }

            string quarantineDir = Path.Combine(dir, ".corefix_quarantine");
            Directory.CreateDirectory(quarantineDir);

            string fileName = Path.GetFileName(dllPath);
            string timestamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");
            string destPath = Path.Combine(quarantineDir, $"{fileName}.{timestamp}.bak");

            File.Move(dllPath, destPath);

            return OperationOutcome.Ok(
                $"Quarantined {fileName} into .corefix_quarantine folder.",
                affectedCount: 1);
        }
        catch (Exception ex)
        {
            return OperationOutcome.Fail("Quarantine failed: " + ex.Message);
        }
    }
}

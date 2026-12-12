using System.Diagnostics;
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

    /// <param name="includeRuntimeInventory">
    /// The installed-runtime inventory is a machine-wide registry/disk scan. A library audit
    /// covers many applications in one pass, so it skips the per-audit inventory and reads it once.
    /// </param>
    public DependencyAuditResult Audit(
        string inputPath,
        string? explicitExe = null,
        bool includeRuntimeInventory = true,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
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

        var nativeArch = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture switch
        {
            System.Runtime.InteropServices.Architecture.X64 => PeArchitecture.X64,
            System.Runtime.InteropServices.Architecture.X86 => PeArchitecture.X86,
            System.Runtime.InteropServices.Architecture.Arm64 => PeArchitecture.Arm64,
            _ => PeArchitecture.Unknown
        };
        if (targetArch == PeArchitecture.Unknown ||
            (targetArch != nativeArch && targetArch != PeArchitecture.X86))
        {
            result.Error = "Static system DLL resolution for this target architecture is unsupported on this host. No architecture-mismatched system directory was substituted.";
            return result;
        }
        string sysDir = targetArch == PeArchitecture.X86 && Environment.Is64BitOperatingSystem
            ? Environment.GetFolderPath(Environment.SpecialFolder.SystemX86)
            : Environment.SystemDirectory;
        if (string.IsNullOrWhiteSpace(sysDir) || !Directory.Exists(sysDir))
        {
            result.Error = "The target architecture's Windows system directory is unavailable.";
            return result;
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

        // Per-audit PE parse cache. Do not store across audits (export verification is on-demand).
        var parsedPeCache = new Dictionary<string, PeImageInfo>(StringComparer.OrdinalIgnoreCase)
        {
            [targetExe] = rootPe
        };

        PeImageInfo GetOrParsePe(string path)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (parsedPeCache.TryGetValue(path, out PeImageInfo? cached))
            {
                return cached;
            }

            if (parsedPeCache.Count >= 256) throw new InvalidDataException("Dependency image budget exceeded (256 images).");
            PeImageInfo parsed = PeBinaryParser.Parse(path);
            parsedPeCache[path] = parsed;
            return parsed;
        }

        // Import edge refs per resolved module name (symbols/ordinals actually required by edges).
        var edgeRefs = new Dictionary<string, List<PeImportReference>>(StringComparer.OrdinalIgnoreCase);

        // Walk dependencies recursively with cycle detection. Each queue entry remembers whether
        // its parent chain was reachable only through delay-load edges, so every discovery below
        // it can be labelled correctly.
        var findingsMap = new Dictionary<string, DependencyFinding>(StringComparer.OrdinalIgnoreCase);
        var visitedDllFiles = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        var queue = new Queue<(string DllOrExePath, PeImageInfo PeInfo, bool IsDelayOnly)>();

        queue.Enqueue((targetExe, rootPe, false));

        int totalEdges = 0, totalSymbols = 0;
        while (queue.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var (currentFilePath, currentPe, currentIsDelayOnly) = queue.Dequeue();
            string currentFileName = Path.GetFileName(currentFilePath);
            if (currentPe.IsPartial)
            {
                result.Error = "Partial PE evidence in " + currentFileName + ": " + string.Join("; ", currentPe.Warnings);
            }
            var importsByModule = currentPe.Imports.ToLookup(reference =>
                (reference.Module.ToUpperInvariant(), reference.IsDelayLoad));

            foreach ((string importMod, bool edgeIsDelayLoad, bool tableIsDelayLoad) in EnumerateImports(currentPe, currentIsDelayOnly))
            {
                if (++totalEdges > 16384 || findingsMap.Count >= 4096 || parsedPeCache.Count >= 255)
                {
                    result.Error = "Dependency traversal stopped at the bounded work limit; findings are incomplete.";
                    queue.Clear();
                    break;
                }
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
                if (targetArch != nativeArch && KnownDlls.Contains(dllName))
                {
                    finding.IsResolutionUnverified = true;
                    finding.Guidance = "Cross-architecture KnownDLL mapping is unverified; the host list is not proof of the target loader namespace.";
                }

                // Record the specific imported symbols/ordinals required by this dependency edge.
                if (!edgeRefs.TryGetValue(dllName, out var refs))
                {
                    refs = new List<PeImportReference>();
                    edgeRefs[dllName] = refs;
                }

                foreach (PeImportReference importRef in importsByModule[(dllName.ToUpperInvariant(), tableIsDelayLoad)])
                {
                    if (string.Equals(importRef.Module, dllName, StringComparison.OrdinalIgnoreCase) &&
                        importRef.IsDelayLoad == tableIsDelayLoad)
                    {
                        if (++totalSymbols > 262144)
                            throw new InvalidDataException("Dependency symbol budget exceeded; no complete audit is available.");
                        refs.Add(new PeImportReference
                        {
                            Module = importRef.Module,
                            Symbol = importRef.Symbol,
                            Ordinal = importRef.Ordinal,
                            IsDelayLoad = edgeIsDelayLoad
                        });
                    }
                }

                // If already resolved, continue
                if (finding.Status != DependencyStatus.Missing && finding.ResolvedPath != null)
                {
                    if (finding.IsLocalFile && finding.Status == DependencyStatus.OkLocal &&
                        ShouldTraverseLocalDll(visitedDllFiles, finding.ResolvedPath, edgeIsDelayLoad))
                    {
                        queue.Enqueue((finding.ResolvedPath, GetOrParsePe(finding.ResolvedPath), edgeIsDelayLoad));
                    }
                    continue;
                }

                // Handle Virtual API Sets
                if (IsVirtualApiSet(dllName))
                {
                    result.ApiSetCount++;
                    finding.Status = dllName.StartsWith("api-ms-win-crt-", StringComparison.OrdinalIgnoreCase)
                        ? DependencyStatus.ApiSetUcrt : DependencyStatus.ApiSetOs;
                    finding.IsResolutionUnverified = true;
                    finding.ResolvedPath = null;
                    finding.Guidance = "API Set contract: host schema and required exports were not resolved by this static audit.";
                    if (finding.Status == DependencyStatus.ApiSetUcrt)
                    {
                        finding.Runtime = RuntimeKnowledgeBase.Resolve(dllName, targetArch);
                        finding.Guidance += ucrtbaseExists
                            ? " A matching-directory ucrtbase.dll exists; this alone does not verify the contract."
                            : " No ucrtbase.dll was found in the target system directory.";
                    }
                    continue;
                }

                // Resolution Logic:
                // 1. KnownDLLs: resolve directly against target system folder
                if (targetArch == nativeArch && KnownDlls.Contains(dllName))
                {
                    string sysPath = Path.Combine(sysDir, dllName);
                    if (File.Exists(sysPath))
                    {
                        AuditFoundDll(finding, sysPath, targetArch, isLocal: false);
                        VerifyResolvedDllCompatibility(
                            finding,
                            edgeRefs.GetValueOrDefault(dllName) ?? new List<PeImportReference>(),
                            targetArch,
                            sysDir,
                            winDir,
                            pathDirs,
                            appDir,
                            appDirIsSystem,
                            GetOrParsePe);
                        continue;
                    }
                }

                // 2. Step 1: Executable's own directory
                string localPath = Path.Combine(appDir, dllName);
                if (!appDirIsSystem && File.Exists(localPath))
                {
                    AuditFoundDll(finding, localPath, targetArch, isLocal: true);
                    if (finding.Status is DependencyStatus.OkLocal or DependencyStatus.OkSystem)
                    {
                        VerifyResolvedDllCompatibility(
                            finding,
                            edgeRefs.GetValueOrDefault(dllName) ?? new List<PeImportReference>(),
                            targetArch,
                            sysDir,
                            winDir,
                            pathDirs,
                            appDir,
                            appDirIsSystem,
                            GetOrParsePe);

                        if (finding.Status == DependencyStatus.OkLocal &&
                            ShouldTraverseLocalDll(visitedDllFiles, localPath, edgeIsDelayLoad))
                        {
                            // Recursively audit valid local DLL dependencies with the same
                            // eager/delay-load propagation rule.
                            PeImageInfo localPe = GetOrParsePe(localPath);
                            if (localPe.IsValid)
                            {
                                result.LocalDependencyCount++;
                                queue.Enqueue((localPath, localPe, edgeIsDelayLoad));
                            }
                        }
                        else if (finding.Status == DependencyStatus.IncompatibleDll && finding.IsLocalFile)
                        {
                            // Dual-contamination: bad local shadows system; check if system/runtime is also bad/missing.
                            EvaluateSystemFallbackForBadLocalDll(
                                finding,
                                edgeRefs.GetValueOrDefault(dllName) ?? new List<PeImportReference>(),
                                targetArch,
                                sysDir,
                                winDir,
                                pathDirs,
                                appDirIsSystem,
                                GetOrParsePe);
                        }
                    }
                    continue;
                }

                // 3. Step 2: Architecture-matched Windows System directory
                string matchedSysPath = Path.Combine(sysDir, dllName);
                if (File.Exists(matchedSysPath))
                {
                    AuditFoundDll(finding, matchedSysPath, targetArch, isLocal: false);
                    if (finding.Status is DependencyStatus.OkLocal or DependencyStatus.OkSystem)
                    {
                        VerifyResolvedDllCompatibility(
                            finding,
                            edgeRefs.GetValueOrDefault(dllName) ?? new List<PeImportReference>(),
                            targetArch,
                            sysDir,
                            winDir,
                            pathDirs,
                            appDir,
                            appDirIsSystem,
                            GetOrParsePe);
                    }
                    continue;
                }

                // 4. Step 3: Windows root directory
                string rootWinPath = Path.Combine(winDir, dllName);
                if (File.Exists(rootWinPath))
                {
                    AuditFoundDll(finding, rootWinPath, targetArch, isLocal: false);
                    if (finding.Status is DependencyStatus.OkLocal or DependencyStatus.OkSystem)
                    {
                        VerifyResolvedDllCompatibility(
                            finding,
                            edgeRefs.GetValueOrDefault(dllName) ?? new List<PeImportReference>(),
                            targetArch,
                            sysDir,
                            winDir,
                            pathDirs,
                            appDir,
                            appDirIsSystem,
                            GetOrParsePe);
                    }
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
                    if (finding.Status is DependencyStatus.OkLocal or DependencyStatus.OkSystem)
                    {
                        VerifyResolvedDllCompatibility(
                            finding,
                            edgeRefs.GetValueOrDefault(dllName) ?? new List<PeImportReference>(),
                            targetArch,
                            sysDir,
                            winDir,
                            pathDirs,
                            appDir,
                            appDirIsSystem,
                            GetOrParsePe);
                    }
                    continue;
                }

                // Not found anywhere -> Missing!
                finding.Status = DependencyStatus.Missing;
                finding.Runtime = RuntimeKnowledgeBase.Resolve(dllName, targetArch);
            }
        }

        // Post-pass: verify exports for all resolved findings (covers refs accumulated after first resolution).
        foreach (DependencyFinding finding in findingsMap.Values)
        {
            if (string.IsNullOrWhiteSpace(finding.ResolvedPath))
            {
                continue;
            }

            if (finding.Status is DependencyStatus.Missing
                or DependencyStatus.CorruptedImage
                or DependencyStatus.ArchitectureMismatch
                or DependencyStatus.ApiSetUcrt
                or DependencyStatus.ApiSetOs)
            {
                continue;
            }

            if (IsVirtualApiSet(finding.DllName))
            {
                continue;
            }

            var refs = edgeRefs.GetValueOrDefault(finding.DllName) ?? new List<PeImportReference>();
            if (refs.Count == 0)
            {
                continue;
            }

            // If already flagged incompatible (e.g. local shadow), keep incompatibility but ensure dual-contamination evaluated.
            if (finding.Status == DependencyStatus.IncompatibleDll)
            {
                if (finding.IsLocalFile && string.IsNullOrWhiteSpace(finding.ShadowedSystemPath) == false)
                {
                    // already handled; still ensure runtime repair flag if needed
                    EvaluateSystemFallbackForBadLocalDll(
                        finding,
                        refs,
                        targetArch,
                        sysDir,
                        winDir,
                        pathDirs,
                        appDirIsSystem,
                        GetOrParsePe);
                }
                continue;
            }

            VerifyResolvedDllCompatibility(
                finding,
                refs,
                targetArch,
                sysDir,
                winDir,
                pathDirs,
                appDir,
                appDirIsSystem,
                GetOrParsePe);

            if (finding.Status == DependencyStatus.IncompatibleDll && finding.IsLocalFile)
            {
                EvaluateSystemFallbackForBadLocalDll(
                    finding,
                    refs,
                    targetArch,
                    sysDir,
                    winDir,
                    pathDirs,
                    appDirIsSystem,
                    GetOrParsePe);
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

            // A missing DLL that still has a timestamped .bak in <AppDir>\.corefix_quarantine
            // can be restored in one click instead of reinstalling the whole runtime.
            if (finding.Status == DependencyStatus.Missing && !string.IsNullOrWhiteSpace(appDir))
            {
                string candidate = Path.Combine(appDir, finding.DllName);

                if (HasQuarantinedBackup(candidate))
                {
                    finding.CanRestoreQuarantine = true;
                    finding.QuarantineRestorePath = candidate;
                }
            }

            result.Findings.Add(finding);
        }

        result.DelayLoadCount = result.Findings.Count(finding => finding.IsDelayLoad);

        // Run installed runtimes inventory
        if (includeRuntimeInventory)
        {
            try
            {
                result.InstalledRuntimes.AddRange(InstalledRuntimeScanner.Scan());
            }
            catch
            {
                // Best effort
            }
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
    private static IEnumerable<(string Module, bool IsDelayLoad, bool TableIsDelayLoad)> EnumerateImports(
        PeImageInfo pe,
        bool parentIsDelayOnly)
    {
        foreach (string module in pe.ImportModules)
        {
            yield return (module, parentIsDelayOnly, false);
        }

        foreach (string module in pe.DelayLoadModules)
        {
            yield return (module, true, true);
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

        PeImageInfo image = PeBinaryParser.Parse(dllPath);
        PeArchitecture foundArch = image.Architecture;
        finding.FoundArchitecture = foundArch;

        if (image.IsPartial)
        {
            finding.IsResolutionUnverified = true;
            finding.Guidance = string.Join("; ", image.Warnings);
        }

        if (!image.IsValid || foundArch == PeArchitecture.Unknown)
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

    /// <summary>Quarantine folder that belongs to one DLL directory.</summary>
    public static string QuarantineDirectoryFor(string dllDirectory)
        => Path.Combine(dllDirectory, ".corefix_quarantine");

    /// <summary>
    /// True when &lt;Dir&gt;\.corefix_quarantine contains at least one timestamped backup
    /// for this DLL, i.e. the file can be restored without reinstalling anything.
    /// </summary>
    public static bool HasQuarantinedBackup(string originalDllPath)
        => FindLatestQuarantineBackup(originalDllPath) is not null;

    /// <summary>
    /// Lists every backup file in the quarantine folder of one DLL directory. Each entry keeps the
    /// link between the backup and the original path, so a restore never guesses the target.
    /// </summary>
    public static IReadOnlyList<QuarantineEntry> EnumerateQuarantine(string dllDirectory)
    {
        var entries = new List<QuarantineEntry>();

        try
        {
            if (string.IsNullOrWhiteSpace(dllDirectory))
            {
                return entries;
            }

            string quarantineDirectory = QuarantineDirectoryFor(dllDirectory);
            if (!Directory.Exists(quarantineDirectory))
            {
                return entries;
            }

            string originalDirectory = Path.GetDirectoryName(Path.GetFullPath(quarantineDirectory)) ?? dllDirectory;

            foreach (string backupPath in Directory.EnumerateFiles(quarantineDirectory, "*.bak", SearchOption.TopDirectoryOnly))
            {
                try
                {
                    string backupName = Path.GetFileName(backupPath);
                    string stem = backupName.EndsWith(".bak", StringComparison.OrdinalIgnoreCase)
                        ? backupName[..^4]
                        : backupName;

                    // QuarantineBadDll writes "<file name>.<yyyyMMdd_HHmmss_...>.bak".
                    // Keep the original file name exactly, including its own dots.
                    var match = System.Text.RegularExpressions.Regex.Match(
                        stem, @"^(?<name>.+)\.(?<stamp>\d{8}_\d{6}[0-9A-Za-z_]*)$");

                    string originalName = match.Success ? match.Groups["name"].Value : stem;

                    if (string.IsNullOrWhiteSpace(originalName) ||
                        string.Equals(Path.GetExtension(originalName), "bak", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    var info = new FileInfo(backupPath);

                    entries.Add(new QuarantineEntry
                    {
                        BackupPath = backupPath,
                        OriginalPath = Path.Combine(originalDirectory, originalName),
                        SizeBytes = info.Length,
                        CapturedUtc = info.LastWriteTimeUtc
                    });
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }

        return entries
            .OrderByDescending(entry => entry.CapturedUtc)
            .ThenBy(entry => entry.FileName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>
    /// Restores the most recent &lt;DllName&gt;.&lt;timestamp&gt;.bak from the quarantine folder back to
    /// its original path. Refuses to overwrite an existing file so a newer, healthy DLL is
    /// never destroyed.
    /// </summary>
    public static OperationOutcome RestoreQuarantinedDll(string originalDllPath, string? exactBackupPath = null)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(originalDllPath))
            {
                return OperationOutcome.Fail("No original DLL path was supplied.");
            }

            string? directory = Path.GetDirectoryName(originalDllPath);
            string fileName = Path.GetFileName(originalDllPath);

            if (string.IsNullOrWhiteSpace(directory) || string.IsNullOrWhiteSpace(fileName))
            {
                return OperationOutcome.Fail("Invalid DLL path: " + originalDllPath);
            }

            if (File.Exists(originalDllPath))
            {
                return OperationOutcome.Fail("Target file already exists; remove or quarantine it first.");
            }

            string? backupPath = exactBackupPath ?? FindLatestQuarantineBackup(originalDllPath);
            if (backupPath is not null && (!string.Equals(Path.GetDirectoryName(Path.GetFullPath(backupPath)),
                    Path.GetFullPath(QuarantineDirectoryFor(directory)), StringComparison.OrdinalIgnoreCase) ||
                    !Path.GetFileName(backupPath).StartsWith(fileName + ".", StringComparison.OrdinalIgnoreCase) ||
                    !backupPath.EndsWith(".bak", StringComparison.OrdinalIgnoreCase)))
                return OperationOutcome.Fail("The recorded backup does not belong to this DLL's quarantine.");

            if (backupPath is null)
            {
                return OperationOutcome.Fail(
                    "No quarantined backup was found for " + fileName + " in .corefix_quarantine.");
            }

            File.Move(backupPath, originalDllPath);

            return OperationOutcome.Ok(
                "Restored " + fileName + " using backup " + Path.GetFileName(backupPath) + ".",
                affectedCount: 1);
        }
        catch (Exception ex)
        {
            return OperationOutcome.Fail("Restore failed: " + ex.Message);
        }
    }

    private static string? FindLatestQuarantineBackup(string originalDllPath)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(originalDllPath))
            {
                return null;
            }

            string? directory = Path.GetDirectoryName(originalDllPath);
            string fileName = Path.GetFileName(originalDllPath);

            if (string.IsNullOrWhiteSpace(directory) || string.IsNullOrWhiteSpace(fileName))
            {
                return null;
            }

            string quarantineDirectory = QuarantineDirectoryFor(directory);

            if (!Directory.Exists(quarantineDirectory))
            {
                return null;
            }

            // QuarantineBadDll writes "<fileName>.<yyyyMMdd_HHmmss>.bak", so the lexicographically
            // greatest name is also the most recent backup.
            return Directory
                .EnumerateFiles(quarantineDirectory, fileName + ".*.bak", SearchOption.TopDirectoryOnly)
                .OrderByDescending(path => path, StringComparer.OrdinalIgnoreCase)
                .FirstOrDefault();
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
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
            string timestamp = DateTime.UtcNow.ToString("yyyyMMdd_HHmmss_fffffff") + "_" + Guid.NewGuid().ToString("N");
            string destPath = Path.Combine(quarantineDir, $"{fileName}.{timestamp}.bak");

            File.Move(dllPath, destPath);

            bool recorded = ActionLog.Default.Record(
                ActionKinds.Quarantine,
                dllPath,
                "Moved to " + Path.GetFileName(quarantineDir) + " as " + Path.GetFileName(destPath) + ".",
                ActionUndoKinds.QuarantineRestore, destPath);

            return OperationOutcome.Ok(
                $"Quarantined {fileName} into .corefix_quarantine folder." + (recorded ? "" : " Journal write failed; automatic undo is unavailable. Backup: " + destPath),
                affectedCount: 1);
        }
        catch (Exception ex)
        {
            return OperationOutcome.Fail("Quarantine failed: " + ex.Message);
        }
    }

    private void VerifyResolvedDllCompatibility(
        DependencyFinding finding,
        IReadOnlyList<PeImportReference> refs,
        PeArchitecture expectedArch,
        string sysDir,
        string winDir,
        string[] pathDirs,
        string appDir,
        bool appDirIsSystem,
        Func<string, PeImageInfo> getOrParsePe)
    {
        if (refs.Count == 0 || string.IsNullOrWhiteSpace(finding.ResolvedPath))
        {
            return;
        }

        if (finding.Status is DependencyStatus.Missing
            or DependencyStatus.CorruptedImage
            or DependencyStatus.ArchitectureMismatch
            or DependencyStatus.ApiSetUcrt
            or DependencyStatus.ApiSetOs)
        {
            return;
        }

        if (!File.Exists(finding.ResolvedPath))
        {
            return;
        }

        PeImageInfo resolvedPe = getOrParsePe(finding.ResolvedPath);
        if (!resolvedPe.IsValid)
        {
            finding.Status = DependencyStatus.CorruptedImage;
            finding.Guidance = resolvedPe.Error ?? "The resolved image could not be verified.";
            return;
        }
        if (resolvedPe.Exports is not { IsValid: true } exportTable)
        {
            finding.Status = DependencyStatus.IncompatibleDll;
            finding.Guidance = "The required exports could not be verified.";
            finding.MissingExports.Clear();
            finding.MissingExports.AddRange(refs.Select(reference =>
                reference.Symbol ?? ("#" + reference.Ordinal)).Distinct().Take(32));
            return;
        }

        var missing = new List<string>();
        var seenMissing = new HashSet<string>(StringComparer.Ordinal);

        bool? VerifyChain(PeImportReference reference, PeExportTable exports, string sourcePath,
            HashSet<string> visited, int depth)
        {
            if (depth >= 32) return null;
            string identity = sourcePath.ToUpperInvariant() + "|" + (reference.Symbol ?? "#" + reference.Ordinal);
            if (!visited.Add(identity)) return null;
            if (!IsImportSatisfied(reference, exports, out string? forwarder)) return false;
            if (string.IsNullOrWhiteSpace(forwarder)) return true;
            int dot = forwarder.IndexOf('.');
            if (dot <= 0 || dot == forwarder.Length - 1) return false;
            string module = forwarder[..dot];
            if (IsVirtualApiSet(module)) return null;
            string? target = ResolveForwarderTargetPath(forwarder, sourcePath, expectedArch,
                sysDir, winDir, pathDirs, appDirIsSystem, appDir);
            if (target is null) return false;
            PeImageInfo pe = getOrParsePe(target);
            if (!pe.IsValid || pe.Architecture != expectedArch || pe.Exports is not { IsValid: true } table) return false;
            if (pe.IsPartial) return null;
            string symbol = forwarder[(dot + 1)..];
            PeImportReference next;
            if (symbol.StartsWith('#'))
            {
                if (!int.TryParse(symbol[1..], out int ordinal)) return false;
                next = new PeImportReference { Module = module, Ordinal = ordinal };
            }
            else next = new PeImportReference { Module = module, Symbol = symbol };
            return VerifyChain(next, table, target, visited, depth + 1);
        }

        foreach (PeImportReference importRef in refs)
        {
            bool? verified = VerifyChain(importRef, exportTable, finding.ResolvedPath!,
                new HashSet<string>(StringComparer.Ordinal), 0);
            if (verified == true) continue;
            if (verified is null)
            {
                finding.IsResolutionUnverified = true;
                finding.Guidance = "One or more forwarder chains require an unavailable API Set mapping, contain a cycle, or exceed the verification limit.";
                continue;
            }

            // Ordinal imports carry no name, and ordinals are build-specific. A number that is
            // absent from a system module is therefore unverified evidence, not an incompatible
            // image. An application-local DLL keeps the strict check below.
            if (importRef.IsOrdinal && !finding.IsLocalFile)
            {
                finding.IsResolutionUnverified = true;
                finding.Guidance = "Ordinal #" + importRef.Ordinal +
                    " is not exported by the resolved system module. Ordinals are build-specific, " +
                    "so this import stays unverified instead of incompatible.";
                continue;
            }
            string label = importRef.Symbol ?? "#" + importRef.Ordinal;
            if (seenMissing.Add(label)) missing.Add(label);
        }

        if (missing.Count == 0)
        {
            return;
        }

        finding.Status = DependencyStatus.IncompatibleDll;
        finding.FoundArchitecture = resolvedPe.Architecture;
        finding.MissingExports.Clear();
        finding.MissingExports.AddRange(missing.Take(32));
        finding.Runtime ??= RuntimeKnowledgeBase.Resolve(finding.DllName, expectedArch);

        if (finding.IsLocalFile)
        {
            string sysPath = Path.Combine(sysDir, finding.DllName);
            if (File.Exists(sysPath) && !string.Equals(sysPath, finding.ResolvedPath, StringComparison.OrdinalIgnoreCase))
            {
                finding.ShadowedSystemPath = sysPath;
            }
            else
            {
                string winPath = Path.Combine(winDir, finding.DllName);
                if (File.Exists(winPath) && !string.Equals(winPath, finding.ResolvedPath, StringComparison.OrdinalIgnoreCase))
                {
                    finding.ShadowedSystemPath = winPath;
                }
            }
        }
    }

    private void EvaluateSystemFallbackForBadLocalDll(
        DependencyFinding finding,
        IReadOnlyList<PeImportReference> refs,
        PeArchitecture expectedArch,
        string sysDir,
        string winDir,
        string[] pathDirs,
        bool appDirIsSystem,
        Func<string, PeImageInfo> getOrParsePe)
    {
        if (!finding.IsLocalFile || finding.Status != DependencyStatus.IncompatibleDll)
        {
            return;
        }

        string? candidate = null;
        string sysPath = Path.Combine(sysDir, finding.DllName);
        if (File.Exists(sysPath) && !string.Equals(sysPath, finding.ResolvedPath, StringComparison.OrdinalIgnoreCase))
        {
            candidate = sysPath;
        }
        else
        {
            string rootWinPath = Path.Combine(winDir, finding.DllName);
            if (File.Exists(rootWinPath) && !string.Equals(rootWinPath, finding.ResolvedPath, StringComparison.OrdinalIgnoreCase))
            {
                candidate = rootWinPath;
            }
            else
            {
                foreach (string p in pathDirs)
                {
                    string c = Path.Combine(p, finding.DllName);
                    if (File.Exists(c) && !string.Equals(c, finding.ResolvedPath, StringComparison.OrdinalIgnoreCase))
                    {
                        candidate = c;
                        break;
                    }
                }
            }
        }

        if (candidate is null)
        {
            finding.AlsoNeedsRuntimeRepair = RuntimeKnowledgeBase.Resolve(finding.DllName, expectedArch) is not null;
            return;
        }

        finding.ShadowedSystemPath ??= candidate;

        PeArchitecture arch = PeBinaryParser.ReadArchitecture(candidate);
        if (arch == PeArchitecture.Unknown || arch != expectedArch)
        {
            finding.AlsoNeedsRuntimeRepair = true;
            return;
        }

        PeImageInfo pe = getOrParsePe(candidate);
        if (!pe.IsValid || pe.Exports is not { IsValid: true } exports)
        {
            finding.AlsoNeedsRuntimeRepair = true;
            return;
        }

        foreach (PeImportReference importRef in refs)
        {
            if (!IsImportSatisfied(importRef, exports, out _))
            {
                finding.AlsoNeedsRuntimeRepair = true;
                return;
            }
        }

        finding.AlsoNeedsRuntimeRepair = false;
    }

    private static bool IsImportSatisfied(PeImportReference importRef, PeExportTable exports, out string? forwarderTarget)
    {
        forwarderTarget = null;

        if (importRef.IsOrdinal)
        {
            int ordinal = importRef.Ordinal ?? -1;
            if (!exports.ExportedOrdinals.Contains(ordinal))
            {
                return false;
            }

            exports.ForwardedOrdinals.TryGetValue(ordinal, out forwarderTarget);
            return true;
        }

        if (string.IsNullOrWhiteSpace(importRef.Symbol))
        {
            return false;
        }

        if (exports.ExportedNames.Contains(importRef.Symbol))
        {
            exports.ForwardedNames.TryGetValue(importRef.Symbol, out forwarderTarget);
            return true;
        }

        return false;
    }

    private static string? ResolveForwarderTargetPath(
        string forwarderTarget,
        string currentDllPath,
        PeArchitecture expectedArch,
        string sysDir,
        string winDir,
        string[] pathDirs,
        bool appDirIsSystem,
        string applicationDirectory)
    {
        int dot = forwarderTarget.IndexOf('.');
        if (dot <= 0)
        {
            return null;
        }

        string module = forwarderTarget[..dot].Trim();
        if (string.IsNullOrWhiteSpace(module))
        {
            return null;
        }

        if (Path.GetFileName(module) != module || module.IndexOfAny(new[] { '/', '\\', ':' }) >= 0) return null;
        if (!module.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
        {
            module += ".dll";
        }

        bool nativeNamespace = (expectedArch == PeArchitecture.X86 && !Environment.Is64BitOperatingSystem) ||
            (expectedArch == PeArchitecture.X64 && System.Runtime.InteropServices.RuntimeInformation.OSArchitecture == System.Runtime.InteropServices.Architecture.X64) ||
            (expectedArch == PeArchitecture.Arm64 && System.Runtime.InteropServices.RuntimeInformation.OSArchitecture == System.Runtime.InteropServices.Architecture.Arm64);
        if (nativeNamespace && KnownDlls.Contains(module))
        {
            string knownPath = Path.Combine(sysDir, module);
            return File.Exists(knownPath) ? knownPath : null;
        }
        string currentDir = applicationDirectory;
        if (!string.IsNullOrWhiteSpace(currentDir))
        {
            string sameDir = Path.Combine(currentDir, module);
            if (File.Exists(sameDir))
            {
                return sameDir;
            }
        }

        string sysCandidate = Path.Combine(sysDir, module);
        if (File.Exists(sysCandidate))
        {
            return sysCandidate;
        }

        string winCandidate = Path.Combine(winDir, module);
        if (File.Exists(winCandidate))
        {
            return winCandidate;
        }

        foreach (string p in pathDirs)
        {
            string c = Path.Combine(p, module);
            if (File.Exists(c))
            {
                return c;
            }
        }

        return null;
    }

    private static string? ReadFileVersionSafe(string path)
    {
        try
        {
            var info = FileVersionInfo.GetVersionInfo(path);
            return info.FileVersion ?? info.ProductVersion;
        }
        catch
        {
            return null;
        }
    }

}

using System.Diagnostics;
using WhyCantIDelete.Models.CoreFix;

namespace WhyCantIDelete.Services.CoreFix;

/// <summary>
/// C1: library-wide runtime plan. Walks one library root, audits the main executable of every
/// application folder it finds, and folds all missing dependencies into one deduplicated list of
/// silent-installable packages. Nothing is downloaded here; <see cref="RuntimeInstallerService"/>
/// still performs the verified installs one package at a time.
/// </summary>
public sealed class BatchRuntimePlanner
{
    /// <summary>Safety caps so a mistakenly selected drive root cannot turn into a full-disk scan.</summary>
    public const int MaxApplications = 60;
    public const int MaxDepth = 4;

    private static readonly HashSet<string> SkippedDirectoryNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", ".svn", ".corefix_quarantine", "node_modules", "$RECYCLE.BIN",
        "System Volume Information", "Windows", "WinSxS", "Installer",
        "WindowsApps", "ProgramData", "AppData"
    };

    public async Task<BatchRuntimePlan> ScanAsync(
        string rootPath,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var stopwatch = Stopwatch.StartNew();

        if (string.IsNullOrWhiteSpace(rootPath) || !Directory.Exists(rootPath))
        {
            return new BatchRuntimePlan
            {
                RootPath = rootPath ?? string.Empty,
                Applications = new List<BatchAppTarget>
                {
                    new()
                    {
                        ApplicationName = "(none)",
                        Folder = rootPath ?? string.Empty,
                        Success = false,
                        Error = "The selected library folder does not exist."
                    }
                },
                Duration = stopwatch.Elapsed
            };
        }

        IReadOnlyList<string> folders = DiscoverApplicationFolders(rootPath);
        var audits = new List<(string Folder, DependencyAuditResult Result)>();
        var audit = new DependencyAuditService();

        for (int i = 0; i < folders.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            string folder = folders[i];
            progress?.Report("Auditing " + (i + 1) + "/" + folders.Count + " · " + Path.GetFileName(folder));

            // A library pass intentionally skips the machine-wide runtime inventory per app.
            var result = await Task.Run(() => audit.Audit(folder, null, includeRuntimeInventory: false), cancellationToken)
                .ConfigureAwait(false);

            audits.Add((folder, result));
        }

        if (folders.Count == 0)
        {
            progress?.Report("No application folder with an executable was found.");
        }

        return BuildPlan(rootPath, audits, stopwatch.Elapsed);
    }

    /// <summary>Pure aggregation: audited applications in, one deduplicated plan out.</summary>
    public static BatchRuntimePlan BuildPlan(
        string rootPath,
        IReadOnlyList<(string Folder, DependencyAuditResult Result)> audits,
        TimeSpan duration)
    {
        var applications = new List<BatchAppTarget>();
        var installables = new Dictionary<string, BatchPlanItem>(StringComparer.OrdinalIgnoreCase);
        var allMissing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var coveredMissing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach ((string folder, DependencyAuditResult result) in audits)
        {
            string applicationName = GetApplicationName(folder, result);

            if (!result.Success)
            {
                applications.Add(new BatchAppTarget
                {
                    ApplicationName = applicationName,
                    Folder = folder,
                    ExecutablePath = result.TargetExecutable,
                    Success = false,
                    Error = result.Error,
                    DependencyCount = result.ImportCount,
                    MissingCount = result.MissingCount,
                    ProblemCount = result.ProblemCount
                });

                continue;
            }

            applications.Add(new BatchAppTarget
            {
                ApplicationName = applicationName,
                Folder = folder,
                ExecutablePath = result.TargetExecutable,
                Success = true,
                DependencyCount = result.ImportCount,
                MissingCount = result.MissingCount,
                ProblemCount = result.ProblemCount
            });

            foreach (DependencyFinding finding in result.Findings)
            {
                if (finding.Status != DependencyStatus.Missing)
                {
                    continue;
                }

                allMissing.Add(finding.DllName);

                RuntimePackage? runtime = finding.Runtime;

                if (runtime is null || runtime.IsQuarantineAdvisory || !runtime.SupportsSilentInstall)
                {
                    continue;
                }

                RuntimePackageSpec spec = runtime.CreateSpec(finding.ExpectedArchitecture);

                if (!spec.SupportsSilentInstall)
                {
                    continue;
                }

                string key = runtime.Id + "|" + finding.ExpectedArchitecture;

                if (!installables.TryGetValue(key, out BatchPlanItem? item))
                {
                    item = new BatchPlanItem
                    {
                        PackageId = runtime.Id,
                        DisplayName = runtime.DisplayName(finding.ExpectedArchitecture),
                        ArchitectureText = finding.ExpectedArchitecture == PeArchitecture.X86 ? "x86" : "x64",
                        Spec = spec
                    };

                    installables[key] = item;
                }

                if (!item.DllNames.Contains(finding.DllName, StringComparer.OrdinalIgnoreCase))
                {
                    item.DllNames.Add(finding.DllName);
                }

                if (!item.Applications.Contains(applicationName, StringComparer.OrdinalIgnoreCase))
                {
                    item.Applications.Add(applicationName);
                }

                coveredMissing.Add(finding.DllName);
            }
        }

        foreach (BatchPlanItem item in installables.Values)
        {
            item.DllNames.Sort(StringComparer.OrdinalIgnoreCase);
            item.Applications.Sort(StringComparer.OrdinalIgnoreCase);
        }

        int manual = allMissing.Count(name => !coveredMissing.Contains(name));

        return new BatchRuntimePlan
        {
            RootPath = rootPath,
            Applications = applications,
            Installables = installables.Values
                .OrderBy(item => item.DisplayName, StringComparer.OrdinalIgnoreCase)
                .ThenBy(item => item.ArchitectureText, StringComparer.OrdinalIgnoreCase)
                .ToList(),
            ManualFindingCount = manual,
            MissingDllCount = allMissing.Count,
            Duration = duration
        };
    }

    /// <summary>
    /// Finds folders that own at least one executable. Helper-only folders (uninstallers, crash
    /// reporters) are skipped by the same filter the single-target audit uses. Deep game folders
    /// (bin\x64) are still visited, so a launcher plus its real binary are both audited.
    /// </summary>
    public static IReadOnlyList<string> DiscoverApplicationFolders(string rootPath)
    {
        var folders = new List<string>();

        if (string.IsNullOrWhiteSpace(rootPath) || !Directory.Exists(rootPath))
        {
            return folders;
        }

        var queue = new Queue<(string Path, int Depth)>();
        queue.Enqueue((Path.GetFullPath(rootPath), 0));

        while (queue.Count > 0 && folders.Count < MaxApplications)
        {
            (string current, int depth) = queue.Dequeue();

            if (depth > 0 && HasExecutables(current))
            {
                folders.Add(current);
            }

            if (depth >= MaxDepth)
            {
                continue;
            }

            IEnumerable<string> children;

            try
            {
                children = Directory.EnumerateDirectories(current);
            }
            catch (IOException)
            {
                continue;
            }
            catch (UnauthorizedAccessException)
            {
                continue;
            }

            foreach (string child in children)
            {
                if (SkippedDirectoryNames.Contains(Path.GetFileName(child)))
                {
                    continue;
                }

                try
                {
                    var info = new DirectoryInfo(child);

                    if (info.Attributes.HasFlag(FileAttributes.ReparsePoint))
                    {
                        // Junction loops and symlinked library folders must not be traversed.
                        continue;
                    }
                }
                catch (IOException)
                {
                    continue;
                }
                catch (UnauthorizedAccessException)
                {
                    continue;
                }

                queue.Enqueue((child, depth + 1));

                if (folders.Count >= MaxApplications)
                {
                    break;
                }
            }
        }

        return folders
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(MaxApplications)
            .ToList();
    }

    private static bool HasExecutables(string folder)
        => DependencyAuditService.DiscoverExecutables(folder).Count > 0;

    private static string GetApplicationName(string folder, DependencyAuditResult result)
    {
        if (!string.IsNullOrWhiteSpace(result.TargetExecutable))
        {
            return Path.GetFileNameWithoutExtension(result.TargetExecutable);
        }

        string name = Path.GetFileName(folder);
        return string.IsNullOrWhiteSpace(name) ? folder : name;
    }
}

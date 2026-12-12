using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using WhyCantIDelete.Models;
using WhyCantIDelete.Models.CoreFix;
using WhyCantIDelete.Services.CoreFix;

namespace WhyCantIDelete.Services;

/// <summary>
/// Builds deterministic, Process Monitor-style technical diagnostic reports for DeleteFix
/// lock scans and CoreFixLib PE dependency audits.
///
/// Serialization safety: live models may carry WPF <c>ImageSource</c> icons, frozen
/// <c>Brush</c> instances and raw <c>IntPtr</c> handles. Only flat, primitive-only DTOs
/// declared in this file are serialized.
/// </summary>
public static class DiagnosticReportService
{
    /// <summary>Frozen DeleteFix report schema. Never changes: automation parses this payload.</summary>
    private const string DeleteFixSchemaVersion = CoreFixSchema.DeleteFixVersion;

    /// <summary>CoreFixLib schema family (dependency audit + launch trace + crash analysis).</summary>
    private const string CoreFixSchemaVersion = CoreFixSchema.Version;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    private const int SeparatorWidth = 100;
    private const int LabelWidth = 30;

    // ================================================================== DeleteFix: text

    /// <summary>Plain-text, Process Monitor-style diagnostic report for one DeleteFix lock scan.</summary>
    public static string BuildDeleteFixTextReport(
        ScanResult result,
        string targetPath,
        bool isAdmin,
        string privilegeText)
    {
        ArgumentNullException.ThrowIfNull(result);

        string target = FirstNonEmpty(result.TargetPath, targetPath);
        var builder = new StringBuilder(8192);

        AppendTitle(builder, "COREFIXKIT · DELETEFIX — FILE LOCK DIAGNOSTIC REPORT (PROCmon-STYLE)");

        AppendSection(builder, "HOST / ENVIRONMENT");
        AppendKeyValue(builder, "Product", AppInfo.ProductName);
        AppendKeyValue(builder, "App version", AppInfo.AppVersion);
        AppendKeyValue(builder, "Report schema", DeleteFixSchemaVersion);
        AppendKeyValue(builder, "Generated (UTC)", UtcTimestamp());
        AppendKeyValue(builder, "Generated (local)", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff zzz", CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Machine", Environment.MachineName);
        AppendKeyValue(builder, "User", SafeUserName());
        AppendKeyValue(builder, "OS", OsDescription());
        AppendKeyValue(builder, "OS 64-bit", YesNo(Environment.Is64BitOperatingSystem));
        AppendKeyValue(builder, "Process 64-bit", YesNo(Environment.Is64BitProcess));
        AppendKeyValue(builder, "Processor count", Environment.ProcessorCount.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "CLR version", Environment.Version.ToString());
        AppendKeyValue(builder, "Administrator", YesNo(isAdmin));
        AppendKeyValue(builder, "Privileges", FirstNonEmpty(privilegeText, "unknown"));

        AppendSection(builder, "CAPTURE / TARGET SUMMARY");
        AppendKeyValue(builder, "Target path", Dash(target));
        AppendKeyValue(builder, "Target exists", YesNo(result.TargetExists));
        AppendKeyValue(builder, "Target is directory", YesNo(result.TargetIsDirectory));
        AppendKeyValue(builder, "Probe locked", result.ProbeLocked ? "Yes (sharing violation observed)" : "No");
        AppendKeyValue(builder, "Probe detail", Dash(result.ProbeErrorText));
        AppendKeyValue(builder, "Delete-sharing probe", Dash(result.ProbeDeleteText));
        AppendKeyValue(builder, "Files scanned", result.FilesScanned.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Scan duration", DurationText(result.Duration));
        AppendKeyValue(builder, "Scan layers", string.Join(", ", ScanLayers(result)));
        AppendKeyValue(builder, "Deep scan (NT handles)", YesNo(result.DeepScanPerformed));
        AppendKeyValue(builder, "Module scan", YesNo(result.ModuleScanPerformed));
        AppendKeyValue(builder, "CWD scan", YesNo(result.CwdScanPerformed));
        AppendKeyValue(builder, "Service scan", YesNo(result.ServiceScanPerformed));
        AppendKeyValue(builder, "Lock owner count", result.Processes.Count.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Has locks", YesNo(result.HasLocks));

        AppendList(builder, "Warnings", result.Warnings);

        AppendSection(builder, "LOCK OWNERS (PROCESS DETAIL EVENTS)");

        if (result.Processes.Count == 0)
        {
            builder.AppendLine("No locking process was attributed to this target.");
        }
        else
        {
            int index = 0;
            foreach (LockedProcessInfo process in result.Processes
                         .OrderBy(info => info.ProcessId)
                         .ThenBy(info => info.ProcessName, StringComparer.OrdinalIgnoreCase))
            {
                index++;
                AppendProcessEvent(builder, process, index);
            }
        }

        AppendSection(builder, "AGGREGATE SUMMARY");
        AppendKeyValue(builder, "Total lock owners", result.Processes.Count.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Protected owners", result.Processes.Count(info => info.IsProtected).ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Critical-system owners", result.Processes.Count(info => info.IsCriticalSystemProcess).ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "File handle owners", result.Processes.Count(info => info.HasFileHandleLock).ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Module-only owners", result.Processes.Count(info => info.IsLoadedModuleOnly).ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Working directory owners", result.Processes.Count(info => info.CwdDetected).ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Service-attributed owners", result.Processes.Count(info => info.HasServices).ToListCountText());
        AppendKeyValue(builder, "Closable handle owners", result.Processes.Count(info => info.CanCloseHandle).ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Terminable owners", result.Processes.Count(info => info.CanKill).ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Final result", result.HasLocks
            ? "Target is locked by one or more processes listed above."
            : "No lock owners found for the target.");

        AppendFooter(builder, DeleteFixSchemaVersion);
        return builder.ToString();
    }

    // ================================================================== DeleteFix: JSON

    /// <summary>Indented UTF-8-safe JSON report for one DeleteFix lock scan.</summary>
    public static string BuildDeleteFixJsonReport(
        ScanResult result,
        string targetPath,
        bool isAdmin,
        string privilegeText)
    {
        ArgumentNullException.ThrowIfNull(result);

        var dto = new DeleteFixReportDto
        {
            SchemaVersion = DeleteFixSchemaVersion,
            Product = AppInfo.ProductName,
            AppVersion = AppInfo.AppVersion,
            GeneratedAtUtc = UtcTimestamp(),
            GeneratedAtLocal = DateTime.Now.ToString("o", CultureInfo.InvariantCulture),
            MachineName = Environment.MachineName,
            UserName = SafeUserName(),
            OsVersion = OsDescription(),
            Is64BitOperatingSystem = Environment.Is64BitOperatingSystem,
            Is64BitProcess = Environment.Is64BitProcess,
            IsAdministrator = isAdmin,
            PrivilegeStatus = FirstNonEmpty(privilegeText, "unknown"),
            TargetPath = FirstNonEmpty(result.TargetPath, targetPath),
            TargetExists = result.TargetExists,
            TargetIsDirectory = result.TargetIsDirectory,
            ProbeLocked = result.ProbeLocked,
            ProbeErrorText = result.ProbeErrorText ?? string.Empty,
            ProbeDeleteBlocked = result.ProbeDeleteBlocked,
            ProbeDeleteText = result.ProbeDeleteText,
            IsIndeterminate = result.IsIndeterminate,
            FilesScanned = result.FilesScanned,
            ScanDurationMs = (long)Math.Round(result.Duration.TotalMilliseconds, MidpointRounding.AwayFromZero),
            DeepScanPerformed = result.DeepScanPerformed,
            ModuleScanPerformed = result.ModuleScanPerformed,
            CwdScanPerformed = result.CwdScanPerformed,
            ServiceScanPerformed = result.ServiceScanPerformed,
            ScanLayers = ScanLayers(result).ToList(),
            Warnings = result.Warnings.ToList(),
            LockCount = result.Processes.Count,
            Locks = result.Processes
                .OrderBy(info => info.ProcessId)
                .ThenBy(info => info.ProcessName, StringComparer.OrdinalIgnoreCase)
                .Select(ToLockDto)
                .ToList()
        };

        return JsonSerializer.Serialize(dto, JsonOptions);
    }

    // ================================================================== CoreFix: text

    /// <summary>Plain-text, Process Monitor-style diagnostic report for one CoreFixLib PE dependency audit.</summary>
    public static string BuildCoreFixTextReport(
        DependencyAuditResult result,
        LaunchMonitorResult? launchResult = null,
        CrashAnalysisResult? crashAnalysis = null)
    {
        ArgumentNullException.ThrowIfNull(result);

        var builder = new StringBuilder(16384);

        AppendTitle(builder, "COREFIXKIT · COREFIXLIB — PE DEPENDENCY DIAGNOSTIC REPORT (PROCmon-STYLE)");

        AppendSection(builder, "HOST / ENVIRONMENT");
        AppendKeyValue(builder, "Product", AppInfo.ProductName);
        AppendKeyValue(builder, "App version", AppInfo.AppVersion);
        AppendKeyValue(builder, "Report schema", CoreFixSchemaVersion);
        AppendKeyValue(builder, "Generated (UTC)", UtcTimestamp());
        AppendKeyValue(builder, "Generated (local)", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff zzz", CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Machine", Environment.MachineName);
        AppendKeyValue(builder, "User", SafeUserName());
        AppendKeyValue(builder, "OS", OsDescription());
        AppendKeyValue(builder, "OS 64-bit", YesNo(Environment.Is64BitOperatingSystem));
        AppendKeyValue(builder, "Process 64-bit", YesNo(Environment.Is64BitProcess));
        AppendKeyValue(builder, "Processor count", Environment.ProcessorCount.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "CLR version", Environment.Version.ToString());

        AppendSection(builder, "TARGET / IMAGE DETAIL");
        AppendKeyValue(builder, "Input path", Dash(result.InputPath));
        AppendKeyValue(builder, "Input is directory", YesNo(result.InputIsDirectory));
        AppendKeyValue(builder, "Target executable", Dash(result.TargetExecutable));
        AppendKeyValue(builder, "Audit success", YesNo(result.Success));
        AppendKeyValue(builder, "Audit error", Dash(result.Error));
        AppendKeyValue(builder, "Scan duration", DurationText(result.Duration));

        PeImageInfo? image = result.TargetImage;
        AppendKeyValue(builder, "PE valid", image is null ? "unknown" : YesNo(image.IsValid));
        AppendKeyValue(builder, "PE parse error", Dash(image?.Error));
        AppendKeyValue(builder, "Architecture", image?.ArchitectureText ?? "unknown");
        AppendKeyValue(builder, "Machine", image?.MachineText ?? "unknown");
        AppendKeyValue(builder, "Optional header magic", image is null ? "unknown" : "0x" + image.OptionalMagic.ToString("X4", CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Subsystem", image?.SubsystemText ?? "unknown");
        AppendKeyValue(builder, "Image base", image is null ? "unknown" : "0x" + image.ImageBase.ToString("X", CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "File size", image is null ? "unknown" : FormatSize(image.FileSize) + " (" + image.FileSize.ToString(CultureInfo.InvariantCulture) + " bytes)");
        AppendKeyValue(builder, "Managed assembly", image is null ? "unknown" : YesNo(image.IsManaged));

        AppendSection(builder, "EXECUTABLE CANDIDATES");
        AppendKeyValue(builder, "Candidate count", result.ExecutableCandidates.Count.ToString(CultureInfo.InvariantCulture));
        if (result.ExecutableCandidates.Count == 0)
        {
            builder.AppendLine("No executable candidates were enumerated.");
        }
        else
        {
            int c = 0;
            foreach (ExecutableCandidate candidate in result.ExecutableCandidates
                         .OrderByDescending(x => x.SizeBytes)
                         .ThenBy(x => x.FileName, StringComparer.OrdinalIgnoreCase))
            {
                c++;
                bool selected = string.Equals(candidate.FullPath, result.TargetExecutable, StringComparison.OrdinalIgnoreCase);
                builder.Append("  [").Append(c.ToString(CultureInfo.InvariantCulture)).Append("] ")
                    .Append(candidate.FileName)
                    .Append(selected ? "  (SELECTED)" : string.Empty)
                    .AppendLine();
                AppendKeyValue(builder, "      Path", candidate.FullPath);
                AppendKeyValue(builder, "      Size", candidate.SizeText + " (" + candidate.SizeBytes.ToString(CultureInfo.InvariantCulture) + " bytes)");
                AppendKeyValue(builder, "      Directory", Dash(candidate.DirectoryText));
            }
        }

        AppendSection(builder, "IMPORT / MODULE SUMMARY");
        AppendKeyValue(builder, "Imported modules (eager)", result.ImportCount.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Local dependency modules", result.LocalDependencyCount.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Virtual API set modules", result.ApiSetCount.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Delay-load imports", result.DelayLoadCount.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Delay-load issues", result.DelayLoadProblemCount.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Total findings", result.Findings.Count.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Problem findings", result.ProblemCount.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Missing", result.MissingCount.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Architecture mismatch", result.MismatchCount.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Corrupted images", result.CorruptCount.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Incompatible DLLs", result.IncompatibleCount.ToString(CultureInfo.InvariantCulture));

        if (image is not null)
        {
            AppendList(builder, "Eager import modules", image.ImportModules);
            AppendList(builder, "Delay-load modules", image.DelayLoadModules);
        }

        AppendSection(builder, "DEPENDENCY FINDINGS (MODULE RESOLUTION EVENTS)");

        List<DependencyFinding> ordered = result.Findings
            .OrderBy(finding => finding.HasProblem ? 0 : 1)
            .ThenBy(finding => finding.Status)
            .ThenBy(finding => finding.DllName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (ordered.Count == 0)
        {
            builder.AppendLine("No dependency findings were produced.");
        }
        else
        {
            int i = 0;
            foreach (DependencyFinding finding in ordered)
            {
                i++;
                AppendFindingEvent(builder, finding, i);
            }
        }

        AppendSection(builder, "INSTALLED RUNTIMES INVENTORY");
        AppendKeyValue(builder, "Inventory entries", result.InstalledRuntimes.Count.ToString(CultureInfo.InvariantCulture));
        if (result.InstalledRuntimes.Count == 0)
        {
            builder.AppendLine("No redistributable inventory was produced for this audit.");
        }
        else
        {
            int r = 0;
            foreach (InstalledRuntime runtime in result.InstalledRuntimes)
            {
                r++;
                builder.Append("  [").Append(r.ToString(CultureInfo.InvariantCulture)).Append("] ")
                    .Append(runtime.Name).Append("  ·  ").Append(runtime.ArchitectureText)
                    .Append("  ·  ").AppendLine(runtime.StatusText);
                AppendKeyValue(builder, "      Installed", YesNo(runtime.Installed));
                AppendKeyValue(builder, "      Primary", YesNo(runtime.IsPrimary));
                AppendKeyValue(builder, "      Detail", Dash(runtime.Detail));
            }
        }

        if (crashAnalysis is not null)
        {
            AppendSection(builder, "CRASH ANALYSIS (CRASHFIX)");
            AppendKeyValue(builder, "Source", crashAnalysis.SourceText);
            AppendKeyValue(builder, "Input path", Dash(crashAnalysis.InputPath));
            AppendKeyValue(builder, "Application", Dash(crashAnalysis.ApplicationName));
            AppendKeyValue(builder, "Event type", Dash(crashAnalysis.EventType));
            AppendKeyValue(builder, "Event time (local)", crashAnalysis.EventTimeText);
            AppendKeyValue(builder, "Exception code", crashAnalysis.ExceptionCodeText);
            AppendKeyValue(builder, "Exception name", Dash(crashAnalysis.ExceptionName));
            AppendKeyValue(builder, "Faulting module", crashAnalysis.FaultingModuleText);
            AppendKeyValue(builder, "Faulting module path", Dash(crashAnalysis.FaultingModulePath));
            AppendKeyValue(builder, "Module offset", crashAnalysis.ModuleOffsetText);
            AppendKeyValue(builder, "Process architecture", crashAnalysis.ProcessArchitectureText);
            AppendKeyValue(builder, "Headline", Dash(crashAnalysis.Headline));
            AppendKeyValue(builder, "Severity", crashAnalysis.Severity.ToUpperInvariant());
            AppendKeyValue(builder, "Diagnosis", Dash(crashAnalysis.Diagnosis));
            AppendKeyValue(builder, "Suggestion", Dash(crashAnalysis.Suggestion));
            AppendKeyValue(builder, "Inspected modules", crashAnalysis.Modules.Count.ToString(CultureInfo.InvariantCulture));
            AppendKeyValue(builder, "Findings", crashAnalysis.Findings.Count.ToString(CultureInfo.InvariantCulture));
            AppendList(builder, "Recommendations", crashAnalysis.Recommendations);
        }

        if (launchResult is not null)
        {
            AppendSection(builder, "LAUNCH MONITOR TRACE");
            AppendKeyValue(builder, "Executable", Dash(launchResult.ExecutablePath));
            AppendKeyValue(builder, "Started", YesNo(launchResult.Started));
            AppendKeyValue(builder, "Still running", YesNo(launchResult.StillRunning));
            AppendKeyValue(builder, "Headline", Dash(launchResult.Headline));
            AppendKeyValue(builder, "Severity", Dash(launchResult.Severity));
            AppendKeyValue(builder, "Exit code / NTSTATUS", Dash(launchResult.ExitCodeText));
            AppendKeyValue(builder, "Observed duration", launchResult.DurationText + " (" +
                ((long)Math.Round(launchResult.Duration.TotalMilliseconds, MidpointRounding.AwayFromZero))
                    .ToString(CultureInfo.InvariantCulture) + " ms)");
            AppendKeyValue(builder, "Diagnosis", Dash(launchResult.Diagnosis));
            AppendKeyValue(builder, "Suggestion", Dash(launchResult.Suggestion));
            AppendKeyValue(builder, "Error", Dash(launchResult.Error));
            AppendKeyValue(builder, "Loaded modules count", launchResult.LoadedModules.Count.ToString(CultureInfo.InvariantCulture));
            AppendList(builder, "Loaded modules", launchResult.LoadedModules);
        }

        AppendFooter(builder, CoreFixSchemaVersion);
        return builder.ToString();
    }

    // ================================================================== CoreFix: JSON

    /// <summary>Indented UTF-8-safe JSON report for one CoreFixLib PE dependency audit.</summary>
    public static string BuildCoreFixJsonReport(
        DependencyAuditResult result,
        LaunchMonitorResult? launchResult = null,
        CrashAnalysisResult? crashAnalysis = null)
    {
        ArgumentNullException.ThrowIfNull(result);

        List<DependencyFinding> ordered = result.Findings
            .OrderBy(finding => finding.HasProblem ? 0 : 1)
            .ThenBy(finding => finding.Status)
            .ThenBy(finding => finding.DllName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        PeImageInfo? image = result.TargetImage;

        var dto = new CoreFixReportDto
        {
            SchemaVersion = CoreFixSchemaVersion,
            Product = AppInfo.ProductName,
            AppVersion = AppInfo.AppVersion,
            GeneratedAtUtc = UtcTimestamp(),
            GeneratedAtLocal = DateTime.Now.ToString("o", CultureInfo.InvariantCulture),
            MachineName = Environment.MachineName,
            UserName = SafeUserName(),
            OsVersion = OsDescription(),
            Is64BitOperatingSystem = Environment.Is64BitOperatingSystem,
            Is64BitProcess = Environment.Is64BitProcess,
            InputPath = result.InputPath,
            InputIsDirectory = result.InputIsDirectory,
            TargetExecutable = result.TargetExecutable,
            Success = result.Success,
            Error = string.IsNullOrWhiteSpace(result.Error) ? null : result.Error,
            ScanDurationMs = (long)Math.Round(result.Duration.TotalMilliseconds, MidpointRounding.AwayFromZero),
            Architecture = image?.ArchitectureText ?? "unknown",
            Machine = image?.MachineText ?? "unknown",
            Subsystem = image?.SubsystemText ?? "unknown",
            OptionalHeaderMagic = image is null ? null : "0x" + image.OptionalMagic.ToString("X4", CultureInfo.InvariantCulture),
            ImageBase = image is null ? null : "0x" + image.ImageBase.ToString("X", CultureInfo.InvariantCulture),
            FileSizeBytes = image?.FileSize,
            IsManaged = image?.IsManaged,
            IsValidImage = image?.IsValid,
            ImageError = image?.Error,
            ImportCount = result.ImportCount,
            LocalDependencyCount = result.LocalDependencyCount,
            ApiSetCount = result.ApiSetCount,
            ProblemCount = result.ProblemCount,
            MissingCount = result.MissingCount,
            MismatchCount = result.MismatchCount,
            CorruptCount = result.CorruptCount,
            IncompatibleCount = result.IncompatibleCount,
            DelayLoadCount = result.DelayLoadCount,
            DelayLoadProblemCount = result.DelayLoadProblemCount,
            EagerImportModules = image?.ImportModules.ToList() ?? new List<string>(),
            DelayLoadModules = image?.DelayLoadModules.ToList() ?? new List<string>(),
            ExecutableCandidates = result.ExecutableCandidates
                .OrderByDescending(x => x.SizeBytes)
                .ThenBy(x => x.FileName, StringComparer.OrdinalIgnoreCase)
                .Select(c => new CoreFixCandidateDto
                {
                    FileName = c.FileName,
                    FullPath = c.FullPath,
                    SizeBytes = c.SizeBytes,
                    Directory = c.DirectoryText,
                    IsSelected = string.Equals(c.FullPath, result.TargetExecutable, StringComparison.OrdinalIgnoreCase)
                })
                .ToList(),
            Findings = ordered.Select(ToFindingDto).ToList(),
            InstalledRuntimes = result.InstalledRuntimes
                .Select(runtime => new CoreFixRuntimeItemDto
                {
                    Name = runtime.Name,
                    Architecture = runtime.ArchitectureText,
                    Installed = runtime.Installed,
                    IsPrimary = runtime.IsPrimary,
                    Detail = runtime.Detail,
                    Status = runtime.StatusText
                })
                .ToList(),
            LaunchMonitor = launchResult is null
                ? null
                : new CoreFixLaunchDto
                {
                    ExecutablePath = launchResult.ExecutablePath,
                    Started = launchResult.Started,
                    StillRunning = launchResult.StillRunning,
                    Headline = launchResult.Headline,
                    ExitCodeText = launchResult.ExitCodeText,
                    Severity = launchResult.Severity,
                    DurationMs = (long)Math.Round(launchResult.Duration.TotalMilliseconds, MidpointRounding.AwayFromZero),
                    Diagnosis = launchResult.Diagnosis,
                    Suggestion = launchResult.Suggestion,
                    Error = launchResult.Error,
                    LoadedModuleCount = launchResult.LoadedModules.Count,
                    LoadedModules = launchResult.LoadedModules.ToList()
                },
            CrashAnalysis = crashAnalysis is null
                ? null
                : new CoreFixCrashDto
                {
                    Success = crashAnalysis.Success,
                    Source = crashAnalysis.Source.ToString(),
                    SourceText = crashAnalysis.SourceText,
                    InputPath = crashAnalysis.InputPath,
                    EventType = crashAnalysis.EventType,
                    ApplicationName = crashAnalysis.ApplicationName,
                    ApplicationPath = crashAnalysis.ApplicationPath,
                    EventTimeLocal = crashAnalysis.EventTimeText,
                    ProcessArchitecture = crashAnalysis.ProcessArchitectureText,
                    ExceptionCode = crashAnalysis.ExceptionCodeText,
                    ExceptionName = crashAnalysis.ExceptionName,
                    ExceptionCategory = crashAnalysis.Category,
                    FaultingModule = crashAnalysis.FaultingModuleName,
                    FaultingModulePath = crashAnalysis.FaultingModulePath,
                    ModuleOffset = crashAnalysis.ModuleOffsetText,
                    Headline = crashAnalysis.Headline,
                    Diagnosis = crashAnalysis.Diagnosis,
                    Suggestion = crashAnalysis.Suggestion,
                    Severity = crashAnalysis.Severity,
                    InspectedModuleCount = crashAnalysis.Modules.Count,
                    FindingCount = crashAnalysis.Findings.Count,
                    Findings = crashAnalysis.Findings.Select(finding => new CoreFixCrashFindingDto
                    {
                        Code = finding.Code,
                        Severity = finding.Severity,
                        Title = finding.Title,
                        Subject = finding.Subject,
                        Detail = finding.Detail,
                        Remediation = finding.Remediation
                    }).ToList(),
                    Recommendations = crashAnalysis.Recommendations.ToList()
                }
        };

        return JsonSerializer.Serialize(dto, JsonOptions);
    }

    // ================================================================== file naming

    /// <summary>
    /// Builds a filesystem-safe default report name such as
    /// <c>CoreFixKit_DeleteFix_notepad_20261116_014500.txt</c>.
    /// </summary>
    public static string BuildSuggestedFileName(string prefix, string? targetPath, string extension)
    {
        string safePrefix = SanitizeSegment(prefix, "CoreFixKit");
        string stem = "report";

        if (!string.IsNullOrWhiteSpace(targetPath))
        {
            string trimmed = targetPath.Trim().Trim('"')
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

            if (trimmed.Length > 0)
            {
                string candidate = Path.GetFileNameWithoutExtension(trimmed);

                if (string.IsNullOrWhiteSpace(candidate))
                {
                    candidate = Path.GetFileName(trimmed);
                }

                if (!string.IsNullOrWhiteSpace(candidate))
                {
                    stem = SanitizeSegment(candidate, "report");
                }
            }
        }

        string suffix = (extension ?? "txt").Trim().TrimStart('.');
        if (suffix.Length == 0)
        {
            suffix = "txt";
        }

        return safePrefix + "_" + stem + "_" +
               DateTime.Now.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture) +
               "." + suffix;
    }

    // ================================================================== DTO mapping

    private static DeleteFixLockItemDto ToLockDto(LockedProcessInfo info) => new()
    {
        ProcessId = info.ProcessId,
        ProcessName = info.ProcessName,
        DisplayName = info.DisplayName,
        ExecutablePath = info.ExecutablePath ?? string.Empty,
        SessionId = info.SessionId,
        WindowTitle = info.WindowTitle ?? string.Empty,
        StartTimeUtc = info.StartTimeUtc?.ToString("o", CultureInfo.InvariantCulture),
        IsRunning = info.IsRunning,
        IsElevated = info.IsElevated,
        IsCritical = info.IsCritical,
        IsCriticalSystemProcess = info.IsCriticalSystemProcess,
        IsProtected = info.IsProtected,
        Risk = info.Risk.ToString(),
        RestartManagerDetected = info.RestartManagerDetected,
        NtHandleDetected = info.NtHandleDetected,
        LoadedModuleDetected = info.LoadedModuleDetected,
        CwdDetected = info.CwdDetected,
        RestartManagerAppName = info.RestartManagerAppName,
        RestartManagerServiceName = info.RestartManagerServiceName,
        DetectionMethod = info.MethodText,
        LockReason = info.LockReasonText,
        HasFileHandleLock = info.HasFileHandleLock,
        CanCloseHandle = info.CanCloseHandle,
        CanKill = info.CanKill,
        CanStopService = info.CanStopService,
        HandleCount = info.SourceHandles.Count,
        HandleDetails = info.HandleDetails.ToList(),
        LockedFiles = info.LockedFiles.OrderBy(path => path, StringComparer.OrdinalIgnoreCase).ToList(),
        LoadedModules = info.LoadedModules.ToList(),
        WorkingDirectories = info.WorkingDirectories.ToList(),
        Services = info.Services.Select(ToServiceDto).ToList()
    };

    private static DeleteFixServiceDto ToServiceDto(ServiceInfo service) => new()
    {
        Name = service.Name,
        DisplayName = service.DisplayName,
        Label = service.Label,
        ProcessId = service.ProcessId,
        State = service.State,
        StateText = service.StateText,
        CanStop = service.CanStop,
        IsProtected = service.IsProtected,
        ActionText = service.ActionText
    };

    private static CoreFixFindingItemDto ToFindingDto(DependencyFinding finding) => new()
    {
        DllName = finding.DllName,
        Status = finding.Status.ToString(),
        ResolutionUnverified = finding.IsResolutionUnverified,
        StatusTitle = finding.StatusTitle,
        StatusText = finding.StatusText,
        ExpectedArchitecture = ArchitectureText(finding.ExpectedArchitecture),
        FoundArchitecture = ArchitectureText(finding.FoundArchitecture),
        ResolvedPath = string.IsNullOrWhiteSpace(finding.ResolvedPath) ? null : finding.ResolvedPath,
        IsLocalFile = finding.IsLocalFile,
        IsDelayLoad = finding.IsDelayLoad,
        HasProblem = finding.HasProblem,
        CanQuarantine = finding.CanQuarantine,
        CanRestoreQuarantine = finding.CanRestoreQuarantine,
        QuarantineRestorePath = string.IsNullOrWhiteSpace(finding.QuarantineRestorePath) ? null : finding.QuarantineRestorePath,
        MissingExports = finding.MissingExports.Count == 0 ? null : finding.MissingExports.ToList(),
        ShadowedSystemPath = string.IsNullOrWhiteSpace(finding.ShadowedSystemPath) ? null : finding.ShadowedSystemPath,
        AlsoNeedsRuntimeRepair = finding.AlsoNeedsRuntimeRepair,
        // DependencyFinding.DetailText already prefixes the delay-load marker; adding it here
        // produced a doubled "[Delay-Load] [Delay-Load] ..." tag in the exported JSON.
        DetailText = finding.DetailText,
        RemediationText = finding.RemediationText,
        RequiredBy = finding.RequiredBy.OrderBy(name => name, StringComparer.OrdinalIgnoreCase).ToList(),
        Runtime = finding.Runtime is null ? null : new CoreFixRuntimePackageDto
        {
            Id = finding.Runtime.Id,
            FamilyName = finding.Runtime.FamilyName,
            Guidance = finding.Runtime.Guidance,
            WingetIdX86 = finding.Runtime.WingetIdX86,
            WingetIdX64 = finding.Runtime.WingetIdX64,
            DownloadUrlX86 = finding.Runtime.DownloadUrlX86,
            DownloadUrlX64 = finding.Runtime.DownloadUrlX64,
            DirectDownloadUrlX86 = finding.Runtime.DirectDownloadUrlX86,
            DirectDownloadUrlX64 = finding.Runtime.DirectDownloadUrlX64,
            InstallerFileNameX86 = finding.Runtime.InstallerFileNameX86,
            InstallerFileNameX64 = finding.Runtime.InstallerFileNameX64,
            SilentInstallArgs = finding.Runtime.SilentInstallArgs,
            InfoOrManualUrl = finding.Runtime.InfoOrManualUrl,
            SupportsSilentInstall = finding.Runtime.SupportsSilentInstall,
            IsQuarantineAdvisory = finding.Runtime.IsQuarantineAdvisory
        }
    };

    // ================================================================== formatting helpers

    private static void AppendTitle(StringBuilder builder, string title)
    {
        builder.AppendLine(new string('=', SeparatorWidth));
        builder.AppendLine(title);
        builder.AppendLine(new string('=', SeparatorWidth));
    }

    private static void AppendSection(StringBuilder builder, string heading)
    {
        builder.AppendLine();
        builder.AppendLine(new string('-', SeparatorWidth));
        builder.AppendLine(heading);
        builder.AppendLine(new string('-', SeparatorWidth));
    }

    private static void AppendKeyValue(StringBuilder builder, string key, string value)
        => builder.Append(key.PadRight(LabelWidth)).Append(": ").AppendLine(value);

    private static void AppendList(StringBuilder builder, string label, IEnumerable<string> values)
    {
        List<string> items = values.Where(value => !string.IsNullOrWhiteSpace(value)).ToList();
        if (items.Count == 0)
        {
            return;
        }

        builder.Append(label.PadRight(LabelWidth)).Append(": ");
        builder.AppendLine(items.Count.ToString(CultureInfo.InvariantCulture) + " entr" + (items.Count == 1 ? "y" : "ies"));
        foreach (string item in items)
        {
            builder.Append(new string(' ', LabelWidth + 2)).Append("· ").AppendLine(item);
        }
    }

    private static void AppendProcessEvent(StringBuilder builder, LockedProcessInfo process, int index)
    {
        if (index > 1)
        {
            builder.AppendLine();
        }

        builder.Append("Event[").Append(index.ToString(CultureInfo.InvariantCulture)).Append("]  ")
            .Append("Time=").Append(process.StartTimeUtc?.ToString("o", CultureInfo.InvariantCulture) ?? "unknown")
            .Append("  Process=").Append(FirstNonEmpty(process.DisplayName, process.ProcessName))
            .Append("  PID=").Append(process.ProcessId.ToString(CultureInfo.InvariantCulture))
            .Append("  Session=").Append(process.SessionId.ToString(CultureInfo.InvariantCulture))
            .Append("  Result=").AppendLine(process.LockReasonText);

        AppendKeyValue(builder, "Process name", Dash(process.ProcessName));
        AppendKeyValue(builder, "Display name", Dash(process.DisplayName));
        AppendKeyValue(builder, "Executable path", Dash(process.ExecutablePathText));
        AppendKeyValue(builder, "Window title", Dash(process.WindowTitleText));
        AppendKeyValue(builder, "Session", process.SessionText);
        AppendKeyValue(builder, "Risk", process.RiskLabel);
        AppendKeyValue(builder, "Running", YesNo(process.IsRunning));
        AppendKeyValue(builder, "Elevated", YesNo(process.IsElevated));
        AppendKeyValue(builder, "Critical flag", YesNo(process.IsCritical));
        AppendKeyValue(builder, "Critical system process", YesNo(process.IsCriticalSystemProcess));
        AppendKeyValue(builder, "Protected", process.IsProtected ? "Yes — " + process.CriticalBadgeText : "No");
        AppendKeyValue(builder, "Detection method", process.MethodText);
        AppendKeyValue(builder, "Lock reason", process.LockReasonText);
        AppendKeyValue(builder, "RM detected", YesNo(process.RestartManagerDetected));
        AppendKeyValue(builder, "NT handle detected", YesNo(process.NtHandleDetected));
        AppendKeyValue(builder, "Loaded module detected", YesNo(process.LoadedModuleDetected));
        AppendKeyValue(builder, "CWD detected", YesNo(process.CwdDetected));
        AppendKeyValue(builder, "RM app name", Dash(process.RestartManagerAppName));
        AppendKeyValue(builder, "RM service name", Dash(process.RestartManagerServiceName));
        AppendKeyValue(builder, "Capabilities", CapabilityText(process));
        AppendKeyValue(builder, "Can close handle", YesNo(process.CanCloseHandle));
        AppendKeyValue(builder, "Can terminate", YesNo(process.CanKill));
        AppendKeyValue(builder, "Can stop service", YesNo(process.CanStopService));
        AppendKeyValue(builder, "Handle count", process.SourceHandles.Count.ToString(CultureInfo.InvariantCulture));

        AppendList(builder, "Locked files", process.LockedFiles.OrderBy(path => path, StringComparer.OrdinalIgnoreCase));
        AppendList(builder, "Handle evidence", process.HandleDetails);
        AppendList(builder, "Loaded modules", process.LoadedModules);
        AppendList(builder, "Working directories", process.WorkingDirectories);

        if (process.Services.Count > 0)
        {
            builder.Append("Services".PadRight(LabelWidth)).Append(": ");
            builder.AppendLine(process.Services.Count.ToString(CultureInfo.InvariantCulture) + " entr" + (process.Services.Count == 1 ? "y" : "ies"));
            foreach (ServiceInfo service in process.Services)
            {
                builder.Append(new string(' ', LabelWidth + 2)).Append("· ")
                    .Append(service.Label)
                    .Append(" | PID=").Append(service.ProcessId.ToString(CultureInfo.InvariantCulture))
                    .Append(" | State=").Append(service.StateText).Append(" (").Append(service.State.ToString(CultureInfo.InvariantCulture)).Append(")")
                    .Append(" | CanStop=").Append(service.CanStop ? "Yes" : "No")
                    .Append(" | Protected=").Append(service.IsProtected ? "Yes" : "No")
                    .Append(" | ").AppendLine(service.ActionText);
            }
        }
    }

    private static void AppendFindingEvent(StringBuilder builder, DependencyFinding finding, int index)
    {
        string tag = finding.HasProblem ? "PROBLEM" : "RESOLVED";
        builder.Append("Event[").Append(index.ToString(CultureInfo.InvariantCulture)).Append("]  ")
            .Append(finding.IsDelayLoad ? "[Delay-Load] " + finding.DllName + "  " : string.Empty)
            .Append("Module=").Append(finding.DllName)
            .Append("  Status=").Append(finding.Status.ToString())
            .Append("  Result=").Append(tag)
            .Append(finding.IsDelayLoad ? "  LoadType=DelayLoad" : "  LoadType=Eager")
            .AppendLine();

        AppendKeyValue(builder, "Status title", finding.StatusTitle);
        AppendKeyValue(builder, "Status text", finding.StatusText);
        AppendKeyValue(builder, "Has problem", YesNo(finding.HasProblem));
        AppendKeyValue(builder, "Expected architecture", ArchitectureText(finding.ExpectedArchitecture));
        AppendKeyValue(builder, "Found architecture", ArchitectureText(finding.FoundArchitecture));
        AppendKeyValue(builder, "Resolved path", Dash(finding.ResolvedPath));
        AppendKeyValue(builder, "Is local file", YesNo(finding.IsLocalFile));
        AppendKeyValue(builder, "Is delay-load", YesNo(finding.IsDelayLoad));
        AppendKeyValue(builder, "Can quarantine", YesNo(finding.CanQuarantine));
        AppendKeyValue(builder, "Can restore quarantine", YesNo(finding.CanRestoreQuarantine));
        AppendKeyValue(builder, "Quarantine restore path", Dash(finding.QuarantineRestorePath));
        AppendKeyValue(builder, "Detail", Dash(finding.DetailText));
        AppendKeyValue(builder, "Remediation", Dash(finding.RemediationText));

        if (finding.MissingExports.Count > 0)
        {
            AppendKeyValue(builder, "Missing exports", string.Join(", ", finding.MissingExports));
        }

        if (!string.IsNullOrWhiteSpace(finding.ShadowedSystemPath))
        {
            AppendKeyValue(builder, "Shadowed system path", finding.ShadowedSystemPath!);
        }

        if (finding.AlsoNeedsRuntimeRepair)
        {
            AppendKeyValue(builder, "Dual contamination", "Local incompatible DLL shadows a system/runtime copy that is also missing or incompatible; quarantine the local file and repair the runtime.");
        }

        if (finding.RequiredBy.Count > 0)
        {
            AppendKeyValue(builder, "Required by", string.Join(", ", finding.RequiredBy
                .OrderBy(name => name, StringComparer.OrdinalIgnoreCase)));
        }

        if (finding.Runtime is not null)
        {
            AppendKeyValue(builder, "Runtime family", Dash(finding.Runtime.FamilyName));
            AppendKeyValue(builder, "Runtime id", Dash(finding.Runtime.Id));
            AppendKeyValue(builder, "Runtime guidance", Dash(finding.Runtime.Guidance));
            AppendKeyValue(builder, "Winget (x86)", Dash(finding.Runtime.WingetIdX86));
            AppendKeyValue(builder, "Winget (x64)", Dash(finding.Runtime.WingetIdX64));
            AppendKeyValue(builder, "Download (x86)", Dash(finding.Runtime.DownloadUrlX86));
            AppendKeyValue(builder, "Download (x64)", Dash(finding.Runtime.DownloadUrlX64));
            AppendKeyValue(builder, "Direct download (x86)", Dash(finding.Runtime.DirectDownloadUrlX86));
            AppendKeyValue(builder, "Direct download (x64)", Dash(finding.Runtime.DirectDownloadUrlX64));
            AppendKeyValue(builder, "Installer file (x86)", Dash(finding.Runtime.InstallerFileNameX86));
            AppendKeyValue(builder, "Installer file (x64)", Dash(finding.Runtime.InstallerFileNameX64));
            AppendKeyValue(builder, "Silent args", Dash(finding.Runtime.SilentInstallArgs));
            AppendKeyValue(builder, "Manual/info URL", Dash(finding.Runtime.InfoOrManualUrl));
            AppendKeyValue(builder, "Supports silent install", YesNo(finding.Runtime.SupportsSilentInstall));
            AppendKeyValue(builder, "Quarantine advisory", YesNo(finding.Runtime.IsQuarantineAdvisory));
        }

        builder.AppendLine();
    }

    private static void AppendFooter(StringBuilder builder, string schemaVersion)
    {
        builder.AppendLine();
        builder.AppendLine(new string('=', SeparatorWidth));
        builder.AppendLine("End of report  ·  " + AppInfo.ProductName + " v" + AppInfo.AppVersion + "  ·  schema " + schemaVersion);
        builder.AppendLine(new string('=', SeparatorWidth));
    }

    private static string CapabilityText(LockedProcessInfo info)
    {
        var capabilities = new List<string>(3);

        if (info.CanCloseHandle)
        {
            capabilities.Add("close handles");
        }

        if (info.CanKill)
        {
            capabilities.Add("terminate");
        }

        if (info.CanStopService)
        {
            capabilities.Add("stop service");
        }

        return capabilities.Count == 0 ? "read-only (protected, exited, or insufficient evidence)" : string.Join(", ", capabilities);
    }

    private static IEnumerable<string> ScanLayers(ScanResult result)
    {
        var layers = new List<string>(4) { "sharing probe" };

        if (result.DeepScanPerformed)
        {
            layers.Add("NT handles");
        }

        if (result.ModuleScanPerformed)
        {
            layers.Add("modules");
        }

        if (result.CwdScanPerformed)
        {
            layers.Add("CWD");
        }

        if (result.ServiceScanPerformed)
        {
            layers.Add("services");
        }

        return layers;
    }

    private static string ArchitectureText(PeArchitecture architecture) => architecture switch
    {
        PeArchitecture.X86 => "x86",
        PeArchitecture.X64 => "x64",
        PeArchitecture.Arm64 => "ARM64",
        _ => "unknown"
    };

    private static string SafeUserName()
    {
        try
        {
            return Environment.UserName;
        }
        catch
        {
            return "unknown";
        }
    }

    private static string UtcTimestamp()
        => DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);

    private static string OsDescription()
    {
        string description = RuntimeInformation.OSDescription;

        return string.IsNullOrWhiteSpace(description)
            ? Environment.OSVersion.VersionString
            : description.Trim();
    }

    private static string DurationText(TimeSpan duration)
        => duration.TotalSeconds.ToString("0.000", CultureInfo.InvariantCulture) + " s (" +
           ((long)Math.Round(duration.TotalMilliseconds, MidpointRounding.AwayFromZero))
           .ToString(CultureInfo.InvariantCulture) + " ms)";

    private static string FormatSize(long bytes)
    {
        if (bytes <= 0)
        {
            return "0 B";
        }

        if (bytes >= 1024L * 1024L * 1024L)
        {
            return (bytes / (1024d * 1024d * 1024d)).ToString("0.00", CultureInfo.InvariantCulture) + " GB";
        }

        if (bytes >= 1024L * 1024L)
        {
            return (bytes / (1024d * 1024d)).ToString("0.0", CultureInfo.InvariantCulture) + " MB";
        }

        if (bytes >= 1024L)
        {
            return (bytes / 1024d).ToString("0", CultureInfo.InvariantCulture) + " KB";
        }

        return bytes.ToString(CultureInfo.InvariantCulture) + " B";
    }

    private static string YesNo(bool value) => value ? "Yes" : "No";

    private static string Dash(string? value) => string.IsNullOrWhiteSpace(value) ? "—" : value;

    private static string FirstNonEmpty(string? primary, string? fallback)
        => string.IsNullOrWhiteSpace(primary) ? (fallback ?? string.Empty) : primary;

    private static string SanitizeSegment(string? raw, string fallback)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return fallback;
        }

        char[] invalid = Path.GetInvalidFileNameChars();
        var builder = new StringBuilder(raw.Length);

        foreach (char character in raw.Trim())
        {
            bool rejected = char.IsControl(character) || Array.IndexOf(invalid, character) >= 0;
            builder.Append(rejected ? '_' : character);
        }

        string cleaned = builder.ToString().Trim(' ', '.', '_');

        while (cleaned.Contains("__", StringComparison.Ordinal))
        {
            cleaned = cleaned.Replace("__", "_", StringComparison.Ordinal);
        }

        if (cleaned.Length > 60)
        {
            cleaned = cleaned.Substring(0, 60).Trim(' ', '.', '_');
        }

        return cleaned.Length == 0 ? fallback : cleaned;
    }

    // ================================================================== pure JSON DTOs

    /// <summary>Flat, primitive-only projection of a <see cref="ScanResult"/>.</summary>
    internal sealed class DeleteFixReportDto
    {
        public string SchemaVersion { get; init; } = CoreFixSchema.DeleteFixVersion;

        public string Product { get; init; } = "CoreFixKit";

        public string AppVersion { get; init; } = string.Empty;

        public string GeneratedAtUtc { get; init; } = string.Empty;

        public string GeneratedAtLocal { get; init; } = string.Empty;

        public string MachineName { get; init; } = string.Empty;

        public string UserName { get; init; } = string.Empty;

        public string OsVersion { get; init; } = string.Empty;

        public bool Is64BitOperatingSystem { get; init; }

        public bool Is64BitProcess { get; init; }

        public bool IsAdministrator { get; init; }

        public string PrivilegeStatus { get; init; } = string.Empty;

        public string TargetPath { get; init; } = string.Empty;

        public bool TargetExists { get; init; }

        public bool TargetIsDirectory { get; init; }

        public bool ProbeLocked { get; init; }

        public string ProbeErrorText { get; init; } = string.Empty;

        public bool ProbeDeleteBlocked { get; init; }

        public string ProbeDeleteText { get; init; } = string.Empty;

        /// <summary>True when the scan could not establish complete ownership evidence.</summary>
        public bool IsIndeterminate { get; init; }

        public int FilesScanned { get; init; }

        public long ScanDurationMs { get; init; }

        public bool DeepScanPerformed { get; init; }

        public bool ModuleScanPerformed { get; init; }

        public bool CwdScanPerformed { get; init; }

        public bool ServiceScanPerformed { get; init; }

        public List<string> ScanLayers { get; init; } = new();

        public List<string> Warnings { get; init; } = new();

        public int LockCount { get; init; }

        public List<DeleteFixLockItemDto> Locks { get; init; } = new();
    }

    /// <summary>Flat projection of one <see cref="LockedProcessInfo"/> lock owner.</summary>
    internal sealed class DeleteFixLockItemDto
    {
        public int ProcessId { get; init; }

        public string ProcessName { get; init; } = string.Empty;

        public string DisplayName { get; init; } = string.Empty;

        public string ExecutablePath { get; init; } = string.Empty;

        public int SessionId { get; init; }

        public string WindowTitle { get; init; } = string.Empty;

        public string? StartTimeUtc { get; init; }

        public bool IsRunning { get; init; }

        public bool IsElevated { get; init; }

        public bool IsCritical { get; init; }

        public bool IsCriticalSystemProcess { get; init; }

        public bool IsProtected { get; init; }

        public string Risk { get; init; } = string.Empty;

        public bool RestartManagerDetected { get; init; }

        public bool NtHandleDetected { get; init; }

        public bool LoadedModuleDetected { get; init; }

        public bool CwdDetected { get; init; }

        public string? RestartManagerAppName { get; init; }

        public string? RestartManagerServiceName { get; init; }

        public string DetectionMethod { get; init; } = string.Empty;

        public string LockReason { get; init; } = string.Empty;

        public bool HasFileHandleLock { get; init; }

        public bool CanCloseHandle { get; init; }

        public bool CanKill { get; init; }

        public bool CanStopService { get; init; }

        public int HandleCount { get; init; }

        public List<string> HandleDetails { get; init; } = new();

        public List<string> LockedFiles { get; init; } = new();

        public List<string> LoadedModules { get; init; } = new();

        public List<string> WorkingDirectories { get; init; } = new();

        public List<DeleteFixServiceDto> Services { get; init; } = new();
    }

    internal sealed class DeleteFixServiceDto
    {
        public string Name { get; init; } = string.Empty;

        public string DisplayName { get; init; } = string.Empty;

        public string Label { get; init; } = string.Empty;

        public int ProcessId { get; init; }

        public uint State { get; init; }

        public string StateText { get; init; } = string.Empty;

        public bool CanStop { get; init; }

        public bool IsProtected { get; init; }

        public string ActionText { get; init; } = string.Empty;
    }

    /// <summary>Flat, primitive-only projection of a <see cref="DependencyAuditResult"/>.</summary>
    internal sealed class CoreFixReportDto
    {
        public string SchemaVersion { get; init; } = CoreFixSchema.Version;

        public string Product { get; init; } = "CoreFixKit";

        public string AppVersion { get; init; } = string.Empty;

        public string GeneratedAtUtc { get; init; } = string.Empty;

        public string GeneratedAtLocal { get; init; } = string.Empty;

        public string MachineName { get; init; } = string.Empty;

        public string UserName { get; init; } = string.Empty;

        public string OsVersion { get; init; } = string.Empty;

        public bool Is64BitOperatingSystem { get; init; }

        public bool Is64BitProcess { get; init; }

        public string InputPath { get; init; } = string.Empty;

        public bool InputIsDirectory { get; init; }

        public string TargetExecutable { get; init; } = string.Empty;

        public bool Success { get; init; }

        public string? Error { get; init; }

        public long ScanDurationMs { get; init; }

        public string Architecture { get; init; } = string.Empty;

        public string Machine { get; init; } = string.Empty;

        public string Subsystem { get; init; } = string.Empty;

        public string? OptionalHeaderMagic { get; init; }

        public string? ImageBase { get; init; }

        public long? FileSizeBytes { get; init; }

        public bool? IsManaged { get; init; }

        public bool? IsValidImage { get; init; }

        public string? ImageError { get; init; }

        public int ImportCount { get; init; }

        public int LocalDependencyCount { get; init; }

        public int ApiSetCount { get; init; }

        public int ProblemCount { get; init; }

        public int MissingCount { get; init; }

        public int MismatchCount { get; init; }

        public int CorruptCount { get; init; }

        public int IncompatibleCount { get; init; }

        public int DelayLoadCount { get; init; }

        public int DelayLoadProblemCount { get; init; }

        public List<string> EagerImportModules { get; init; } = new();

        public List<string> DelayLoadModules { get; init; } = new();

        public List<CoreFixCandidateDto> ExecutableCandidates { get; init; } = new();

        public List<CoreFixFindingItemDto> Findings { get; init; } = new();

        public List<CoreFixRuntimeItemDto> InstalledRuntimes { get; init; } = new();

        public CoreFixLaunchDto? LaunchMonitor { get; init; }

        /// <summary>Present only when the report was produced together with a CrashFix analysis.</summary>
        public CoreFixCrashDto? CrashAnalysis { get; init; }
    }

    /// <summary>Flat projection of an optional <see cref="CrashAnalysisResult"/>.</summary>
    internal sealed class CoreFixCrashDto
    {
        public bool Success { get; init; }

        public string Source { get; init; } = string.Empty;

        public string SourceText { get; init; } = string.Empty;

        public string InputPath { get; init; } = string.Empty;

        public string EventType { get; init; } = string.Empty;

        public string ApplicationName { get; init; } = string.Empty;

        public string ApplicationPath { get; init; } = string.Empty;

        public string EventTimeLocal { get; init; } = string.Empty;

        public string ProcessArchitecture { get; init; } = string.Empty;

        public string ExceptionCode { get; init; } = string.Empty;

        public string ExceptionName { get; init; } = string.Empty;

        public string ExceptionCategory { get; init; } = string.Empty;

        public string FaultingModule { get; init; } = string.Empty;

        public string FaultingModulePath { get; init; } = string.Empty;

        public string ModuleOffset { get; init; } = string.Empty;

        public string Headline { get; init; } = string.Empty;

        public string Diagnosis { get; init; } = string.Empty;

        public string Suggestion { get; init; } = string.Empty;

        public string Severity { get; init; } = string.Empty;

        public int InspectedModuleCount { get; init; }

        public int FindingCount { get; init; }

        public List<CoreFixCrashFindingDto> Findings { get; init; } = new();

        public List<string> Recommendations { get; init; } = new();
    }

    internal sealed class CoreFixCrashFindingDto
    {
        public string Code { get; init; } = string.Empty;

        public string Severity { get; init; } = string.Empty;

        public string Title { get; init; } = string.Empty;

        public string? Subject { get; init; }

        public string Detail { get; init; } = string.Empty;

        public string? Remediation { get; init; }
    }

    internal sealed class CoreFixCandidateDto
    {
        public string FileName { get; init; } = string.Empty;

        public string FullPath { get; init; } = string.Empty;

        public long SizeBytes { get; init; }

        public string Directory { get; init; } = string.Empty;

        public bool IsSelected { get; init; }
    }

    /// <summary>Flat projection of one <see cref="DependencyFinding"/>.</summary>
    internal sealed class CoreFixFindingItemDto
    {
        public bool ResolutionUnverified { get; init; }
        public string DllName { get; init; } = string.Empty;

        public string Status { get; init; } = string.Empty;

        public string StatusTitle { get; init; } = string.Empty;

        public string StatusText { get; init; } = string.Empty;

        public string ExpectedArchitecture { get; init; } = string.Empty;

        public string FoundArchitecture { get; init; } = string.Empty;

        public string? ResolvedPath { get; init; }

        public bool IsLocalFile { get; init; }

        public bool IsDelayLoad { get; init; }

        public bool HasProblem { get; init; }

        public bool CanQuarantine { get; init; }

        public bool CanRestoreQuarantine { get; init; }

        public string? QuarantineRestorePath { get; init; }

        public List<string>? MissingExports { get; init; }

        public string? ShadowedSystemPath { get; init; }

        public bool AlsoNeedsRuntimeRepair { get; init; }

        public string DetailText { get; init; } = string.Empty;

        public string RemediationText { get; init; } = string.Empty;

        public List<string> RequiredBy { get; init; } = new();

        public CoreFixRuntimePackageDto? Runtime { get; init; }
    }

    internal sealed class CoreFixRuntimePackageDto
    {
        public string Id { get; init; } = string.Empty;

        public string FamilyName { get; init; } = string.Empty;

        public string Guidance { get; init; } = string.Empty;

        public string? WingetIdX86 { get; init; }

        public string? WingetIdX64 { get; init; }

        public string? DownloadUrlX86 { get; init; }

        public string? DownloadUrlX64 { get; init; }

        public string? DirectDownloadUrlX86 { get; init; }

        public string? DirectDownloadUrlX64 { get; init; }

        public string? InstallerFileNameX86 { get; init; }

        public string? InstallerFileNameX64 { get; init; }

        public string? SilentInstallArgs { get; init; }

        public string? InfoOrManualUrl { get; init; }

        public bool SupportsSilentInstall { get; init; }

        public bool IsQuarantineAdvisory { get; init; }
    }

    /// <summary>Flat projection of one <see cref="InstalledRuntime"/> row.</summary>
    internal sealed class CoreFixRuntimeItemDto
    {
        public string Name { get; init; } = string.Empty;

        public string Architecture { get; init; } = string.Empty;

        public bool Installed { get; init; }

        public bool IsPrimary { get; init; }

        public string Detail { get; init; } = string.Empty;

        public string Status { get; init; } = string.Empty;
    }

    /// <summary>Flat projection of an optional <see cref="LaunchMonitorResult"/>.</summary>
    internal sealed class CoreFixLaunchDto
    {
        public string ExecutablePath { get; init; } = string.Empty;

        public bool Started { get; init; }

        public bool StillRunning { get; init; }

        public string Headline { get; init; } = string.Empty;

        public string ExitCodeText { get; init; } = string.Empty;

        public string Severity { get; init; } = string.Empty;

        public long DurationMs { get; init; }

        public string Diagnosis { get; init; } = string.Empty;

        public string Suggestion { get; init; } = string.Empty;

        public string? Error { get; init; }

        public int LoadedModuleCount { get; init; }

        public List<string> LoadedModules { get; init; } = new();
    }
}

internal static class DiagnosticReportServiceExtensions
{
    public static string ToListCountText(this int value) => value.ToString(CultureInfo.InvariantCulture);
}

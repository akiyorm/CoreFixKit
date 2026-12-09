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
/// Builds deterministic, human-readable (.txt) and machine-readable (.json) diagnostic
/// reports for the DeleteFix lock scans and the CoreFixLib PE dependency audits.
///
/// Serialization safety: the live models carry WPF <c>ImageSource</c> icons, frozen
/// <c>Brush</c> instances and raw <c>IntPtr</c> handles. None of them is ever handed to
/// <see cref="JsonSerializer"/>; only the flat, primitive-only DTOs declared in this file
/// are serialized.
/// </summary>
public static class DiagnosticReportService
{
    private const string SchemaVersion = "1.0";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    private const int SeparatorWidth = 80;

    // ================================================================== DeleteFix: text

    /// <summary>Plain-text diagnostic report for one DeleteFix lock scan.</summary>
    public static string BuildDeleteFixTextReport(
        ScanResult result,
        string targetPath,
        bool isAdmin,
        string privilegeText)
    {
        ArgumentNullException.ThrowIfNull(result);

        string target = FirstNonEmpty(result.TargetPath, targetPath);
        var builder = new StringBuilder(4096);

        AppendTitle(builder, "COREFIXKIT · DELETEFIX — FILE LOCK DIAGNOSTIC REPORT");

        AppendKeyValue(builder, "Product", AppInfo.ProductName);
        AppendKeyValue(builder, "App version", AppInfo.AppVersion);
        AppendKeyValue(builder, "Schema version", SchemaVersion);
        AppendKeyValue(builder, "Generated (UTC)", UtcTimestamp());
        AppendKeyValue(builder, "Generated (local)", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Machine", Environment.MachineName);
        AppendKeyValue(builder, "OS", OsDescription());
        AppendKeyValue(builder, "Administrator", isAdmin ? "Yes" : "No");
        AppendKeyValue(builder, "Privileges", FirstNonEmpty(privilegeText, "unknown"));

        AppendSection(builder, "TARGET & SCAN METADATA");
        AppendKeyValue(builder, "Target path", Dash(target));
        AppendKeyValue(builder, "Target exists", YesNo(result.TargetExists));
        AppendKeyValue(builder, "Target type", result.TargetIsDirectory ? "Directory" : "File");
        AppendKeyValue(builder, "Probe locked", result.ProbeLocked
            ? "Yes — " + result.ProbeErrorText
            : "No — the target opens exclusively");
        AppendKeyValue(builder, "Files scanned", result.FilesScanned.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Scan duration", DurationText(result.Duration));
        AppendKeyValue(builder, "Scan layers", string.Join(", ", ScanLayers(result)));
        AppendKeyValue(builder, "Lock owners", result.Processes.Count.ToString(CultureInfo.InvariantCulture));

        if (result.Warnings.Count > 0)
        {
            builder.AppendLine();
            builder.AppendLine("Warnings:");
            foreach (string warning in result.Warnings)
            {
                builder.Append("  · ").AppendLine(warning);
            }
        }

        AppendSection(builder, "LOCK OWNERS");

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
                if (index > 1)
                {
                    builder.AppendLine();
                }

                builder.Append('[').Append(index.ToString(CultureInfo.InvariantCulture)).Append("] ")
                    .Append(FirstNonEmpty(process.DisplayName, process.ProcessName))
                    .Append("  ·  PID ").Append(process.ProcessId.ToString(CultureInfo.InvariantCulture))
                    .Append("  ·  ").Append(process.SessionText)
                    .Append("  ·  ").AppendLine(process.RiskLabel);

                AppendKeyValue(builder, "Process name", Dash(process.ProcessName));
                AppendKeyValue(builder, "Display name", Dash(process.DisplayName));
                AppendKeyValue(builder, "Executable", process.ExecutablePathText);
                AppendKeyValue(builder, "Session", process.SessionText);
                AppendKeyValue(builder, "Window title", process.WindowTitleText);
                AppendKeyValue(builder, "Detection method", process.MethodText);
                AppendKeyValue(builder, "Lock reason", process.LockReasonText);
                AppendKeyValue(builder, "Protection", process.IsProtected
                    ? "PROTECTED — " + process.CriticalBadgeText
                    : "None — destructive actions allowed");
                AppendKeyValue(builder, "Capabilities", CapabilityText(process));
                AppendKeyValue(builder, "Handle count", process.SourceHandles.Count.ToString(CultureInfo.InvariantCulture));

                AppendList(builder, "Locked files", process.LockedFiles.OrderBy(path => path, StringComparer.OrdinalIgnoreCase));
                AppendList(builder, "Handle evidence", process.HandleDetails);
                AppendList(builder, "Loaded modules", process.LoadedModules);
                AppendList(builder, "Working directories", process.WorkingDirectories);
                AppendList(builder, "Services", process.Services.Select(service => service.Label));
            }
        }

        AppendSection(builder, "SUMMARY");
        AppendKeyValue(builder, "Total lock owners", result.Processes.Count.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Protected owners", result.Processes.Count(info => info.IsProtected).ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "File handle owners", result.Processes.Count(info => info.HasFileHandleLock).ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Module-only owners", result.Processes.Count(info => info.IsLoadedModuleOnly).ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Working directory owners", result.Processes.Count(info => info.CwdDetected).ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Service-attributed owners", result.Processes.Count(info => info.HasServices).ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Closable handle owners", result.Processes.Count(info => info.CanCloseHandle).ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Result", result.HasLocks
            ? "The target is locked by the processes listed above."
            : "No lock owners found for the target.");

        AppendFooter(builder);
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
            SchemaVersion = SchemaVersion,
            Product = AppInfo.ProductName,
            AppVersion = AppInfo.AppVersion,
            GeneratedAtUtc = UtcTimestamp(),
            MachineName = Environment.MachineName,
            OsVersion = OsDescription(),
            IsAdministrator = isAdmin,
            PrivilegeStatus = FirstNonEmpty(privilegeText, "unknown"),
            TargetPath = FirstNonEmpty(result.TargetPath, targetPath),
            TargetExists = result.TargetExists,
            TargetIsDirectory = result.TargetIsDirectory,
            ProbeLocked = result.ProbeLocked,
            FilesScanned = result.FilesScanned,
            ScanDurationMs = (long)Math.Round(result.Duration.TotalMilliseconds, MidpointRounding.AwayFromZero),
            DeepScanPerformed = result.DeepScanPerformed,
            ModuleScanPerformed = result.ModuleScanPerformed,
            CwdScanPerformed = result.CwdScanPerformed,
            ServiceScanPerformed = result.ServiceScanPerformed,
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

    /// <summary>Plain-text diagnostic report for one CoreFixLib PE dependency audit.</summary>
    public static string BuildCoreFixTextReport(DependencyAuditResult result, LaunchMonitorResult? launchResult = null)
    {
        ArgumentNullException.ThrowIfNull(result);

        var builder = new StringBuilder(8192);

        AppendTitle(builder, "COREFIXKIT · COREFIXLIB — PE DEPENDENCY DIAGNOSTIC REPORT");

        AppendKeyValue(builder, "Product", AppInfo.ProductName);
        AppendKeyValue(builder, "App version", AppInfo.AppVersion);
        AppendKeyValue(builder, "Schema version", SchemaVersion);
        AppendKeyValue(builder, "Generated (UTC)", UtcTimestamp());
        AppendKeyValue(builder, "Generated (local)", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Machine", Environment.MachineName);
        AppendKeyValue(builder, "OS", OsDescription());

        AppendSection(builder, "TARGET BINARY METADATA");
        AppendKeyValue(builder, "Input path", Dash(result.InputPath));
        AppendKeyValue(builder, "Input type", result.InputIsDirectory ? "Directory" : "File");
        AppendKeyValue(builder, "Target executable", Dash(result.TargetExecutable));
        AppendKeyValue(builder, "Audit status", result.Success ? "Success" : "Failed");
        AppendKeyValue(builder, "Error", Dash(result.Error));
        AppendKeyValue(builder, "Architecture", result.TargetImage?.ArchitectureText ?? "unknown");
        AppendKeyValue(builder, "Subsystem", result.TargetImage?.SubsystemText ?? "unknown");
        AppendKeyValue(builder, "Machine", result.TargetImage?.MachineText ?? "unknown");
        AppendKeyValue(builder, "Image base", result.TargetImage is null
            ? "unknown"
            : "0x" + result.TargetImage.ImageBase.ToString("X", CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "File size", result.TargetImage is null
            ? "unknown"
            : FormatSize(result.TargetImage.FileSize));
        AppendKeyValue(builder, "Managed assembly", result.TargetImage is null
            ? "unknown"
            : YesNo(result.TargetImage.IsManaged));
        AppendKeyValue(builder, "Executable candidates", result.ExecutableCandidates.Count.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Scan duration", DurationText(result.Duration));

        AppendSection(builder, "SUMMARY COUNTS");
        AppendKeyValue(builder, "Imported modules", result.ImportCount.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Local dependencies", result.LocalDependencyCount.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Virtual API sets", result.ApiSetCount.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Problem findings", result.ProblemCount.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Missing", result.MissingCount.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Architecture mismatch", result.MismatchCount.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Corrupted images", result.CorruptCount.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Delay-load imports", result.DelayLoadCount.ToString(CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Delay-load issues", result.DelayLoadProblemCount.ToString(CultureInfo.InvariantCulture));

        AppendSection(builder, "DEPENDENCY FINDINGS");

        List<DependencyFinding> problems = result.Findings
            .Where(finding => finding.HasProblem)
            .OrderBy(finding => finding.Status)
            .ThenBy(finding => finding.DllName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        List<DependencyFinding> resolved = result.Findings
            .Where(finding => !finding.HasProblem)
            .OrderBy(finding => finding.DllName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (problems.Count == 0)
        {
            builder.AppendLine("No missing, mismatched or corrupted dependency was detected.");
        }
        else
        {
            builder.AppendLine(problems.Count.ToString(CultureInfo.InvariantCulture) + " problem finding(s):");
            builder.AppendLine();

            foreach (DependencyFinding finding in problems)
            {
                AppendFinding(builder, finding, "PROBLEM");
            }
        }

        if (resolved.Count > 0)
        {
            builder.AppendLine();
            builder.AppendLine(resolved.Count.ToString(CultureInfo.InvariantCulture) + " resolved module(s):");
            builder.AppendLine();

            foreach (DependencyFinding finding in resolved)
            {
                AppendFinding(builder, finding, "RESOLVED");
            }
        }

        AppendSection(builder, "INSTALLED RUNTIMES INVENTORY");

        if (result.InstalledRuntimes.Count == 0)
        {
            builder.AppendLine("No redistributable inventory was produced for this audit.");
        }
        else
        {
            foreach (InstalledRuntime runtime in result.InstalledRuntimes)
            {
                builder.Append("  · ").Append(runtime.RowText)
                    .Append("  ·  [").Append(runtime.StatusText).Append(']')
                    .AppendLine();
                builder.Append("      ").AppendLine(Dash(runtime.Detail));
            }
        }

        if (launchResult is not null)
        {
            AppendSection(builder, "LAUNCH MONITOR RESULT");
            AppendKeyValue(builder, "Executable", Dash(launchResult.ExecutablePath));
            AppendKeyValue(builder, "Started", YesNo(launchResult.Started));
            AppendKeyValue(builder, "Headline", Dash(launchResult.Headline));
            AppendKeyValue(builder, "Exit code", launchResult.ExitCodeText);
            AppendKeyValue(builder, "Still running", YesNo(launchResult.StillRunning));
            AppendKeyValue(builder, "Severity", Dash(launchResult.Severity));
            AppendKeyValue(builder, "Observed for", launchResult.DurationText);
            AppendKeyValue(builder, "Diagnosis", Dash(launchResult.Diagnosis));
            AppendKeyValue(builder, "Suggestion", Dash(launchResult.Suggestion));
            AppendList(builder, "Loaded modules", launchResult.LoadedModules);
            AppendKeyValue(builder, "Error", Dash(launchResult.Error));
        }

        AppendFooter(builder);
        return builder.ToString();
    }

    // ================================================================== CoreFix: JSON

    /// <summary>Indented UTF-8-safe JSON report for one CoreFixLib PE dependency audit.</summary>
    public static string BuildCoreFixJsonReport(DependencyAuditResult result, LaunchMonitorResult? launchResult = null)
    {
        ArgumentNullException.ThrowIfNull(result);

        List<DependencyFinding> ordered = result.Findings
            .OrderBy(finding => finding.HasProblem ? 0 : 1)
            .ThenBy(finding => finding.Status)
            .ThenBy(finding => finding.DllName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var dto = new CoreFixReportDto
        {
            SchemaVersion = SchemaVersion,
            Product = AppInfo.ProductName,
            AppVersion = AppInfo.AppVersion,
            GeneratedAtUtc = UtcTimestamp(),
            MachineName = Environment.MachineName,
            OsVersion = OsDescription(),
            InputPath = result.InputPath,
            TargetExecutable = result.TargetExecutable,
            Success = result.Success,
            Error = string.IsNullOrWhiteSpace(result.Error) ? null : result.Error,
            Architecture = result.TargetImage?.ArchitectureText ?? "unknown",
            Subsystem = result.TargetImage?.SubsystemText ?? "unknown",
            ScanDurationMs = (long)Math.Round(result.Duration.TotalMilliseconds, MidpointRounding.AwayFromZero),
            ImportCount = result.ImportCount,
            LocalDependencyCount = result.LocalDependencyCount,
            ApiSetCount = result.ApiSetCount,
            ProblemCount = result.ProblemCount,
            MissingCount = result.MissingCount,
            MismatchCount = result.MismatchCount,
            CorruptCount = result.CorruptCount,
            DelayLoadCount = result.DelayLoadCount,
            DelayLoadProblemCount = result.DelayLoadProblemCount,
            Findings = ordered.Select(ToFindingDto).ToList(),
            InstalledRuntimes = result.InstalledRuntimes
                .Select(runtime => new CoreFixRuntimeItemDto
                {
                    Name = runtime.Name,
                    Detail = runtime.Detail,
                    Status = runtime.StatusText
                })
                .ToList(),
            LaunchMonitor = launchResult is null
                ? null
                : new CoreFixLaunchDto
                {
                    Headline = launchResult.Headline,
                    ExitCodeText = launchResult.ExitCodeText,
                    Severity = launchResult.Severity,
                    Diagnosis = launchResult.Diagnosis,
                    Suggestion = launchResult.Suggestion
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
        DetectionMethod = info.MethodText,
        LockReason = info.LockReasonText,
        IsProtected = info.IsProtected,
        HasFileHandleLock = info.HasFileHandleLock,
        LoadedModuleDetected = info.LoadedModuleDetected,
        CwdDetected = info.CwdDetected,
        HandleCount = info.SourceHandles.Count,
        HandleDetails = info.HandleDetails.ToList(),
        LockedFiles = info.LockedFiles.OrderBy(path => path, StringComparer.OrdinalIgnoreCase).ToList(),
        Services = info.Services.Select(service => service.Label).ToList()
    };

    private static CoreFixFindingItemDto ToFindingDto(DependencyFinding finding) => new()
    {
        DllName = finding.DllName,
        Status = finding.Status.ToString(),
        ExpectedArchitecture = ArchitectureText(finding.ExpectedArchitecture),
        FoundArchitecture = ArchitectureText(finding.FoundArchitecture),
        ResolvedPath = string.IsNullOrWhiteSpace(finding.ResolvedPath) ? null : finding.ResolvedPath,
        IsLocalFile = finding.IsLocalFile,
        IsDelayLoad = finding.IsDelayLoad,
        HasProblem = finding.HasProblem,
        DetailText = finding.DetailText,
        RemediationText = finding.RemediationText,
        RequiredBy = finding.RequiredBy.OrderBy(name => name, StringComparer.OrdinalIgnoreCase).ToList()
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

    private const int LabelWidth = 26;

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
        builder.AppendLine(items.Count.ToString(CultureInfo.InvariantCulture) + " entr" + (items.Count == 1 ? "y" : "ies") + ":");

        foreach (string item in items)
        {
            builder.Append("  · ").AppendLine(item);
        }
    }

    private static void AppendFinding(StringBuilder builder, DependencyFinding finding, string tag)
    {
        builder.Append('[').Append(tag).Append("] ");

        // Distinguish eager startup blockers from on-demand delay-load dependencies.
        if (finding.IsDelayLoad)
        {
            builder.Append("[Delay-Load] ");
        }

        builder.Append(finding.DllName)
            .Append("  ·  ")
            .AppendLine(finding.StatusText);

        AppendKeyValue(builder, "Status title", finding.StatusTitle);
        AppendKeyValue(builder, "Expected arch", ArchitectureText(finding.ExpectedArchitecture));
        AppendKeyValue(builder, "Found arch", ArchitectureText(finding.FoundArchitecture));
        AppendKeyValue(builder, "Resolved path", Dash(finding.ResolvedPath));
        AppendKeyValue(builder, "Local file", YesNo(finding.IsLocalFile));
        AppendKeyValue(builder, "Detail", finding.DetailText);

        if (!string.IsNullOrWhiteSpace(finding.RemediationText))
        {
            AppendKeyValue(builder, "Remediation", finding.RemediationText);
        }

        if (finding.RequiredBy.Count > 0)
        {
            AppendKeyValue(builder, "Required by", string.Join(", ", finding.RequiredBy
                .OrderBy(name => name, StringComparer.OrdinalIgnoreCase)));
        }

        builder.AppendLine();
    }

    private static void AppendFooter(StringBuilder builder)
    {
        builder.AppendLine();
        builder.AppendLine(new string('=', SeparatorWidth));
        builder.AppendLine("End of report  ·  " + AppInfo.ProductName + " v" + AppInfo.AppVersion);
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

        return capabilities.Count == 0 ? "read-only (protected or exited)" : string.Join(", ", capabilities);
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
        public string SchemaVersion { get; init; } = "1.0";

        public string Product { get; init; } = "CoreFixKit";

        public string AppVersion { get; init; } = string.Empty;

        public string GeneratedAtUtc { get; init; } = string.Empty;

        public string MachineName { get; init; } = string.Empty;

        public string OsVersion { get; init; } = string.Empty;

        public bool IsAdministrator { get; init; }

        public string PrivilegeStatus { get; init; } = string.Empty;

        public string TargetPath { get; init; } = string.Empty;

        public bool TargetExists { get; init; }

        public bool TargetIsDirectory { get; init; }

        public bool ProbeLocked { get; init; }

        public int FilesScanned { get; init; }

        public long ScanDurationMs { get; init; }

        public bool DeepScanPerformed { get; init; }

        public bool ModuleScanPerformed { get; init; }

        public bool CwdScanPerformed { get; init; }

        public bool ServiceScanPerformed { get; init; }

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

        public string DetectionMethod { get; init; } = string.Empty;

        public string LockReason { get; init; } = string.Empty;

        public bool IsProtected { get; init; }

        public bool HasFileHandleLock { get; init; }

        public bool LoadedModuleDetected { get; init; }

        public bool CwdDetected { get; init; }

        public int HandleCount { get; init; }

        public List<string> HandleDetails { get; init; } = new();

        public List<string> LockedFiles { get; init; } = new();

        public List<string> Services { get; init; } = new();
    }

    /// <summary>Flat, primitive-only projection of a <see cref="DependencyAuditResult"/>.</summary>
    internal sealed class CoreFixReportDto
    {
        public string SchemaVersion { get; init; } = "1.0";

        public string Product { get; init; } = "CoreFixKit";

        public string AppVersion { get; init; } = string.Empty;

        public string GeneratedAtUtc { get; init; } = string.Empty;

        public string MachineName { get; init; } = string.Empty;

        public string OsVersion { get; init; } = string.Empty;

        public string InputPath { get; init; } = string.Empty;

        public string TargetExecutable { get; init; } = string.Empty;

        public bool Success { get; init; }

        public string? Error { get; init; }

        public string Architecture { get; init; } = string.Empty;

        public string Subsystem { get; init; } = string.Empty;

        public long ScanDurationMs { get; init; }

        public int ImportCount { get; init; }

        public int LocalDependencyCount { get; init; }

        public int ApiSetCount { get; init; }

        public int ProblemCount { get; init; }

        public int MissingCount { get; init; }

        public int MismatchCount { get; init; }

        public int CorruptCount { get; init; }

        public int DelayLoadCount { get; init; }

        public int DelayLoadProblemCount { get; init; }

        public List<CoreFixFindingItemDto> Findings { get; init; } = new();

        public List<CoreFixRuntimeItemDto> InstalledRuntimes { get; init; } = new();

        public CoreFixLaunchDto? LaunchMonitor { get; init; }
    }

    /// <summary>Flat projection of one <see cref="DependencyFinding"/>.</summary>
    internal sealed class CoreFixFindingItemDto
    {
        public string DllName { get; init; } = string.Empty;

        public string Status { get; init; } = string.Empty;

        public string ExpectedArchitecture { get; init; } = string.Empty;

        public string FoundArchitecture { get; init; } = string.Empty;

        public string? ResolvedPath { get; init; }

        public bool IsLocalFile { get; init; }

        public bool IsDelayLoad { get; init; }

        public bool HasProblem { get; init; }

        public string DetailText { get; init; } = string.Empty;

        public string RemediationText { get; init; } = string.Empty;

        public List<string> RequiredBy { get; init; } = new();
    }

    /// <summary>Flat projection of one <see cref="InstalledRuntime"/> row.</summary>
    internal sealed class CoreFixRuntimeItemDto
    {
        public string Name { get; init; } = string.Empty;

        public string Detail { get; init; } = string.Empty;

        public string Status { get; init; } = string.Empty;
    }

    /// <summary>Flat projection of an optional <see cref="LaunchMonitorResult"/>.</summary>
    internal sealed class CoreFixLaunchDto
    {
        public string Headline { get; init; } = string.Empty;

        public string ExitCodeText { get; init; } = string.Empty;

        public string Severity { get; init; } = string.Empty;

        public string Diagnosis { get; init; } = string.Empty;

        public string Suggestion { get; init; } = string.Empty;
    }
}

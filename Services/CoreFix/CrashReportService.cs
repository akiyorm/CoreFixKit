using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using WhyCantIDelete.Models.CoreFix;
using WhyCantIDelete.Services;

namespace WhyCantIDelete.Services.CoreFix;

/// <summary>
/// Renders CrashFix results as a Process Monitor-style text report and as the versioned
/// CoreFix JSON payload. Every key and every fixed string is en-US so the payload can be
/// consumed directly by English-language support tooling.
/// </summary>
public static class CrashReportService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    private const int SeparatorWidth = 100;
    private const int LabelWidth = 30;

    // ------------------------------------------------------------------ text

    public static string BuildTextReport(CrashAnalysisResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        var builder = new StringBuilder(8192);

        builder.AppendLine(new string('=', SeparatorWidth));
        builder.AppendLine("COREFIXKIT · CRASHFIX — CRASH FORENSICS REPORT (WER / MINIDUMP / LIVE)");
        builder.AppendLine(new string('=', SeparatorWidth));
        builder.AppendLine();

        AppendSection(builder, "HOST / ENVIRONMENT");
        AppendKeyValue(builder, "Product", AppInfo.ProductName);
        AppendKeyValue(builder, "App version", AppInfo.AppVersion);
        AppendKeyValue(builder, "Report schema", CoreFixSchema.Version);
        AppendKeyValue(builder, "Generated (UTC)", DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Generated (local)", DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss zzz", CultureInfo.InvariantCulture));
        AppendKeyValue(builder, "Machine", Environment.MachineName);
        AppendKeyValue(builder, "OS", RuntimeInformation.OSDescription.Trim());
        AppendKeyValue(builder, "Administrator", ProcessInspector.IsAdministrator ? "Yes" : "No");

        AppendSection(builder, "INPUT");
        AppendKeyValue(builder, "Source", result.SourceText);
        AppendKeyValue(builder, "Input path", Dash(result.InputPath));
        AppendKeyValue(builder, "Event type", Dash(result.EventType));
        AppendKeyValue(builder, "Report identifier", Dash(result.ReportId));
        AppendKeyValue(builder, "Analysis duration", result.DurationText);

        AppendSection(builder, "CRASH SIGNATURE");
        AppendKeyValue(builder, "Application", Dash(result.ApplicationName));
        AppendKeyValue(builder, "Application path", Dash(result.ApplicationPath));
        AppendKeyValue(builder, "Application version", Dash(result.ApplicationVersion));
        AppendKeyValue(builder, "Event time (local)", result.EventTimeText);
        AppendKeyValue(builder, "Process architecture", result.ProcessArchitectureText);
        AppendKeyValue(builder, "Exception code", result.ExceptionCodeText);
        AppendKeyValue(builder, "Exception name", Dash(result.ExceptionName));
        if (!string.IsNullOrWhiteSpace(result.AccessType))
        {
            AppendKeyValue(builder, "Access type", result.AccessType);
        }

        AppendKeyValue(builder, "Accessed address", result.AccessAddressText);
        AppendKeyValue(builder, "Instruction address", result.ExceptionAddress is ulong address ? "0x" + address.ToString("X") : "—");
        AppendKeyValue(builder, "Partial evidence", result.IsPartial.ToString());
        foreach (string warning in result.EvidenceWarnings) AppendKeyValue(builder, "Evidence warning", warning);
        AppendKeyValue(builder, "Thread id", result.ThreadText);
        AppendKeyValue(builder, "Faulting module", result.FaultingModuleText);
        AppendKeyValue(builder, "Faulting module path", Dash(result.FaultingModulePath));
        AppendKeyValue(builder, "Faulting module version", Dash(result.FaultingModuleVersion));
        AppendKeyValue(builder, "Faulting module base", result.FaultingModuleBase is null
            ? "—"
            : "0x" + result.FaultingModuleBase.Value.ToString("X"));
        AppendKeyValue(builder, "Module offset", result.ModuleOffsetText);

        if (result.IsKernelDump)
        {
            AppendSection(builder, "KERNEL DUMP");
            AppendKeyValue(builder, "Dump kind", Dash(result.DumpKindText));
            AppendKeyValue(builder, "Kernel build", Dash(result.KernelBuildText));
            AppendKeyValue(builder, "Recorded drivers", result.KernelModuleCount.ToString(CultureInfo.InvariantCulture));
            AppendKeyValue(builder, "Bugcheck parameters", result.BugCheckParametersText);
            if (!string.IsNullOrWhiteSpace(result.KernelReaderNote))
            {
                AppendKeyValue(builder, "Reader note", result.KernelReaderNote);
            }

            if (result.StackHits.Count > 0)
            {
                AppendKeyValue(builder, "Kernel stack", string.Join(", ", result.StackHits.Take(10).Select(hit => hit.Text)));
            }
        }

        AppendSection(builder, "ASSESSMENT");
        AppendKeyValue(builder, "Severity", result.Severity.ToUpperInvariant());
        AppendKeyValue(builder, "Category", Dash(result.Category));
        AppendKeyValue(builder, "Headline", Dash(result.Headline));
        AppendKeyValue(builder, "Diagnosis", Dash(result.Diagnosis));
        AppendKeyValue(builder, "Suggestion", Dash(result.Suggestion));
        AppendKeyValue(builder, "Error", Dash(result.Error));

        AppendSection(builder, "MODULE INSPECTION (" + result.Modules.Count.ToString(CultureInfo.InvariantCulture) + ")");

        if (result.Modules.Count == 0)
        {
            builder.AppendLine("  (the crash record did not expose a module list)");
        }
        else
        {
            foreach (CrashModuleInfo module in result.OrderedModules)
            {
                string marker = module.IsFaulting ? "[FAULTING] " : module.IsLocalOverlay ? "[LOCAL]    " : "           ";
                builder.AppendLine("  " + marker + Dash(module.Name) + "  ·  " + module.ArchitectureText +
                                   "  ·  " + module.SizeText);
                builder.AppendLine("      Path     : " + Dash(module.Path));
                if (module.BaseAddress != 0)
                {
                    builder.AppendLine("      Base     : " + module.BaseOffsetText +
                                       (module.SizeOfImage == 0 ? string.Empty : "  ·  size " + module.SizeOfImage.ToString(CultureInfo.InvariantCulture) + " bytes"));
                }

                if (!string.IsNullOrWhiteSpace(module.ShadowedSystemPath))
                {
                    builder.AppendLine("      Shadowed : " + module.ShadowedSystemPath);
                }

                builder.AppendLine("      Evidence : " + module.EvidenceText);
            }
        }

        AppendSection(builder, "FINDINGS (" + result.Findings.Count.ToString(CultureInfo.InvariantCulture) + ")");

        if (result.Findings.Count == 0)
        {
            builder.AppendLine("  (none)");
        }
        else
        {
            int index = 0;
            foreach (CrashFinding finding in result.Findings)
            {
                index++;
                builder.AppendLine($"  Event[{index}] {finding.SeverityText} · {finding.Code} · {finding.Title}");
                if (!string.IsNullOrWhiteSpace(finding.Subject))
                {
                    builder.AppendLine("      Subject : " + finding.Subject);
                }

                builder.AppendLine("      Detail  : " + Dash(finding.Detail));
                if (finding.HasRemediation)
                {
                    builder.AppendLine("      Fix     : " + finding.RemediationText);
                }
            }
        }

        AppendSection(builder, "RECOMMENDATIONS");

        if (result.Recommendations.Count == 0)
        {
            builder.AppendLine("  (none)");
        }
        else
        {
            for (int i = 0; i < result.Recommendations.Count; i++)
            {
                builder.AppendLine("  " + (i + 1).ToString(CultureInfo.InvariantCulture) + ". " + result.Recommendations[i]);
            }
        }

        builder.AppendLine();
        builder.AppendLine(new string('-', SeparatorWidth));
        builder.AppendLine("End of report  ·  " + AppInfo.ProductName + " v" + AppInfo.AppVersion +
                           "  ·  schema " + CoreFixSchema.Version);
        builder.AppendLine(new string('-', SeparatorWidth));

        return builder.ToString();
    }

    // ------------------------------------------------------------------ JSON

    /// <summary>Versioned CoreFix JSON payload for one crash analysis (schema 1.2, en-US).</summary>
    public static string BuildJsonReport(CrashAnalysisResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        var payload = new
        {
            schemaVersion = CoreFixSchema.Version,
            reportType = CoreFixSchema.CrashAnalysisReportType,
            product = AppInfo.ProductName,
            appVersion = AppInfo.AppVersion,
            generatedAtUtc = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
            generatedAtLocal = DateTime.Now.ToString("o", CultureInfo.InvariantCulture),
            host = new
            {
                machineName = Environment.MachineName,
                userName = SafeUserName(),
                osVersion = RuntimeInformation.OSDescription.Trim(),
                is64BitOperatingSystem = Environment.Is64BitOperatingSystem,
                is64BitProcess = Environment.Is64BitProcess,
                isAdministrator = ProcessInspector.IsAdministrator
            },
            success = result.Success,
            error = string.IsNullOrWhiteSpace(result.Error) ? null : result.Error,
            input = new
            {
                path = result.InputPath,
                source = result.Source.ToString(),
                sourceText = result.SourceText,
                eventType = result.EventType,
                reportId = string.IsNullOrWhiteSpace(result.ReportId) ? null : result.ReportId,
                durationMs = (long)Math.Round(result.Duration.TotalMilliseconds, MidpointRounding.AwayFromZero)
            },
            crash = new
            {
                applicationName = result.ApplicationName,
                applicationPath = result.ApplicationPath,
                applicationVersion = result.ApplicationVersion,
                eventTimeUtc = result.EventTimeUtc?.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
                eventTimeLocal = result.EventTimeText,
                processArchitecture = result.ProcessArchitectureText,
                exceptionCode = result.ExceptionCode is null ? null : result.ExceptionCodeText,
                exceptionCodeValue = result.ExceptionCode,
                exceptionName = result.ExceptionName,
                exceptionCategory = result.Category,
                exceptionOffset = result.ExceptionOffset,
                exceptionAddress = result.ExceptionAddress,
                accessAddress = result.AccessAddress,
                rawExitCode = result.RawExitCode,
                stillRunning = result.StillRunning,
                partial = result.IsPartial,
                evidenceWarnings = result.EvidenceWarnings.ToArray(),
                threadId = result.ThreadId,
                accessType = string.IsNullOrWhiteSpace(result.AccessType) ? null : result.AccessType,
                faultingModule = string.IsNullOrWhiteSpace(result.FaultingModuleName) ? null : result.FaultingModuleName,
                faultingModulePath = string.IsNullOrWhiteSpace(result.FaultingModulePath) ? null : result.FaultingModulePath,
                faultingModuleVersion = string.IsNullOrWhiteSpace(result.FaultingModuleVersion) ? null : result.FaultingModuleVersion,
                faultingModuleTimeDateStamp = result.FaultingModuleTimeDateStamp,
                faultingModuleBase = result.FaultingModuleBase,
                faultingModuleOffset = result.FaultingModuleOffset,
                kernelDump = result.IsKernelDump
                    ? new
                    {
                        dumpKind = result.DumpKindText,
                        kernelBuild = result.KernelBuildText,
                        recordedDriverCount = result.KernelModuleCount,
                        bugcheckParameters = result.BugCheckParameters.ToArray(),
                        readerNote = string.IsNullOrWhiteSpace(result.KernelReaderNote) ? null : result.KernelReaderNote,
                        stack = result.StackHits.Select(hit => new
                        {
                            driver = hit.DriverName,
                            offset = "0x" + hit.Offset.ToString("X", CultureInfo.InvariantCulture)
                        }).ToArray()
                    }
                    : null,
                headline = result.Headline,
                diagnosis = result.Diagnosis,
                suggestion = result.Suggestion,
                severity = result.Severity
            },
            modules = result.OrderedModules.Select(module => new
            {
                name = module.Name,
                path = string.IsNullOrWhiteSpace(module.Path) ? null : module.Path,
                faulting = module.IsFaulting,
                diskIdentityVerified = module.IsDiskIdentityVerified,
                recordedVersion = module.RecordedVersion,
                currentVersion = module.CurrentVersion,
                recordedTimeDateStamp = module.RecordedTimeDateStamp,
                currentTimeDateStamp = module.CurrentTimeDateStamp,
                baseAddress = module.BaseAddress == 0 ? (ulong?)null : module.BaseAddress,
                sizeOfImage = module.SizeOfImage == 0 ? (uint?)null : module.SizeOfImage,
                fileSizeBytes = module.FileSizeBytes,
                exists = module.FileExists,
                validImage = module.IsValidImage,
                architecture = module.ArchitectureText,
                managed = module.IsManaged,
                systemModule = module.IsSystemModule,
                localOverlay = module.IsLocalOverlay,
                shadowedSystemPath = module.ShadowedSystemPath,
                evidence = module.EvidenceText
            }).ToArray(),
            findings = result.Findings.Select(finding => new
            {
                code = finding.Code,
                severity = finding.Severity,
                title = finding.Title,
                subject = string.IsNullOrWhiteSpace(finding.Subject) ? null : finding.Subject,
                detail = finding.Detail,
                remediation = finding.Remediation,
                runtime = finding.Runtime is null ? null : new
                {
                    id = finding.Runtime.Id,
                    family = finding.Runtime.FamilyName,
                    wingetId = finding.Runtime.WingetId(finding.Architecture),
                    wingetCommand = DiagnosticRunner.BuildWingetCommand(finding.Runtime.WingetId(finding.Architecture)),
                    officialPage = finding.Runtime.DownloadUrl(finding.Architecture),
                    directDownload = finding.Runtime.DirectDownloadUrl(finding.Architecture),
                    antivirusAdvisory = finding.Runtime.IsQuarantineAdvisory
                }
            }).ToArray(),
            recommendations = result.Recommendations.ToArray(),
            summary = new
            {
                moduleCount = result.Modules.Count,
                validatedModuleCount = result.Modules.Count(m => m.IsValidImage),
                localOverlayCount = result.Modules.Count(m => m.IsLocalOverlay),
                findingCount = result.Findings.Count,
                errorCount = result.ErrorCount,
                warningCount = result.WarningCount
            }
        };

        return JsonSerializer.Serialize(payload, JsonOptions);
    }

    /// <summary>Versioned CoreFix JSON payload for the recent-crash inventory (`--analyze-crash --list`).</summary>
    public static string BuildInventoryJson(IReadOnlyList<CrashRecord> records, int limit)
    {
        ArgumentNullException.ThrowIfNull(records);

        var payload = new
        {
            schemaVersion = CoreFixSchema.Version,
            reportType = CoreFixSchema.CrashListReportType,
            product = AppInfo.ProductName,
            appVersion = AppInfo.AppVersion,
            generatedAtUtc = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
            success = true,
            limit,
            count = records.Count,
            reports = records.Select(record => new
            {
                sourcePath = record.SourcePath,
                source = record.Source.ToString(),
                applicationName = record.ApplicationName,
                applicationPath = string.IsNullOrWhiteSpace(record.ApplicationPath) ? null : record.ApplicationPath,
                eventTimeLocal = record.EventTimeLocal?.ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture),
                exceptionCode = record.ExceptionCodeText,
                exceptionName = string.IsNullOrWhiteSpace(record.ExceptionName) ? null : record.ExceptionName,
                faultingModule = string.IsNullOrWhiteSpace(record.FaultingModule) ? null : record.FaultingModule,
                headline = record.Headline,
                severity = record.Severity
            }).ToArray()
        };

        return JsonSerializer.Serialize(payload, JsonOptions);
    }

    // ------------------------------------------------------------------ formatting helpers

    internal static string SafeUserName()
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

    private static string Dash(string? value) => string.IsNullOrWhiteSpace(value) ? "—" : value.Trim();

    private static void AppendSection(StringBuilder builder, string title)
    {
        builder.AppendLine();
        builder.AppendLine("-- " + title + " " + new string('-', Math.Max(0, SeparatorWidth - title.Length - 4)));
        builder.AppendLine();
    }

    private static void AppendKeyValue(StringBuilder builder, string label, string value)
    {
        builder.AppendLine("  " + label.PadRight(LabelWidth) + ": " + value);
    }
}

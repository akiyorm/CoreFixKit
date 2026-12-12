using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Runtime.InteropServices;
using WhyCantIDelete.Models.CoreFix;

namespace WhyCantIDelete.Services.CoreFix;

/// <summary>Headless --diagnose-pe JSON entry point.</summary>
public static class DiagnosticRunner
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public static int Run(string inputPath, string? explicitExe = null)
    {
        if (string.IsNullOrWhiteSpace(inputPath))
        {
            Write(new { schemaVersion = CoreFixSchema.Version, success = false, error = "Usage: CoreFixKit.exe --diagnose-pe <exe-or-folder>" });
            return 1;
        }

        try
        {
            var service = new DependencyAuditService();
            DependencyAuditResult result = service.Audit(inputPath, explicitExe);

            Write(BuildDiagnosePePayload(result));
            return result.Success ? 0 : 1;
        }
        catch (Exception ex)
        {
            Write(new
            {
                schemaVersion = CoreFixSchema.Version,
                success = false,
                inputPath,
                error = ex.GetType().Name + ": " + ex.Message
            });
            return 1;
        }
    }

    /// <summary>
    /// Headless --analyze-crash entry point for .wer reports and dumps.
    /// With no target (or <c>--list</c>) it returns the recent crash inventory.
    /// Use --monitor-exit for explicit executable launch monitoring.
    /// Every key and message is en-US and carries the versioned CoreFix schema.
    /// </summary>
    public static int RunAnalyzeCrash(string? target)
    {
        string? trimmed = target?.Trim().Trim('"');

        try
        {
            if (string.IsNullOrWhiteSpace(trimmed) ||
                string.Equals(trimmed, "--list", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(trimmed, "list", StringComparison.OrdinalIgnoreCase))
            {
                var inventoryService = new CrashAnalysisService();
                IReadOnlyList<CrashRecord> records = inventoryService.ScanRecentCrashes(CrashListLimit);

                WriteRaw(CrashReportService.BuildInventoryJson(records, CrashListLimit));
                return 0;
            }

            var service = new CrashAnalysisService();
            CrashAnalysisResult result = service.AnalyzeAsync(trimmed).GetAwaiter().GetResult();

            WriteRaw(CrashReportService.BuildJsonReport(result));
            return result.Success ? 0 : 1;
        }
        catch (Exception ex)
        {
            Write(new
            {
                schemaVersion = CoreFixSchema.Version,
                reportType = CoreFixSchema.CrashAnalysisReportType,
                success = false,
                inputPath = trimmed,
                error = ex.GetType().Name + ": " + ex.Message
            });
            return 1;
        }
    }

    private const int CrashListLimit = 25;

    /// <summary>
    /// Complete --diagnose-pe payload serialized exactly as the CLI emits it. Purely additive
    /// over the original schema: no existing key is renamed or removed.
    /// </summary>
    internal static string BuildDiagnosePeJson(DependencyAuditResult result)
        => JsonSerializer.Serialize(BuildDiagnosePePayload(result), Options);

    private static object BuildDiagnosePePayload(DependencyAuditResult result) => new
    {
        // CoreFixLib reports must carry the versioned CoreFix schema, exactly like the CrashFix
        // payloads and the exported UI report.
        schemaVersion = CoreFixSchema.Version,
        success = result.Success,
        error = result.Error,
        inputPath = result.InputPath,
        inputIsDirectory = result.InputIsDirectory,
        targetExecutable = result.TargetExecutable,
        target = result.TargetImage is null ? null : new
        {
            filePath = result.TargetImage.FilePath,
            valid = result.TargetImage.IsValid,
            partial = result.TargetImage.IsPartial,
            warnings = result.TargetImage.Warnings.ToArray(),
            error = result.TargetImage.Error,
            machine = result.TargetImage.MachineText,
            architecture = result.TargetImage.ArchitectureText,
            optionalMagic = "0x" + result.TargetImage.OptionalMagic.ToString("X4"),
            imageBase = "0x" + result.TargetImage.ImageBase.ToString("X"),
            subsystem = result.TargetImage.SubsystemText,
            fileSize = result.TargetImage.FileSize,
            managed = result.TargetImage.IsManaged,
            importCount = result.TargetImage.Imports.Count,
            importModules = result.TargetImage.ImportModules.ToArray(),
            delayLoadModules = result.TargetImage.DelayLoadModules.ToArray(),
            delayLoadCount = result.TargetImage.DelayLoadModules.Count
        },
        executableCandidates = result.ExecutableCandidates.Select(c => new
        {
            path = c.FullPath,
            fileName = c.FileName,
            sizeBytes = c.SizeBytes
        }).ToArray(),
        summary = new
        {
            importCount = result.ImportCount,
            localDependencyCount = result.LocalDependencyCount,
            apiSetCount = result.ApiSetCount,
            missingCount = result.MissingCount,
            architectureMismatchCount = result.MismatchCount,
            corruptedImageCount = result.CorruptCount,
            incompatibleDllCount = result.IncompatibleCount,
            problemCount = result.ProblemCount,
            delayLoadCount = result.DelayLoadCount,
            delayLoadProblemCount = result.DelayLoadProblemCount,
            durationMs = (long)result.Duration.TotalMilliseconds
        },
        dependencies = result.Findings.Select(f => new
        {
            dllName = f.DllName,
            status = f.Status.ToString(),
            resolutionUnverified = f.IsResolutionUnverified,
            statusText = f.StatusText,
            statusTitle = f.StatusTitle,
            expectedArchitecture = f.ExpectedArchitecture.ToString(),
            foundArchitecture = f.FoundArchitecture.ToString(),
            resolvedPath = f.ResolvedPath,
            isLocalFile = f.IsLocalFile,
            isDelayLoad = f.IsDelayLoad,
            missingExports = f.MissingExports.Count == 0 ? null : f.MissingExports.ToArray(),
            shadowedSystemPath = f.ShadowedSystemPath,
            alsoNeedsRuntimeRepair = f.AlsoNeedsRuntimeRepair ? true : (bool?)null,
            detail = f.DetailText,
            guidance = f.Guidance,
            remediation = f.RemediationText,
            requiredBy = f.RequiredBy.OrderBy(x => x).ToArray(),
            runtime = f.Runtime is null ? null : new
            {
                id = f.Runtime.Id,
                family = f.Runtime.FamilyName,
                wingetId = f.Runtime.WingetId(f.ExpectedArchitecture),
                wingetCommand = BuildWingetCommand(f.Runtime.WingetId(f.ExpectedArchitecture)),
                officialDownload = f.Runtime.DownloadUrl(f.ExpectedArchitecture),
                directDownload = f.Runtime.DirectDownloadUrl(f.ExpectedArchitecture),
                silentInstallArgs = f.Runtime.SilentInstallArgs,
                silentInstallSupported = f.Runtime.SupportsSilentInstall,
                officialPage = f.Runtime.InfoOrManualUrl,
                guidance = f.Runtime.Guidance,
                antivirusAdvisory = f.Runtime.IsQuarantineAdvisory
            }
        }).ToArray(),
        installedRuntimes = result.InstalledRuntimes.Select(r => new
        {
            name = r.Name,
            architecture = r.ArchitectureText,
            installed = r.Installed,
            detail = r.Detail
        }).ToArray()
    };

    public static int RunCrashMonitor(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            Write(new
            {
                schemaVersion = CoreFixSchema.Version,
                success = false,
                error = "Usage: CoreFixKit.exe --monitor-exit <executable>"
            });
            return 1;
        }

        try
        {
            var monitor = new CrashMonitorService();
            LaunchMonitorResult result = monitor
                .LaunchAsync(executablePath, TimeSpan.FromSeconds(10))
                .GetAwaiter()
                .GetResult();

            Write(new
            {
                schemaVersion = CoreFixSchema.Version,
                success = result.Started && result.Error is null,
                executablePath = result.ExecutablePath,
                exitCode = result.ExitCode,
                ntStatus = result.NtStatusCode is null ? null : "0x" + result.NtStatusCode.Value.ToString("X8"),
                stillRunning = result.StillRunning,
                headline = result.Headline,
                diagnosis = result.Diagnosis,
                suggestion = result.Suggestion,
                severity = result.Severity,
                loadedModuleCount = result.LoadedModules.Count,
                error = result.Error
            });

            return result.Started && result.Error is null ? 0 : 1;
        }
        catch (Exception ex)
        {
            Write(new
            {
                schemaVersion = CoreFixSchema.Version,
                success = false,
                error = ex.GetType().Name + ": " + ex.Message
            });
            return 1;
        }
    }

    public static string BuildWingetCommand(string? packageId)
        => string.IsNullOrWhiteSpace(packageId)
            ? string.Empty
            : $"winget install --id {packageId} --exact --accept-package-agreements --accept-source-agreements";

    private static void Write(object value)
        => WriteRaw(JsonSerializer.Serialize(value, Options));

    /// <summary>Writes an already-serialized JSON payload to the invoking console.</summary>
    private static void WriteRaw(string json)
    {
        json += Environment.NewLine;
        try
        {
            // WPF is a WinExe and normally has no console. Reattach the invoking
            // PowerShell/CMD console for the headless switch before opening stdout.
            AttachConsole(ATTACH_PARENT_PROCESS);
            Console.SetOut(new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)) { AutoFlush = true });
            Console.Out.Write(json);
            Console.Out.Flush();
        }
        catch
        {
            try
            {
                using Stream stdout = Console.OpenStandardOutput();
                using var writer = new StreamWriter(stdout, new UTF8Encoding(false));
                writer.Write(json);
                writer.Flush();
            }
            catch
            {
                // Headless output must never turn a diagnostic into a process crash.
            }
        }
    }

    private const uint ATTACH_PARENT_PROCESS = 0xFFFFFFFF;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AttachConsole(uint processId);
}

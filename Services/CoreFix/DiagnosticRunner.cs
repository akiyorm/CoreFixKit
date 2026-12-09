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
            Write(new { success = false, error = "Usage: CoreFixKit.exe --diagnose-pe <exe-or-folder>" });
            return 1;
        }

        try
        {
            var service = new DependencyAuditService();
            DependencyAuditResult result = service.Audit(inputPath, explicitExe);

            var payload = new
            {
                success = result.Success,
                error = result.Error,
                inputPath = result.InputPath,
                inputIsDirectory = result.InputIsDirectory,
                targetExecutable = result.TargetExecutable,
                target = result.TargetImage is null ? null : new
                {
                    filePath = result.TargetImage.FilePath,
                    valid = result.TargetImage.IsValid,
                    error = result.TargetImage.Error,
                    machine = result.TargetImage.MachineText,
                    architecture = result.TargetImage.ArchitectureText,
                    optionalMagic = "0x" + result.TargetImage.OptionalMagic.ToString("X4"),
                    imageBase = "0x" + result.TargetImage.ImageBase.ToString("X"),
                    subsystem = result.TargetImage.SubsystemText,
                    fileSize = result.TargetImage.FileSize,
                    managed = result.TargetImage.IsManaged,
                    importCount = result.TargetImage.Imports.Count,
                    importModules = result.TargetImage.ImportModules.ToArray()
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
                    problemCount = result.ProblemCount,
                    durationMs = (long)result.Duration.TotalMilliseconds
                },
                dependencies = result.Findings.Select(f => new
                {
                    dllName = f.DllName,
                    status = f.Status.ToString(),
                    statusText = f.StatusText,
                    statusTitle = f.StatusTitle,
                    expectedArchitecture = f.ExpectedArchitecture.ToString(),
                    foundArchitecture = f.FoundArchitecture.ToString(),
                    resolvedPath = f.ResolvedPath,
                    isLocalFile = f.IsLocalFile,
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

            Write(payload);
            return result.Success ? 0 : 1;
        }
        catch (Exception ex)
        {
            Write(new
            {
                success = false,
                inputPath,
                error = ex.GetType().Name + ": " + ex.Message
            });
            return 1;
        }
    }

    public static int RunCrashMonitor(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            Write(new { success = false, error = "Usage: CoreFixKit.exe --monitor-exit <executable>" });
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
            Write(new { success = false, error = ex.GetType().Name + ": " + ex.Message });
            return 1;
        }
    }

    public static string BuildWingetCommand(string? packageId)
        => string.IsNullOrWhiteSpace(packageId)
            ? string.Empty
            : $"winget install --id {packageId} --exact --accept-package-agreements --accept-source-agreements";

    private static void Write(object value)
    {
        string json = JsonSerializer.Serialize(value, Options) + Environment.NewLine;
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

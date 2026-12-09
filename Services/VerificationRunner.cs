using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using WhyCantIDelete.Models;

namespace WhyCantIDelete.Services;

/// <summary>
/// Headless diagnostic mode: `CoreFixKit.exe --verify-json &lt;targetPath&gt;`.
/// Runs the complete Phase 2 detection pipeline and emits deterministic JSON so live
/// verification never depends on screen scraping.
/// </summary>
public static class VerificationRunner
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public static int Run(string targetPath)
    {
        if (string.IsNullOrWhiteSpace(targetPath))
        {
            WriteJson(new
            {
                success = false,
                error = "Usage: CoreFixKit.exe --verify-json <targetPath>"
            });

            return 1;
        }

        try
        {
            var detector = new FileLockDetector();
            ScanResult result = detector
                .ScanPathAsync(targetPath)
                .GetAwaiter()
                .GetResult();

            var payload = new
            {
                success = result.TargetExists,
                targetPath = result.TargetPath,
                targetExists = result.TargetExists,
                isDirectory = result.TargetIsDirectory,
                probeLocked = result.ProbeLocked,
                probeErrorCode = result.ProbeErrorCode,
                filesScanned = result.FilesScanned,
                deepScanPerformed = result.DeepScanPerformed,
                moduleScanPerformed = result.ModuleScanPerformed,
                cwdScanPerformed = result.CwdScanPerformed,
                serviceScanPerformed = result.ServiceScanPerformed,
                privilege = new
                {
                    isAdministrator = ProcessInspector.IsAdministrator,
                    seDebugPrivilege = PrivilegeManager.DebugPrivilegeEnabled,
                    seDebugPrivilegeStatus = PrivilegeManager.StatusText
                },
                durationMs = (long)result.Duration.TotalMilliseconds,
                locks = result.Processes.Select(process => new
                {
                    processId = process.ProcessId,
                    processName = process.ProcessName,
                    displayName = process.DisplayName,
                    executablePath = process.ExecutablePath,
                    isCriticalSystemProcess = process.IsCriticalSystemProcess,
                    isCritical = process.IsCritical,
                    lockTypes = process.LockTypes,
                    hasFileHandle = process.HasFileHandleLock,
                    hasLoadedModule = process.LoadedModuleDetected,
                    hasWorkingDirectory = process.CwdDetected,
                    sourceHandleCount = process.SourceHandles.Count,
                    serviceNames = process.Services.Select(service => service.Name).ToArray(),
                    services = process.Services.Select(service => new
                    {
                        name = service.Name,
                        displayName = service.DisplayName,
                        canStop = service.CanStop,
                        isProtected = service.IsProtected,
                        state = service.StateText
                    }).ToArray(),
                    loadedModules = process.LoadedModules.ToArray(),
                    workingDirectories = process.WorkingDirectories.ToArray(),
                    lockedPaths = process.LockedFiles.ToArray(),
                    startTimeUtc = process.StartTimeUtc
                }).ToArray(),
                warnings = result.Warnings.ToArray()
            };

            WriteJson(payload);
            return result.TargetExists ? 0 : 1;
        }
        catch (Exception ex)
        {
            WriteJson(new
            {
                success = false,
                targetPath,
                error = ex.GetType().Name + ": " + ex.Message,
                detail = ex.ToString()
            });

            return 1;
        }
    }

    private static void WriteJson(object payload)
    {
        string json = JsonSerializer.Serialize(payload, JsonOptions) + Environment.NewLine;

        try
        {
            Console.Out.Write(json);
            Console.Out.Flush();
            return;
        }
        catch
        {
            // A GUI-subsystem process may not own a console; try the raw standard handle below.
        }

        try
        {
            using Stream stdout = Console.OpenStandardOutput();
            using var writer = new StreamWriter(stdout, new UTF8Encoding(false));
            writer.Write(json);
            writer.Flush();
        }
        catch
        {
            // Verification must never crash when no output handle is available.
        }
    }
}

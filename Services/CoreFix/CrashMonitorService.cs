using System.Diagnostics;
using WhyCantIDelete.Models.CoreFix;

namespace WhyCantIDelete.Services.CoreFix;

/// <summary>Launches an application, captures its exit NTSTATUS and snapshots loaded modules.</summary>
public sealed class CrashMonitorService
{
    private static readonly Dictionary<uint, (string Headline, string Diagnosis, string Suggestion, string Severity)> Diagnoses = new()
    {
        [0xC000007B] = ("Invalid image format", "A 32-bit/64-bit architecture mismatch or corrupted runtime DLL caused STATUS_INVALID_IMAGE_FORMAT.", "Audit the local DLLs and quarantine the mismatched image, then install the correct x86/x64 runtime.", "Error"),
        [0xC0000135] = ("DLL not found", "A required DLL was not found in the application folder, System32/SysWOW64, Windows or PATH.", "Run the dependency audit and install the mapped redistributable or verify the application files.", "Error"),
        [0xC0000142] = ("DLL initialization failed", "A DLL failed during DllMain initialization; overlays, damaged runtimes and system corruption are common causes.", "Disable overlays, reinstall the identified runtime and consider running sfc /scannow.", "Error"),
        [0xC0000005] = ("Access violation", "The process faulted while accessing memory during startup.", "Check shader/config caches, GPU drivers, DEP/Exploit Protection and application integrity.", "Error"),
        [0xC000001D] = ("Illegal instruction", "The binary executed an instruction unsupported by this CPU.", "Check the application's CPU requirements and install an architecture-compatible build.", "Error"),
        [0xC000012F] = ("Invalid image", "The executable or a loaded DLL is not a valid MZ/PE image.", "Quarantine the corrupt local DLL and reinstall the owning runtime or application.", "Error"),
        [0xE0434352] = ("Unhandled .NET exception", "The CLR terminated the process because an unhandled managed exception escaped.", "Inspect the application's own logs and install the required .NET runtime.", "Error"),
        [0xC00000FD] = ("Stack overflow", "The process exhausted its native stack during startup.", "Check startup plugins, recursive configuration and the application's crash logs.", "Error")
    };

    public async Task<LaunchMonitorResult> LaunchAsync(string executablePath, TimeSpan? waitTimeout = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(executablePath) || !File.Exists(executablePath))
        {
            return new LaunchMonitorResult
            {
                ExecutablePath = executablePath ?? string.Empty,
                Error = "Executable does not exist.",
                Headline = "Launch failed",
                Diagnosis = "The selected executable could not be found.",
                Severity = "Error"
            };
        }

        var stopwatch = Stopwatch.StartNew();
        Process? process = null;

        try
        {
            process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = executablePath,
                    WorkingDirectory = Path.GetDirectoryName(executablePath) ?? AppContext.BaseDirectory,
                    UseShellExecute = false,
                    CreateNoWindow = true
                },
                EnableRaisingEvents = true
            };

            if (!process.Start())
            {
                return new LaunchMonitorResult
                {
                    ExecutablePath = executablePath,
                    Error = "Process.Start returned false.",
                    Headline = "Launch failed",
                    Diagnosis = "Windows did not create the process.",
                    Severity = "Error"
                };
            }

            TimeSpan timeout = waitTimeout ?? TimeSpan.FromSeconds(30);
            // Poll HasExited rather than relying on WaitForExitAsync: a few
            // native loader failures on Windows do not signal the managed
            // Process exit event consistently.
            DateTime deadline = DateTime.UtcNow + timeout;
            while (!process.HasExited && DateTime.UtcNow < deadline)
            {
                await Task.Delay(50, cancellationToken).ConfigureAwait(false);
            }
            bool exited = process.HasExited;

            if (!exited)
            {
                List<string> runningModules = SnapshotModules(process);
                var runningResult = new LaunchMonitorResult
                {
                    Started = true,
                    ExecutablePath = executablePath,
                    StillRunning = !process.HasExited,
                    Duration = stopwatch.Elapsed,
                    Headline = "Process is still running",
                    Diagnosis = "The application did not exit within the monitoring window.",
                    Suggestion = "The startup path did not produce an immediate crash.",
                    Severity = "Info"
                };
                runningResult.LoadedModules.AddRange(runningModules);
                return runningResult;
            }

            uint code = unchecked((uint)process.ExitCode);
            var result = new LaunchMonitorResult
            {
                Started = true,
                ExecutablePath = executablePath,
                ExitCode = process.ExitCode,
                NtStatusCode = code,
                StillRunning = false,
                Duration = stopwatch.Elapsed
            };

            // A process that terminated with a loader NTSTATUS can leave its
            // module list in a transient state. Avoid querying a dead process;
            // the live-process path above already captures modules safely.

            if (code == 0)
            {
                result.Headline = "Exited successfully";
                result.Diagnosis = "The process exited with code 0.";
                result.Suggestion = "No startup crash was captured.";
                result.Severity = "Success";
            }
            else if (Diagnoses.TryGetValue(code, out var diagnosis))
            {
                result.Headline = diagnosis.Headline;
                result.Diagnosis = diagnosis.Diagnosis;
                result.Suggestion = diagnosis.Suggestion;
                result.Severity = diagnosis.Severity;
            }
            else
            {
                result.Headline = "Non-zero exit code";
                result.Diagnosis = "The process exited with an unrecognized Windows status code.";
                result.Suggestion = "Use the exit code with the application's vendor logs for further diagnosis.";
                result.Severity = "Warning";
            }

            return result;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new LaunchMonitorResult
            {
                ExecutablePath = executablePath,
                Error = ex.GetType().Name + ": " + ex.Message,
                Duration = stopwatch.Elapsed,
                Headline = "Launch failed",
                Diagnosis = "Windows rejected the launch request.",
                Suggestion = "Check permissions and the executable path.",
                Severity = "Error"
            };
        }
        finally
        {
            process?.Dispose();
        }
    }

    private static List<string> SnapshotModules(Process process)
    {
        var modules = new List<string>();
        try
        {
            foreach (ProcessModule module in process.Modules)
            {
                if (!string.IsNullOrWhiteSpace(module.FileName))
                {
                    modules.Add(module.FileName);
                }
            }
        }
        catch
        {
            // Protected processes may reject module enumeration.
        }

        return modules;
    }
}

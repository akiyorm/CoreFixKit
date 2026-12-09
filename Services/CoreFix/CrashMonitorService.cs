using System.Diagnostics;
using WhyCantIDelete.Models.CoreFix;

namespace WhyCantIDelete.Services.CoreFix;

/// <summary>Launches an application, captures its exit NTSTATUS and snapshots loaded modules.</summary>
public sealed class CrashMonitorService
{
    // The explanation table lives in CrashCodeKnowledgeBase so the launch monitor and CrashFix
    // never drift apart. The eight loader/runtime codes keep their original wording.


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
            else if (CrashCodeKnowledgeBase.Resolve(code) is { } diagnosis)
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

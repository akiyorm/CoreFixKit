using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using WhyCantIDelete.Models;
using WhyCantIDelete.Models.CoreFix;
using WhyCantIDelete.Services.CoreFix;

namespace WhyCantIDelete.Services;

/// <summary>Outcome of one support-bundle export.</summary>
public sealed class SupportBundleResult
{
    public bool Success { get; init; }

    public string Message { get; init; } = string.Empty;

    public string BundlePath { get; init; } = string.Empty;

    public int FileCount { get; init; }

    public long SizeBytes { get; init; }

    public string HostSummary { get; init; } = string.Empty;
}

/// <summary>
/// Builds a support ZIP from approved environment facts and numeric diagnostic summaries.
/// Free-text logs, private paths, target names and persistent identities are excluded.
/// </summary>
public static class SupportBundleService
{
    private static readonly JsonSerializerOptions ReadableJson = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    public static string BuildSuggestedFileName()
        => "CoreFixKit_Support_" + DateTime.Now.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture) + ".zip";

    public static async Task<SupportBundleResult> CreateAsync(
        string destinationZipPath,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(destinationZipPath))
        {
            return Fail("No destination file was selected.");
        }

        string destination;

        try
        {
            destination = Path.GetFullPath(destinationZipPath);
        }
        catch (Exception ex)
        {
            return Fail("Invalid destination path: " + ex.Message);
        }

        string staging = Path.Combine(Path.GetTempPath(), "CoreFixKit", "support-" + Guid.NewGuid().ToString("N"));

        string temporaryZip = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            Directory.CreateDirectory(staging);
            Directory.CreateDirectory(Path.GetDirectoryName(destination) ?? AppInfo.DataDirectory);

            int files = 0;
            string hostSummary = string.Empty;

            files += await WriteHostInfoAsync(staging, cancellationToken).ConfigureAwait(false);
            hostSummary = BuildHostSummary();

            files += await WriteRuntimeInventoryAsync(staging, cancellationToken).ConfigureAwait(false);
            files += WritePrivateDataSummaries(staging);
            files += WriteReadme(staging);

            ZipFile.CreateFromDirectory(
                staging,
                temporaryZip,
                CompressionLevel.Optimal,
                includeBaseDirectory: false,
                Encoding.UTF8);

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporaryZip, destination, overwrite: true);
            long size = new FileInfo(destination).Length;

            return new SupportBundleResult
            {
                Success = true,
                Message = $"Support bundle created: {Path.GetFileName(destination)} ({FormatBytes(size)}, {files} file(s)).",
                BundlePath = destination,
                FileCount = files,
                SizeBytes = size,
                HostSummary = hostSummary
            };
        }
        catch (OperationCanceledException)
        {
            return Fail("Support bundle creation was cancelled.");
        }
        catch (Exception ex)
        {
            return Fail("Support bundle could not be created: " + ex.Message);
        }
        finally
        {
            try { File.Delete(temporaryZip); } catch { }
            TryDeleteDirectory(staging);
        }
    }

    private static async Task<int> WriteHostInfoAsync(string staging, CancellationToken cancellationToken)
    {
        var hostInfo = new
        {
            product = AppInfo.ProductName,
            productVersion = AppInfo.AppVersion,
            osDescription = RuntimeInformation.OSDescription,
            osArchitecture = RuntimeInformation.OSArchitecture.ToString(),
            processArchitecture = RuntimeInformation.ProcessArchitecture.ToString(),
            framework = RuntimeInformation.FrameworkDescription,
            is64BitOperatingSystem = Environment.Is64BitOperatingSystem,
            processorCount = Environment.ProcessorCount,
            availableMemoryBytes = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes,
            isElevated = ProcessInspector.IsAdministrator,
            culture = CultureInfo.CurrentCulture.Name,
            machineId = "redacted",
            userHash = "redacted",
            collectedAtUtc = DateTime.UtcNow
        };

        string json = JsonSerializer.Serialize(hostInfo, ReadableJson);
        await File.WriteAllTextAsync(
            Path.Combine(staging, "host-info.json"),
            json,
            new UTF8Encoding(false),
            cancellationToken).ConfigureAwait(false);

        return 1;
    }

    private static async Task<int> WriteRuntimeInventoryAsync(string staging, CancellationToken cancellationToken)
    {
        List<InstalledRuntime> runtimes = await Task.Run(InstalledRuntimeScanner.Scan, cancellationToken)
            .ConfigureAwait(false);

        var payload = new
        {
            schemaVersion = "1.0",
            capturedAtUtc = DateTime.UtcNow,
            runtimes = runtimes.Select(runtime => new
            {
                name = runtime.Name,
                architecture = runtime.ArchitectureText,
                installed = runtime.Installed
            })
        };

        string json = JsonSerializer.Serialize(payload, ReadableJson);
        await File.WriteAllTextAsync(
            Path.Combine(staging, "runtime-inventory.json"),
            json,
            new UTF8Encoding(false),
            cancellationToken).ConfigureAwait(false);

        return 1;
    }

    private static int WritePrivateDataSummaries(string staging)
    {
        // Project only explicitly shareable facts. Paths, application names, IDs, free text,
        // raw settings and log contents never enter the staging directory.
        var crashes = CrashHistory.Default.Load().Select(entry => new
        {
            entry.EventTimeUtc,
            entry.RecordedAtUtc,
            entry.ExceptionCode,
            entry.ErrorCount,
            severity = SafeCategory(entry.Severity)
        });
        var actions = ActionLog.Default.Load().Select(entry => new
        {
            entry.TimestampUtc,
            kind = SafeCategory(entry.Kind)
        });
        var watchlist = AppWatchlist.Default.Load();
        var settings = AppSettings.Load();
        File.WriteAllLines(Path.Combine(staging, "crash-diary.jsonl"),
            crashes.Select(item => JsonSerializer.Serialize(item)), new UTF8Encoding(false));
        File.WriteAllLines(Path.Combine(staging, "action-journal.jsonl"),
            actions.Select(item => JsonSerializer.Serialize(item)), new UTF8Encoding(false));
        File.WriteAllText(Path.Combine(staging, "watchlist.json"), JsonSerializer.Serialize(new
        {
            entryCount = watchlist.Entries.Count,
            snapshots = watchlist.Snapshots.Select(item => new
            {
                item.CapturedUtc,
                dependencyCount = item.Dependencies.Count,
                installedRuntimeCount = item.Runtimes.Count(runtime => runtime.Installed)
            })
        }, ReadableJson), new UTF8Encoding(false));
        File.WriteAllText(Path.Combine(staging, "settings.json"), JsonSerializer.Serialize(new
        {
            settings.SendToRecycleBin, settings.ConfirmBeforeKill, settings.ExplorerContextMenuEnabled,
            settings.CrashSentinelEnabled, settings.MinimizeToTray, settings.RunAtStartup
        }, ReadableJson), new UTF8Encoding(false));
        return 4;
    }

    private static string SafeCategory(string value) => value switch
    {
        "Error" or "Warning" or "Info" or "Success" => value,
        ActionKinds.Delete or ActionKinds.HandleClose or ActionKinds.ProcessKill or
        ActionKinds.Quarantine or ActionKinds.ServiceStop or ActionKinds.RuntimeInstall or
        ActionKinds.ScheduledDelete or ActionKinds.UndoMarker => value,
        _ => "Other"
    };

    private static int WriteReadme(string staging)
    {
        string text = string.Join(Environment.NewLine, new[]
        {
            "CoreFixKit support bundle",
            "========================",
            string.Empty,
            "Created: " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
            "Product: " + AppInfo.ProductName + " v" + AppInfo.AppVersion,
            string.Empty,
            "Contents",
            "  host-info.json         OS / runtime facts. Machine and user identities are removed.",
            "  runtime-inventory.json Installed Visual C++ / DirectX / Vulkan / OpenAL / PhysX state.",
            "  crash-diary.jsonl      Crash times, numeric exception codes and severity only.",
            "  action-journal.jsonl   Action times and approved action categories only.",
            "  watchlist.json         Watched target and dependency counts only.",
            "  settings.json          Approved boolean preferences only.",
            string.Empty,
            "Private paths, target names, raw log text and persistent user identifiers are omitted.",
            "No network request, no elevation and no registry read beyond what the scanner needs."
        });

        File.WriteAllText(Path.Combine(staging, "README.txt"), text, new UTF8Encoding(false));
        return 1;
    }

    private static string BuildHostSummary()
    {
        return RuntimeInformation.OSDescription + "  ·  " +
               RuntimeInformation.OSArchitecture + "  ·  " +
               RuntimeInformation.FrameworkDescription;
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes >= 1024L * 1024L)
        {
            return (bytes / (1024d * 1024d)).ToString("0.0") + " MB";
        }

        if (bytes >= 1024L)
        {
            return (bytes / 1024d).ToString("0.0") + " KB";
        }

        return bytes + " B";
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch
        {
            // A leftover staging folder in %TEMP% must not fail an otherwise complete export.
        }
    }

    private static SupportBundleResult Fail(string message) => new()
    {
        Success = false,
        Message = message
    };
}

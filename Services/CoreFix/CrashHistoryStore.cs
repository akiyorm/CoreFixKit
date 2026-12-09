using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using WhyCantIDelete.Models;
using WhyCantIDelete.Models.CoreFix;

namespace WhyCantIDelete.Services.CoreFix;

public enum CrashHistoryWriteStatus { Recorded, AlreadyRecorded, NotEligible, Failed }

/// <summary>
/// Append-only crash diary stored as JSON Lines under
/// <c>%LOCALAPPDATA%\CoreFixKit\history\crashes.jsonl</c>.
/// Each line is one <see cref="CrashHistoryEntry"/> (history schema 1.0). The store never throws:
/// a read-only profile, a corrupt line or a locked file degrades to "no history" instead of
/// breaking CrashFix. The cache is capped so the file cannot grow without bound.
/// </summary>
public sealed class CrashHistoryStore
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false
    };

    private readonly object _gate = new();

    public CrashHistoryStore(string? filePath = null, int maxEntries = 400)
    {
        FilePath = string.IsNullOrWhiteSpace(filePath) ? DefaultPath : filePath;
        MaxEntries = Math.Clamp(maxEntries, 10, 10000);
    }

    public static string DefaultPath => Path.Combine(AppInfo.DataDirectory, "history", "crashes.jsonl");

    public string FilePath { get; }

    public int MaxEntries { get; }

    public string? LastError { get; private set; }

    /// <summary>Newest first. Unreadable or malformed lines are skipped.</summary>
    public IReadOnlyList<CrashHistoryEntry> Load(int max = 200)
    {
        int bounded = Math.Clamp(max, 1, MaxEntries);

        lock (_gate)
        {
            return ReadAllUnlocked()
                .OrderByDescending(entry => entry.DisplayTimeLocal)
                .Take(bounded)
                .ToList();
        }
    }

    /// <summary>
    /// Appends one analyzed crash. Returns false when the same crash is already recorded, when the
    /// result carries no usable identity, or when the file cannot be written.
    /// </summary>
    public bool Record(CrashAnalysisResult result)
        => RecordWithStatus(result, out _) == CrashHistoryWriteStatus.Recorded;

    public CrashHistoryWriteStatus RecordWithStatus(CrashAnalysisResult result, out string? error)
    {
        error = null;
        CrashHistoryEntry? entry = CreateEntry(result);
        if (entry is null)
        {
            return CrashHistoryWriteStatus.NotEligible;
        }

        lock (_gate)
        {
            try
            {
                using var transaction = PersistentFile.Acquire(FilePath);
                List<CrashHistoryEntry> existing = ReadAllUnlocked();
                if (LastError is not null) throw new IOException("Existing crash history cannot be read safely: " + LastError);

                if (existing.Any(item => string.Equals(item.Id, entry.Id, StringComparison.Ordinal)))
                {
                    return CrashHistoryWriteStatus.AlreadyRecorded;
                }

                Directory.CreateDirectory(Path.GetDirectoryName(FilePath) ?? AppInfo.DataDirectory);

                existing.Add(entry);

                RewriteUnlocked(existing.OrderByDescending(item => item.DisplayTimeLocal)
                    .Take(MaxEntries).Reverse().ToList());
                LastError = null;

                return CrashHistoryWriteStatus.Recorded;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                LastError = ex.Message;
                System.Diagnostics.Trace.TraceError("CoreFixKit persistence failed: {0}", ex.Message);
                return CrashHistoryWriteStatus.Failed;
            }
        }
    }

    /// <summary>Deletes the diary file. Recorded crash reports on disk are not touched.</summary>
    public OperationOutcome Clear()
    {
        lock (_gate)
        {
            try
            {
                using var transaction = PersistentFile.Acquire(FilePath);
                if (File.Exists(FilePath))
                {
                    File.Delete(FilePath);
                }

                return OperationOutcome.Ok("The crash diary was cleared.", 0);
            }
            catch (Exception ex)
            {
                return OperationOutcome.Fail("The crash diary could not be cleared: " + ex.Message);
            }
        }
    }

    /// <summary>Builds the persisted entry for one successful analysis, or null when it has no identity.</summary>
    internal static CrashHistoryEntry? CreateEntry(CrashAnalysisResult result)
    {
        if (result is null || !result.Success || result.Source == CrashSourceKind.LiveMonitor ||
            (result.Source == CrashSourceKind.MiniDump && result.ExceptionCode is null))
        {
            return null;
        }

        string applicationName = string.IsNullOrWhiteSpace(result.ApplicationName)
            ? SafeFileName(result.ApplicationPath)
            : result.ApplicationName.Trim();

        if (string.IsNullOrWhiteSpace(applicationName) &&
            string.IsNullOrWhiteSpace(result.FaultingModuleName) &&
            result.ExceptionCode is null)
        {
            return null;
        }

        return new CrashHistoryEntry
        {
            Id = BuildId(result),
            RecordedAtUtc = DateTime.UtcNow,
            SourcePath = result.InputPath,
            Source = result.Source switch
            {
                CrashSourceKind.WerReport => "WER",
                CrashSourceKind.MiniDump => "DUMP",
                CrashSourceKind.LiveMonitor => "LIVE",
                CrashSourceKind.KernelDump => "KERNEL",
                _ => "UNKNOWN"
            },
            EventTimeUtc = result.EventTimeUtc,
            ApplicationName = applicationName,
            ApplicationPath = result.ApplicationPath,
            ExceptionCode = result.ExceptionCode,
            ExceptionName = result.ExceptionName,
            FaultingModule = result.FaultingModuleName,
            Headline = result.Headline,
            Severity = result.Severity,
            ErrorCount = result.Findings.Count(finding =>
                string.Equals(finding.Severity, "Error", StringComparison.OrdinalIgnoreCase))
        };
    }

    /// <summary>Stable identity for de-duplication: source, file, event time and exception code.</summary>
    internal static string BuildId(CrashAnalysisResult result)
    {
        string raw = string.Join(
            "|",
            result.Source.ToString(),
            (result.InputPath ?? string.Empty).ToLowerInvariant(),
            result.EventTimeUtc?.ToString("O", CultureInfo.InvariantCulture) ?? "no-time",
            result.ExceptionCode?.ToString("X8", CultureInfo.InvariantCulture) ?? "no-code",
            (result.ApplicationPath ?? string.Empty).ToLowerInvariant());

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
        return Convert.ToHexString(hash, 0, 8).ToLowerInvariant();
    }

    private List<CrashHistoryEntry> ReadAllUnlocked()
    {
        LastError = null;
        var entries = new List<CrashHistoryEntry>();

        try
        {
            if (!File.Exists(FilePath))
            {
                return entries;
            }

            foreach (string line in File.ReadLines(FilePath))
            {
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                try
                {
                    CrashHistoryEntry? entry = JsonSerializer.Deserialize<CrashHistoryEntry>(line, SerializerOptions);
                    if (entry is not null && !string.IsNullOrWhiteSpace(entry.Id))
                    {
                        entries.Add(entry);
                    }
                }
                catch (JsonException)
                {
                    // One damaged line must not discard the rest of the diary.
                }
            }
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
            // Never replace unreadable history with an empty document.
        }

        return entries;
    }

    private void RewriteUnlocked(List<CrashHistoryEntry> entries)
    {
        var builder = new StringBuilder();

        foreach (CrashHistoryEntry entry in entries)
        {
            builder.Append(JsonSerializer.Serialize(entry, SerializerOptions)).Append('\n');
        }

        PersistentFile.Write(FilePath, builder.ToString());
    }

    private static string SafeFileName(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        try
        {
            return Path.GetFileName(path);
        }
        catch
        {
            return string.Empty;
        }
    }
}

/// <summary>Process-wide crash diary used by the shell, CrashFix and the tray sentinel.</summary>
public static class CrashHistory
{
    public static CrashHistoryStore Default { get; } = new();
}

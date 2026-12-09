using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using WhyCantIDelete.Models;
using WhyCantIDelete.Services.CoreFix;

namespace WhyCantIDelete.Services;

/// <summary>
/// Append-only action journal at <c>%LOCALAPPDATA%\CoreFixKit\journal\actions.jsonl</c>.
/// Deletions, quarantines, service stops, handle closes, process kills and runtime installs are
/// appended as one JSON line each; reversing an action appends an <c>Undo</c> marker instead of
/// rewriting history. Every entry point is best effort: a read-only or locked profile degrades to
/// "no journal" and never breaks the operation that was actually requested.
/// </summary>
public sealed class ActionJournal
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false
    };

    private readonly object _gate = new();

    public ActionJournal(string? filePath = null, int maxEntries = 500)
    {
        FilePath = string.IsNullOrWhiteSpace(filePath) ? DefaultPath : filePath;
        MaxEntries = Math.Clamp(maxEntries, 20, 20000);
    }

    public static string DefaultPath => Path.Combine(AppInfo.DataDirectory, "journal", "actions.jsonl");

    public string FilePath { get; }

    public int MaxEntries { get; }

    public string? LastError { get; private set; }

    /// <summary>Newest first. Undo markers are folded into their target entry.</summary>
    public IReadOnlyList<ActionJournalEntry> Load(int max = 100)
    {
        int bounded = Math.Clamp(max, 1, MaxEntries);

        lock (_gate)
        {
            List<ActionJournalEntry> all = ReadAllUnlocked();
            return Fold(all)
                .OrderByDescending(entry => entry.TimestampUtc)
                .Take(bounded)
                .ToList();
        }
    }

    public ActionJournalStats GetStats()
    {
        lock (_gate)
        {
            return ActionJournalStats.Build(Fold(ReadAllUnlocked()));
        }
    }

    /// <summary>Appends one performed action. Returns false when the journal cannot be written.</summary>
    public bool Record(string kind, string target, string detail, string? undoKind = null, string? backupPath = null)
    {
        if (string.IsNullOrWhiteSpace(kind))
        {
            return false;
        }

        var entry = new ActionJournalEntry
        {
            Id = Guid.NewGuid().ToString("N"),
            TimestampUtc = DateTime.UtcNow,
            Kind = kind,
            Target = target ?? string.Empty,
            Detail = detail ?? string.Empty,
            BackupPath = backupPath,
            UndoKind = string.IsNullOrWhiteSpace(undoKind) ? null : undoKind
        };

        return Append(entry);
    }

    /// <summary>
    /// Replays the recorded inverse for one entry. Only entries with a live
    /// <see cref="ActionJournalEntry.UndoKind"/> can be reversed; everything else is reported as
    /// irreversible instead of pretending otherwise.
    /// </summary>
    public OperationOutcome Undo(ActionJournalEntry entry)
    {
        lock (_gate)
        {
            try
            {
                using var transaction = PersistentFile.Acquire(FilePath);
                var recorded = Fold(ReadAllUnlocked()).FirstOrDefault(item => item.Id == entry?.Id);
                if (LastError is not null) return OperationOutcome.Fail("Journal cannot be verified: " + LastError);
                if (recorded is null) return OperationOutcome.Fail("The action is no longer in the journal.");
                return UndoCore(recorded);
            }
            catch (Exception ex) { return OperationOutcome.Fail("Undo failed: " + ex.Message); }
        }
    }

    private OperationOutcome UndoCore(ActionJournalEntry entry)
    {
        if (entry is null)
        {
            return OperationOutcome.Fail("No journal entry was selected.");
        }

        if (entry.UndoneAtUtc is not null)
        {
            return OperationOutcome.Fail("This action was already reversed.");
        }

        OperationOutcome outcome;

        switch (entry.UndoKind)
        {
            case ActionUndoKinds.QuarantineRestore:
                if (string.IsNullOrWhiteSpace(entry.BackupPath))
                    return OperationOutcome.Fail("This legacy action has no exact backup identity; choose the backup manually.");
                outcome = DependencyAuditService.RestoreQuarantinedDll(entry.Target, entry.BackupPath);
                break;

            case ActionUndoKinds.ServiceStart:
                outcome = WindowsServiceManager.StartService(entry.Target);
                break;

            default:
                return OperationOutcome.Fail(
                    "This action cannot be reversed automatically. The journal keeps it for audit only.");
        }

        if (outcome.Success)
        {
            bool marked = Append(new ActionJournalEntry
            {
                Id = Guid.NewGuid().ToString("N"),
                TimestampUtc = DateTime.UtcNow,
                Kind = ActionKinds.UndoMarker,
                Target = entry.Target,
                Detail = outcome.Message,
                UndoOfId = entry.Id,
                UndoMessage = outcome.Message
            });
            if (!marked) outcome.Message += " Undo completed, but the journal marker could not be saved.";
        }

        return outcome;
    }

    private bool Append(ActionJournalEntry entry)
    {
        lock (_gate)
        {
            try
            {
                using var transaction = PersistentFile.Acquire(FilePath);
                Directory.CreateDirectory(Path.GetDirectoryName(FilePath) ?? AppInfo.DataDirectory);

                List<ActionJournalEntry> all = ReadAllUnlocked();
                if (LastError is not null) throw new IOException("Existing journal cannot be read safely: " + LastError);
                all.Add(entry);
                RewriteUnlocked(all.OrderByDescending(item => item.TimestampUtc).Take(MaxEntries)
                    .OrderBy(item => item.TimestampUtc).ToList());
                LastError = null;

                return true;
            }
            catch (Exception ex)
            {
                LastError = ex.Message;
                System.Diagnostics.Trace.TraceError("CoreFixKit persistence failed: {0}", ex.Message);
                // The journal is an audit aid, never a precondition for the requested action.
                return false;
            }
        }
    }

    /// <summary>Removes undo markers from the visible list and attaches their result to the target.</summary>
    internal static List<ActionJournalEntry> Fold(IReadOnlyList<ActionJournalEntry> all)
    {
        Dictionary<string, ActionJournalEntry> markers = new(StringComparer.Ordinal);

        foreach (ActionJournalEntry entry in all)
        {
            if (entry.IsUndoMarker && !string.IsNullOrWhiteSpace(entry.UndoOfId))
            {
                markers[entry.UndoOfId!] = entry;
            }
        }

        var visible = new List<ActionJournalEntry>();

        foreach (ActionJournalEntry entry in all)
        {
            if (entry.IsUndoMarker)
            {
                continue;
            }

            if (markers.TryGetValue(entry.Id, out ActionJournalEntry? marker))
            {
                entry.UndoneAtUtc = marker.TimestampUtc;
                entry.UndoResultMessage = marker.UndoMessage;
            }

            visible.Add(entry);
        }

        return visible;
    }

    private List<ActionJournalEntry> ReadAllUnlocked()
    {
        LastError = null;
        var entries = new List<ActionJournalEntry>();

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
                    ActionJournalEntry? entry = JsonSerializer.Deserialize<ActionJournalEntry>(line, SerializerOptions);
                    if (entry is not null && !string.IsNullOrWhiteSpace(entry.Id) && !string.IsNullOrWhiteSpace(entry.Kind))
                    {
                        entries.Add(entry);
                    }
                }
                catch (JsonException)
                {
                    // One damaged line must not discard the rest of the journal.
                }
            }
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
            // Unreadable journal: read-only callers can still show the error.
        }

        return entries;
    }

    private void RewriteUnlocked(List<ActionJournalEntry> entries)
    {
        var builder = new StringBuilder();

        foreach (ActionJournalEntry entry in entries)
        {
            builder.Append(JsonSerializer.Serialize(entry, SerializerOptions)).Append('\n');
        }

        PersistentFile.Write(FilePath, builder.ToString());
    }
}

/// <summary>Process-wide journal used by the engine hooks, the shell and the settings page.</summary>
public static class ActionLog
{
    private static readonly object Gate = new();
    private static ActionJournal? _default;

    /// <summary>
    /// Redirects the process-wide journal before its first use. The test host sets this in a module
    /// initializer so a quarantine performed by a test never lands in the real user's journal.
    /// </summary>
    public static string? PathOverride { get; set; }

    public static OperationOutcome WithRecordResult(OperationOutcome outcome, bool recorded)
    {
        if (!recorded)
        {
            const string warning = " Journal write failed. Audit history and automatic undo may be unavailable.";
            outcome.Message += warning;
            outcome.Details.Add(warning.Trim());
        }
        return outcome;
    }

    public static ActionJournal Default
    {
        get
        {
            lock (Gate)
            {
                return _default ??= new ActionJournal(PathOverride);
            }
        }
    }
}

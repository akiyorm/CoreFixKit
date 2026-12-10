using System;
using System.Globalization;
using System.Text.Json.Serialization;
using System.Windows.Media;
using WhyCantIDelete.Services.Localization;

namespace WhyCantIDelete.Models;

/// <summary>
/// Every action CoreFixKit performs that changes the machine is written to one append-only
/// journal. The journal format is versioned separately from the frozen CoreFix report schema
/// 1.2 and the DeleteFix verify payload, so it can evolve without touching either contract.
/// </summary>
public static class ActionJournalSchema
{
    public const string Version = "1.0";
}

/// <summary>Kinds of actions the journal understands. Persisted as a stable string.</summary>
public static class ActionKinds
{
    public const string Quarantine = "Quarantine";
    public const string Delete = "Delete";
    public const string ServiceStop = "ServiceStop";
    public const string ServiceStart = "ServiceStart";
    public const string HandleClose = "HandleClose";
    public const string ProcessKill = "ProcessKill";
    public const string ScheduledDelete = "ScheduledDelete";
    public const string RuntimeInstall = "RuntimeInstall";
    public const string UndoMarker = "Undo";
}

/// <summary>Undo strategies the journal can replay. Persisted as a stable string.</summary>
public static class ActionUndoKinds
{
    /// <summary>Target is the original DLL path; the newest .corefix_quarantine backup is moved back.</summary>
    public const string QuarantineRestore = "QuarantineRestore";

    /// <summary>Target is the Windows service name; the service is started again.</summary>
    public const string ServiceStart = "ServiceStart";
}

/// <summary>One journal line: a performed action, or an undo marker for an earlier action.</summary>
public sealed class ActionJournalEntry
{
    private static readonly Brush EmeraldBrush = Frozen("#10B981");
    private static readonly Brush AmberBrush = Frozen("#F59E0B");
    private static readonly Brush RoseBrush = Frozen("#EF4444");
    private static readonly Brush MutedBrush = Frozen("#8B92A0");

    public string JournalVersion { get; init; } = ActionJournalSchema.Version;

    public string Id { get; init; } = string.Empty;

    public DateTime TimestampUtc { get; init; }

    /// <summary>One of <see cref="ActionKinds"/>.</summary>
    public string Kind { get; init; } = string.Empty;

    /// <summary>The affected path, service name or package name.</summary>
    public string Target { get; init; } = string.Empty;

    public string Detail { get; init; } = string.Empty;

    /// <summary>One of <see cref="ActionUndoKinds"/>, or null when the action is irreversible.</summary>
    public string? UndoKind { get; init; }

    public string? BackupPath { get; init; }

    /// <summary>When this line is an undo marker, the id of the action it reversed.</summary>
    public string? UndoOfId { get; init; }

    public string UndoMessage { get; init; } = string.Empty;

    /// <summary>True when this line records that an earlier action was reversed.</summary>
    [JsonIgnore]
    public bool IsUndoMarker => string.Equals(Kind, ActionKinds.UndoMarker, StringComparison.Ordinal);

    /// <summary>Filled in by the store from a later undo marker; never persisted on the action.</summary>
    [JsonIgnore]
    public DateTime? UndoneAtUtc { get; set; }

    [JsonIgnore]
    public string UndoResultMessage { get; set; } = string.Empty;

    [JsonIgnore]
    public bool CanUndo => !string.IsNullOrWhiteSpace(UndoKind) && UndoneAtUtc is null;

    [JsonIgnore]
    public DateTime DisplayTimeLocal => TimestampUtc.ToLocalTime();

    [JsonIgnore]
    public string TimeText => DisplayTimeLocal.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

    [JsonIgnore]
    public string KindText => Kind switch
    {
        ActionKinds.Quarantine => "QUARANTINE",
        ActionKinds.Delete => "DELETE",
        ActionKinds.ServiceStop => "STOP SERVICE",
        ActionKinds.ServiceStart => "START SERVICE",
        ActionKinds.HandleClose => "CLOSE HANDLE",
        ActionKinds.ProcessKill => "KILL PROCESS",
        ActionKinds.ScheduledDelete => "REBOOT DELETE",
        ActionKinds.RuntimeInstall => "INSTALL RUNTIME",
        ActionKinds.UndoMarker => "UNDO",
        _ => Kind.ToUpperInvariant()
    };

    [JsonIgnore]
    public string TargetText => string.IsNullOrWhiteSpace(Target) ? "—" : Target;

    [JsonIgnore]
    public string StatusText => UndoneAtUtc is not null
        ? "UNDONE"
        : CanUndo
            ? "UNDOABLE"
            : "RECORDED";

    [JsonIgnore]
    public Brush StatusBrush => UndoneAtUtc is not null
        ? MutedBrush
        : CanUndo
            ? EmeraldBrush
            : AmberBrush;

    [JsonIgnore]
    public string SubtitleText
    {
        get
        {
            if (UndoneAtUtc is not null)
            {
                return string.IsNullOrWhiteSpace(UndoResultMessage)
                    ? "Reversed at " + UndoneAtUtc.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)
                    : UndoResultMessage;
            }

            var parts = new System.Collections.Generic.List<string>();
            if (!string.IsNullOrWhiteSpace(Detail))
            {
                parts.Add(Detail);
            }

            if (!CanUndo && !string.IsNullOrWhiteSpace(Kind))
            {
                parts.Add("Irreversible — kept for audit");
            }

            return string.Join("  ·  ", parts);
        }
    }

    [JsonIgnore]
    public Brush KindBrush => Kind switch
    {
        ActionKinds.Delete or ActionKinds.ProcessKill => RoseBrush,
        ActionKinds.Quarantine or ActionKinds.ServiceStop => AmberBrush,
        ActionKinds.ServiceStart => EmeraldBrush,
        _ => MutedBrush
    };

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }
}

/// <summary>Aggregate counters shown above the journal list.</summary>
public sealed class ActionJournalStats
{
    public int Total { get; init; }

    public int Undoable { get; init; }

    public int Reversed { get; init; }

    public string SummaryText => Total == 0
        ? Loc.T("No action has been performed yet.")
        : Loc.Format("{0} action(s) recorded  ·  {1} reversible now  ·  {2} reversed", Total, Undoable, Reversed);

    public static ActionJournalStats Build(System.Collections.Generic.IReadOnlyList<ActionJournalEntry> entries)
    {
        int undoable = 0;
        int reversed = 0;

        foreach (ActionJournalEntry entry in entries)
        {
            if (entry.UndoneAtUtc is not null)
            {
                reversed++;
            }
            else if (entry.CanUndo)
            {
                undoable++;
            }
        }

        return new ActionJournalStats
        {
            Total = entries.Count,
            Undoable = undoable,
            Reversed = reversed
        };
    }
}

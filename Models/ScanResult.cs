namespace WhyCantIDelete.Models;

/// <summary>Aggregated output of a full lock analysis for one file or directory.</summary>
public sealed class ScanResult
{
    public string TargetPath { get; init; } = string.Empty;

    public bool TargetExists { get; init; }

    public bool TargetIsDirectory { get; init; }

    public bool ProbeLocked { get; set; }

    public int ProbeErrorCode { get; set; }

    /// <summary>True when a delete-access probe failed with a sharing or lock violation.</summary>
    public bool ProbeDeleteBlocked { get; set; }

    /// <summary>Win32 error from the delete-sharing probe; 0 when delete access was granted.</summary>
    public int ProbeDeleteErrorCode { get; set; }

    public int FilesScanned { get; set; }

    public bool DeepScanPerformed { get; set; }

    public bool ModuleScanPerformed { get; set; }

    public bool CwdScanPerformed { get; set; }

    public bool ServiceScanPerformed { get; set; }

    public TimeSpan Duration { get; set; }

    public List<LockedProcessInfo> Processes { get; set; } = new();

    public List<string> Warnings { get; } = new();

    public bool IsIndeterminate => !TargetExists || (ProbeErrorCode != 0 && !ProbeLocked) || Warnings.Count > 0
        || !DeepScanPerformed || !ModuleScanPerformed || !CwdScanPerformed;

    public bool HasLocks => Processes.Count > 0;

    public string ProbeErrorText => ProbeErrorCode == 0
        ? "Target could be opened exclusively"
        : (ProbeLocked ? "Sharing violation: " : "Access denied or unavailable: ")
          + Interop.NativeMethods.FormatWin32Error(ProbeErrorCode);

    /// <summary>
    /// Result of the delete-sharing probe. It is reported separately from the read probe so a
    /// sharing violation and an access-denied result are never presented as the same evidence.
    /// </summary>
    public string ProbeDeleteText => ProbeDeleteErrorCode == 0
        ? "Delete access is granted"
        : (ProbeDeleteBlocked ? "Deletion blocked by a sharing violation: " : "Delete access denied: ")
          + Interop.NativeMethods.FormatWin32Error(ProbeDeleteErrorCode);
}

/// <summary>Result of an unlocking or file-system operation.</summary>
public sealed class OperationOutcome
{
    public bool Success { get; init; }

    public int AffectedCount { get; init; }

    public string Message { get; set; } = string.Empty;

    public List<string> Details { get; } = new();

    /// <summary>True when the operation failed because elevation (UAC/admin) is required to proceed.</summary>
    public bool RequiresRestartAsAdmin { get; init; }

    /// <summary>True when the target/action is blocked because it is a protected Windows OS path.</summary>
    public bool IsProtectedSystemPathBlocked { get; init; }

    public static OperationOutcome Ok(string message, int affectedCount = 1)
        => new() { Success = true, Message = message, AffectedCount = affectedCount };

    public static OperationOutcome Fail(string message, int affectedCount = 0)
        => new() { Success = false, Message = message, AffectedCount = affectedCount };
}

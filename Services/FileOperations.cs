using System.ComponentModel;
using System.Runtime.InteropServices;
using WhyCantIDelete.Interop;
using WhyCantIDelete.Models;

namespace WhyCantIDelete.Services;

/// <summary>
/// Dialog-free file-system operations for DeleteFix: silent recycle/permanent delete, retry deletion,
/// rename/move and reboot scheduling.
/// </summary>
public static class FileOperations
{
    private const int DeleteRetryCount = 5;
    private const int DeleteRetryDelayMs = 100;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SHFILEOPSTRUCTW
    {
        public IntPtr hwnd;
        public uint wFunc;
        [MarshalAs(UnmanagedType.LPWStr)] public string pFrom;
        [MarshalAs(UnmanagedType.LPWStr)] public string? pTo;
        public ushort fFlags;
        [MarshalAs(UnmanagedType.Bool)] public bool fAnyOperationsAborted;
        public IntPtr hNameMappings;
        [MarshalAs(UnmanagedType.LPWStr)] public string? lpszProgressTitle;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SHFileOperationW(ref SHFILEOPSTRUCTW lpFileOp);

    private const uint FO_DELETE = 0x0003;
    private const ushort FOF_ALLOWUNDO = 0x0040;
    private const ushort FOF_NOCONFIRMATION = 0x0010;
    private const ushort FOF_NOERRORUI = 0x0400;
    private const ushort FOF_SILENT = 0x0004;
    private const ushort FOF_NORECURSION = 0x1000;
    private const ushort FOF_NO_CONNECTED_ELEMENTS = 0x2000;

    public static bool IsSharingViolation(Exception ex)
    {
        if (ex is IOException ioEx)
        {
            int hr = ioEx.HResult;
            if (hr == unchecked((int)0x80070020) || hr == unchecked((int)0x80070021) || hr == unchecked((int)0x80070005))
            {
                return true;
            }

            int win32 = hr & 0xFFFF;
            if (win32 == NativeMethods.ERROR_SHARING_VIOLATION || win32 == NativeMethods.ERROR_LOCK_VIOLATION || win32 == NativeMethods.ERROR_ACCESS_DENIED)
            {
                return true;
            }
        }

        if (ex is UnauthorizedAccessException ua)
        {
            int hr = ua.HResult & 0xFFFF;
            return hr == NativeMethods.ERROR_SHARING_VIOLATION || hr == NativeMethods.ERROR_LOCK_VIOLATION;
        }

        if (ex is Win32Exception w32)
        {
            return w32.NativeErrorCode is NativeMethods.ERROR_SHARING_VIOLATION or NativeMethods.ERROR_LOCK_VIOLATION;
        }

        return false;
    }

    public static Task<OperationOutcome> MoveToRecycleBinAsync(string path)
    {
        return Task.Run(() =>
        {
            if (!PathExists(path))
            {
                return OperationOutcome.Fail($"The target no longer exists: {path}");
            }

            if (CriticalProcessGuard.IsProtectedSystemPath(path))
            {
                return new OperationOutcome
                {
                    Success = false,
                    Message = "Protected Windows OS path cannot be deleted or scheduled for boot deletion",
                    IsProtectedSystemPathBlocked = true
                };
            }

            int recycled = 0;
            try
            {
                using var scope = DeleteFixDeletionScope.Open(path);
                foreach (string item in scope.Items)
                {
                    // The parent stays pinned while the shell processes this one entry.
                    // Never delegate recursive walking or connected-file expansion to the shell.
                    scope.PrepareShellItem(item);
                    var op = new SHFILEOPSTRUCTW
                    {
                        wFunc = FO_DELETE,
                        pFrom = item + "\0\0",
                        fFlags = (ushort)(FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI |
                                          FOF_SILENT | FOF_NORECURSION | FOF_NO_CONNECTED_ELEMENTS)
                    };
                    int result = SHFileOperationW(ref op);
                    if (result != 0 || op.fAnyOperationsAborted || PathExists(item))
                    {
                        return OperationOutcome.Fail(
                            $"Recycled {recycled} item(s); could not recycle {item} (shell result {result}).", recycled);
                    }
                    recycled++;
                }
                return ActionLog.WithRecordResult(OperationOutcome.Ok($"Moved {recycled} item(s) to the Recycle Bin: {path}", recycled),
                    RecordDelete(path, "Moved verified items to the Recycle Bin individually."));
            }
            catch (Exception ex)
            {
                return OperationOutcome.Fail($"Recycled {recycled} item(s); could not complete recycling: {ex.Message}", recycled);
            }
        });
    }

    public static Task<OperationOutcome> ForceDeletePermanentAsync(string path)
    {
        return Task.Run(() => ForceDeletePermanentCore(path));
    }

    /// <summary>Direct attribute-reset + retry deletion engine (dialog-free).</summary>
    public static OperationOutcome ForceDeletePermanentCore(string path)
    {
        if (!PathExists(path))
        {
            return OperationOutcome.Ok($"The target is already gone: {path}");
        }

        if (CriticalProcessGuard.IsProtectedSystemPath(path))
        {
            return new OperationOutcome
            {
                Success = false,
                Message = "Protected Windows OS path cannot be deleted or scheduled for boot deletion",
                IsProtectedSystemPathBlocked = true
            };
        }

        Exception? last = null;

        for (int attempt = 1; attempt <= DeleteRetryCount; attempt++)
        {
            try
            {
                using (var scope = DeleteFixDeletionScope.Open(path))
                {
                    foreach (string item in scope.Items)
                    {
                        scope.DeleteItem(item);
                    }
                }

                if (!PathExists(path))
                {
                    return ActionLog.WithRecordResult(OperationOutcome.Ok($"Permanently deleted: {path}"),
                        RecordDelete(path, "Permanently deleted; this action cannot be reversed."));
                }
            }
            catch (Exception ex)
            {
                last = ex;
                if (!IsSharingViolation(ex) && attempt == DeleteRetryCount)
                {
                    break;
                }
            }

            if (attempt < DeleteRetryCount)
            {
                Thread.Sleep(DeleteRetryDelayMs);
            }
        }

        if (!PathExists(path))
        {
            return ActionLog.WithRecordResult(OperationOutcome.Ok($"Permanently deleted: {path}"),
                RecordDelete(path, "Permanently deleted; this action cannot be reversed."));
        }

        if (last is not null)
        {
            if (IsSharingViolation(last))
            {
                return OperationOutcome.Fail("The target could not be deleted because it is still in use or open in another program: " + last.Message);
            }

            if (last is UnauthorizedAccessException)
            {
                return OperationOutcome.Fail("Access denied while deleting the target. It may still be locked or protected. " + last.Message);
            }

            return OperationOutcome.Fail("Permanent delete failed: " + last.Message);
        }

        return OperationOutcome.Fail("Permanent delete failed for an unknown reason.");
    }

    public static Task<OperationOutcome> MoveOrRenameAsync(string sourcePath, string destinationPath)
    {
        return Task.Run(() =>
        {
            if (!PathExists(sourcePath))
            {
                return OperationOutcome.Fail($"The source no longer exists: {sourcePath}");
            }

            if (string.IsNullOrWhiteSpace(destinationPath))
            {
                return OperationOutcome.Fail("A destination path is required.");
            }

            string source;
            string destination;

            try
            {
                source = Path.GetFullPath(sourcePath);
                destination = Path.GetFullPath(destinationPath);
            }
            catch (Exception ex)
            {
                return OperationOutcome.Fail("Invalid source or destination path: " + ex.Message);
            }

            string comparisonSource = source.TrimEnd(Path.DirectorySeparatorChar);
            string comparisonDestination = destination.TrimEnd(Path.DirectorySeparatorChar);

            if (string.Equals(comparisonSource, comparisonDestination, StringComparison.OrdinalIgnoreCase))
            {
                return OperationOutcome.Ok("Source and destination are identical; nothing to move.");
            }

            // A move removes the source entry, so a protected OS path stays outside its scope
            // on either side of the operation.
            if (CriticalProcessGuard.IsProtectedSystemPath(source) ||
                CriticalProcessGuard.IsProtectedSystemPath(destination))
            {
                return new OperationOutcome
                {
                    Success = false,
                    Message = "Protected Windows OS path cannot be moved.",
                    IsProtectedSystemPathBlocked = true
                };
            }

            if (PathExists(destination))
            {
                return OperationOutcome.Fail($"The destination already exists: {destination}");
            }

            bool sourceIsDirectory = Directory.Exists(source);

            if (sourceIsDirectory &&
                comparisonDestination.StartsWith(
                    comparisonSource + Path.DirectorySeparatorChar,
                    StringComparison.OrdinalIgnoreCase))
            {
                return OperationOutcome.Fail("A folder cannot be moved inside itself.");
            }

            string? parent = Path.GetDirectoryName(destination);
            if (string.IsNullOrWhiteSpace(parent) || !Directory.Exists(parent))
            {
                return OperationOutcome.Fail($"The destination folder does not exist: {parent}");
            }

            try
            {
                ClearRestrictiveAttributes(source);

                string sourceRoot = Path.GetPathRoot(source) ?? string.Empty;
                string destinationRoot = Path.GetPathRoot(destination) ?? string.Empty;
                bool sameVolume = string.Equals(sourceRoot, destinationRoot, StringComparison.OrdinalIgnoreCase);

                if (sameVolume)
                {
                    if (sourceIsDirectory)
                    {
                        Directory.Move(source, destination);
                    }
                    else
                    {
                        File.Move(source, destination);
                    }
                }
                else
                {
                    string stage = Path.Combine(parent!, ".corefix-move-" + Guid.NewGuid().ToString("N"));
                    bool published = false;
                    try
                    {
                        using var scope = DeleteFixDeletionScope.Open(source);
                        var hashes = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
                        var stagedFiles = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                        foreach (string item in scope.Items.Reverse())
                        {
                            string target = sourceIsDirectory
                                ? Path.Combine(stage, Path.GetRelativePath(source, item)) : stage;
                            if (Directory.Exists(item)) Directory.CreateDirectory(target);
                            else
                            {
                                hashes[item] = CopyStableFile(item, target);
                                stagedFiles[item] = target;
                            }
                        }

                        // Verify every staged copy before it becomes visible at the destination.
                        // A mismatch keeps the staging directory private and deletes it below.
                        foreach (var staged in stagedFiles)
                        {
                            if (!HashFile(staged.Value).AsSpan().SequenceEqual(hashes[staged.Key]))
                            {
                                throw new IOException(
                                    "The staged copy does not match its source and was not published: " + staged.Key);
                            }
                        }

                        // Publish only the verified snapshot, then remove only its recorded items.
                        if (sourceIsDirectory) Directory.Move(stage, destination);
                        else File.Move(stage, destination);
                        published = true;
                        int removed = 0;
                        var cleanupErrors = new List<string>();
                        foreach (string item in scope.Items)
                        {
                            try { scope.DeleteItem(item, hashes.GetValueOrDefault(item)); removed++; }
                            catch (Exception ex) { cleanupErrors.Add(item + ": " + ex.Message); }
                        }
                        if (cleanupErrors.Count > 0)
                        {
                            var partial = OperationOutcome.Fail("Copy completed at " + destination +
                                "; source cleanup is incomplete. Changed or new source content was preserved.", removed);
                            partial.Details.AddRange(cleanupErrors);
                            return partial;
                        }
                    }
                    finally
                    {
                        if (!published)
                        {
                            // Only this operation's unique staging target is eligible for cleanup.
                            if (PathExists(stage)) ForceDeletePermanentCore(stage);
                        }
                    }
                }

                return OperationOutcome.Ok($"Moved to: {destination}");
            }
            catch (UnauthorizedAccessException ex)
            {
                return OperationOutcome.Fail(
                    "Access denied while moving the target. Restart as Administrator if the item is protected. " +
                    ex.Message);
            }
            catch (IOException ex)
            {
                return OperationOutcome.Fail(
                    "The target is still locked or the destination is unavailable: " + ex.Message);
            }
            catch (Exception ex)
            {
                return OperationOutcome.Fail("Move/rename failed: " + ex.Message);
            }
        });
    }

    public static OperationOutcome ScheduleDeleteOnReboot(string path)
    {
        if (!PathExists(path))
        {
            return OperationOutcome.Ok($"The target is already gone: {path}");
        }

        if (CriticalProcessGuard.IsProtectedSystemPath(path))
        {
            return new OperationOutcome
            {
                Success = false,
                Message = "Protected Windows OS path cannot be deleted or scheduled for boot deletion",
                IsProtectedSystemPathBlocked = true
            };
        }

        var details = new List<string>();
        int scheduled = 0;
        int failed = 0;

        try
        {
            using var scope = DeleteFixDeletionScope.Open(path);
            foreach (string item in scope.Items)
            {
                if (ScheduleSingle(item, details)) scheduled++;
                else failed++;
            }
        }
        catch (Exception ex)
        {
            failed++;
            details.Add("Scope validation or enumeration failed: " + ex.Message);
            if (scheduled == 0)
            {
                return OperationOutcome.Fail("Deletion scheduling blocked: " + ex.Message, 0);
            }
        }

        if (failed == 0)
        {
            bool recorded = ActionLog.Default.Record(
                ActionKinds.ScheduledDelete,
                path,
                $"Scheduled {scheduled} item(s) for deletion on the next Windows reboot.");

            var success = OperationOutcome.Ok(
                $"Scheduled {scheduled} item(s) for deletion on the next Windows reboot.",
                scheduled);

            success.Details.AddRange(details);
            return ActionLog.WithRecordResult(success, recorded);
        }

        var outcome = OperationOutcome.Fail(
            $"Scheduled {scheduled} item(s), but {failed} item(s) could not be scheduled. " +
            "Deletion on reboot requires Administrator rights.",
            scheduled);

        outcome.Details.AddRange(details);
        return outcome;
    }

    private static bool RecordDelete(string path, string detail)
        => ActionLog.Default.Record(ActionKinds.Delete, path, detail);

    /// <summary>
    /// Recursively removes ReadOnly, Hidden and System flags. Returns the number of items whose
    /// attributes were changed.
    /// </summary>
    public static int ClearRestrictiveAttributes(string path)
    {
        if (CriticalProcessGuard.IsProtectedSystemPath(path)) return 0;
        using var scope = DeleteFixDeletionScope.Open(path);
        int changed = 0;
        foreach (string item in scope.Items)
        {
            if (scope.ResetItemAttributes(item)) changed++;
        }
        return changed;
    }

    private static bool ScheduleSingle(string path, List<string> details)
    {
        try
        {
            if (NativeMethods.MoveFileExW(path, null, NativeMethods.MOVEFILE_DELAY_UNTIL_REBOOT))
            {
                details.Add("Scheduled: " + path);
                return true;
            }

            int error = Marshal.GetLastWin32Error();
            details.Add($"Failed: {path} — {NativeMethods.FormatWin32Error(error)}");
            return false;
        }
        catch (Exception ex)
        {
            details.Add($"Failed: {path} — {ex.Message}");
            return false;
        }
    }

    private static byte[] CopyStableFile(string source, string destination)
    {
        using var handle = NativeMethods.CreateFileW(source, NativeMethods.GENERIC_READ,
            NativeMethods.FILE_SHARE_READ, IntPtr.Zero, NativeMethods.OPEN_EXISTING,
            0x00200000 /* FILE_FLAG_OPEN_REPARSE_POINT */, IntPtr.Zero);
        if (handle.IsInvalid) throw new IOException("Cannot open a stable source: " + source);
        // The containing directories are pinned by the scope; reject a file link as well.
        if ((File.GetAttributes(source) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Copy blocked at a reparse point: " + source);
        using var input = new FileStream(handle, FileAccess.Read);
        using var output = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        byte[] hash = System.Security.Cryptography.SHA256.HashData(input);
        input.Position = 0;
        input.CopyTo(output);
        output.Flush(true);
        if (output.Length != input.Length) throw new IOException("The staged copy has an unexpected length.");
        return hash;
    }

    private static byte[] HashFile(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return System.Security.Cryptography.SHA256.HashData(stream);
    }

    private static bool PathExists(string path)
    {
        try
        {
            File.GetAttributes(path);
            return true;
        }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
        catch
        {
            // An inaccessible target still needs verification, rather than an "already gone" result.
            return true;
        }
    }
}

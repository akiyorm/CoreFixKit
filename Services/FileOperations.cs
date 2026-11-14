using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.VisualBasic.FileIO;
using WhyCantIDelete.Interop;
using WhyCantIDelete.Models;

namespace WhyCantIDelete.Services;

/// <summary>
/// Post-unlock file-system operations: recycle bin, permanent delete, rename/move and reboot scheduling.
/// </summary>
public static class FileOperations
{
    public static Task<OperationOutcome> MoveToRecycleBinAsync(string path)
    {
        return Task.Run(() =>
        {
            if (!PathExists(path))
            {
                return OperationOutcome.Fail($"The target no longer exists: {path}");
            }

            try
            {
                if (Directory.Exists(path))
                {
                    FileSystem.DeleteDirectory(
                        path,
                        UIOption.OnlyErrorDialogs,
                        RecycleOption.SendToRecycleBin,
                        UICancelOption.DoNothing);
                }
                else
                {
                    FileSystem.DeleteFile(
                        path,
                        UIOption.OnlyErrorDialogs,
                        RecycleOption.SendToRecycleBin,
                        UICancelOption.DoNothing);
                }

                return OperationOutcome.Ok($"Moved to the Recycle Bin: {path}");
            }
            catch (OperationCanceledException)
            {
                return OperationOutcome.Fail("The Recycle Bin operation was cancelled.");
            }
            catch (Exception ex)
            {
                return OperationOutcome.Fail($"Could not move the target to the Recycle Bin: {ex.Message}");
            }
        });
    }

    public static Task<OperationOutcome> ForceDeletePermanentAsync(string path)
    {
        return Task.Run(() =>
        {
            if (!PathExists(path))
            {
                return OperationOutcome.Ok($"The target is already gone: {path}");
            }

            try
            {
                ClearRestrictiveAttributes(path);

                if (Directory.Exists(path))
                {
                    Directory.Delete(path, recursive: true);
                }
                else
                {
                    File.Delete(path);
                }

                return OperationOutcome.Ok($"Permanently deleted: {path}");
            }
            catch (UnauthorizedAccessException ex)
            {
                return OperationOutcome.Fail(
                    "Access denied while deleting the target. It may still be locked or owned by another user. " +
                    ex.Message);
            }
            catch (IOException ex)
            {
                return OperationOutcome.Fail(
                    "The target could not be deleted because it is still in use: " + ex.Message);
            }
            catch (Exception ex)
            {
                return OperationOutcome.Fail("Permanent delete failed: " + ex.Message);
            }
        });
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
                    if (sourceIsDirectory)
                    {
                        CopyDirectoryRecursive(source, destination);
                        ClearRestrictiveAttributes(source);
                        Directory.Delete(source, recursive: true);
                    }
                    else
                    {
                        File.Copy(source, destination, overwrite: false);
                        ClearRestrictiveAttributes(source);
                        File.Delete(source);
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

        var details = new List<string>();
        int scheduled = 0;
        int failed = 0;

        if (File.Exists(path))
        {
            if (ScheduleSingle(path, details))
            {
                scheduled++;
            }
            else
            {
                failed++;
            }
        }
        else
        {
            var files = new List<string>();
            var directories = new List<string>();

            try
            {
                var options = new EnumerationOptions
                {
                    RecurseSubdirectories = true,
                    IgnoreInaccessible = true,
                    ReturnSpecialDirectories = false,
                    AttributesToSkip = 0
                };

                files.AddRange(Directory.EnumerateFiles(path, "*", options));
                directories.AddRange(Directory.EnumerateDirectories(path, "*", options));
            }
            catch (Exception ex)
            {
                details.Add("Directory enumeration failed: " + ex.Message);
            }

            foreach (string file in files)
            {
                if (ScheduleSingle(file, details))
                {
                    scheduled++;
                }
                else
                {
                    failed++;
                }
            }

            foreach (string directory in directories.OrderByDescending(d => d.Length))
            {
                if (ScheduleSingle(directory, details))
                {
                    scheduled++;
                }
                else
                {
                    failed++;
                }
            }

            if (ScheduleSingle(path, details))
            {
                scheduled++;
            }
            else
            {
                failed++;
            }
        }

        if (failed == 0)
        {
            var success = OperationOutcome.Ok(
                $"Scheduled {scheduled} item(s) for deletion on the next Windows reboot.",
                scheduled);

            success.Details.AddRange(details);
            return success;
        }

        var outcome = OperationOutcome.Fail(
            $"Scheduled {scheduled} item(s), but {failed} item(s) could not be scheduled. " +
            "Deletion on reboot requires Administrator rights.",
            scheduled);

        outcome.Details.AddRange(details);
        return outcome;
    }

    /// <summary>
    /// Recursively removes ReadOnly, Hidden and System flags. Returns the number of items whose
    /// attributes were changed.
    /// </summary>
    public static int ClearRestrictiveAttributes(string path)
    {
        int changed = 0;

        try
        {
            if (File.Exists(path))
            {
                return ResetAttributes(path) ? 1 : 0;
            }

            if (!Directory.Exists(path))
            {
                return 0;
            }

            var options = new EnumerationOptions
            {
                RecurseSubdirectories = true,
                IgnoreInaccessible = true,
                ReturnSpecialDirectories = false,
                AttributesToSkip = 0
            };

            var files = new List<string>();
            var directories = new List<string>();

            try
            {
                files.AddRange(Directory.EnumerateFiles(path, "*", options));
                directories.AddRange(Directory.EnumerateDirectories(path, "*", options));
            }
            catch
            {
                // Continue with whatever was enumerated; deletion will report remaining errors.
            }

            foreach (string file in files)
            {
                if (ResetAttributes(file))
                {
                    changed++;
                }
            }

            foreach (string directory in directories.OrderByDescending(d => d.Length))
            {
                if (ResetAttributes(directory))
                {
                    changed++;
                }
            }

            if (ResetAttributes(path))
            {
                changed++;
            }
        }
        catch
        {
            // Attribute cleanup is best effort; callers surface the real deletion error.
        }

        return changed;
    }

    private static bool ResetAttributes(string path)
    {
        try
        {
            FileAttributes attributes = File.GetAttributes(path);

            if (attributes == FileAttributes.Normal)
            {
                return false;
            }

            // Directories need Directory flag preserved, otherwise they turn into files.
            FileAttributes cleaned = attributes &
                                     ~(FileAttributes.ReadOnly | FileAttributes.Hidden |
                                       FileAttributes.System | FileAttributes.Temporary);

            if ((attributes & FileAttributes.Directory) == 0 && cleaned == 0)
            {
                cleaned = FileAttributes.Normal;
            }

            if (cleaned != attributes)
            {
                File.SetAttributes(path, cleaned);
                return true;
            }
        }
        catch
        {
            // Ignore individual failures; recursive delete reports the actionable error.
        }

        return false;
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

    private static void CopyDirectoryRecursive(string source, string destination)
    {
        Directory.CreateDirectory(destination);

        foreach (string file in Directory.EnumerateFiles(source))
        {
            string target = Path.Combine(destination, Path.GetFileName(file));
            File.Copy(file, target, overwrite: false);
        }

        foreach (string directory in Directory.EnumerateDirectories(source))
        {
            string target = Path.Combine(destination, Path.GetFileName(directory));
            CopyDirectoryRecursive(directory, target);
        }
    }

    private static bool PathExists(string path)
        => File.Exists(path) || Directory.Exists(path);
}

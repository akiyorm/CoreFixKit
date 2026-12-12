using System;
using Microsoft.Win32;
using WhyCantIDelete.Models;

namespace WhyCantIDelete.Services;

/// <summary>
/// Opt-in Windows Explorer context menu integration.
/// Everything is written under <c>HKCU\Software\Classes</c> so a standard user can
/// toggle the verb without elevation. The verb is never registered unless the user
/// explicitly enables it in Settings.
/// </summary>
public static class ShellContextMenuService
{
    private const string FileVerbRootPath = @"Software\Classes\*\shell\CoreFixKit";
    private const string FileVerbCommandPath = @"Software\Classes\*\shell\CoreFixKit\command";
    private const string DirectoryVerbRootPath = @"Software\Classes\Directory\shell\CoreFixKit";
    private const string DirectoryVerbCommandPath = @"Software\Classes\Directory\shell\CoreFixKit\command";

    private const string VerbDisplayName = "Inspect with CoreFixKit";

    private static string VerbIconSource => $"\"{AppInfo.ExecutablePath}\",0";

    private static string VerbCommandLine => $"\"{AppInfo.ExecutablePath}\" \"%1\"";

    /// <summary>
    /// True only when the per-user file verb exists and still points at this executable.
    /// </summary>
    public static string? LastError { get; private set; }

    public static bool IsRegistered()
    {
        try
        {
            using var transaction = PersistentFile.Acquire(System.IO.Path.Combine(AppInfo.DataDirectory, "shell-registration"));
            return Matches(FileVerbRootPath, FileVerbCommandPath) && Matches(DirectoryVerbRootPath, DirectoryVerbCommandPath);
        }
        catch { return false; }
    }

    private static bool Matches(string rootPath, string commandPath)
    {
        using var root = Registry.CurrentUser.OpenSubKey(rootPath);
        using var command = Registry.CurrentUser.OpenSubKey(commandPath);
        return string.Equals(command?.GetValue(null) as string, VerbCommandLine, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(root?.GetValue(null) as string, VerbDisplayName, StringComparison.Ordinal) &&
            string.Equals(root?.GetValue("Icon") as string, VerbIconSource, StringComparison.OrdinalIgnoreCase);
    }

    public static OperationOutcome SetEnabled(bool enabled)
    {
        try
        {
            using var transaction = PersistentFile.Acquire(System.IO.Path.Combine(AppInfo.DataDirectory, "shell-registration"));
            // Capture both keys before any write; failure leaves their previous state recoverable.
            Snapshot? files = Capture(FileVerbRootPath);
            Snapshot? directories = Capture(DirectoryVerbRootPath);
            try
            {
                if (enabled)
                {
                    WriteVerb(FileVerbRootPath, FileVerbCommandPath);
                    WriteVerb(DirectoryVerbRootPath, DirectoryVerbCommandPath);
                    if (!Matches(FileVerbRootPath, FileVerbCommandPath) || !Matches(DirectoryVerbRootPath, DirectoryVerbCommandPath))
                        throw new InvalidOperationException("The Explorer registrations could not be verified.");
                }
                else
                {
                    // Remove stale/partial CoreFixKit keys even if they point at an old executable.
                    Registry.CurrentUser.DeleteSubKeyTree(FileVerbRootPath, false);
                    Registry.CurrentUser.DeleteSubKeyTree(DirectoryVerbRootPath, false);
                }
                LastError = null;
                return OperationOutcome.Ok(enabled ? "Explorer context menu enabled." : "Explorer context menu removed.");
            }
            catch (Exception ex)
            {
                var failures = new System.Collections.Generic.List<string>();
                try { Restore(FileVerbRootPath, files); } catch (Exception rollback) { failures.Add(rollback.Message); }
                try { Restore(DirectoryVerbRootPath, directories); } catch (Exception rollback) { failures.Add(rollback.Message); }
                LastError = ex.Message + (failures.Count == 0 ? " Previous registrations restored." : " Rollback incomplete: " + string.Join("; ", failures));
                return OperationOutcome.Fail("Could not update Explorer context menu: " + LastError);
            }
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
            return OperationOutcome.Fail("Could not update Explorer context menu: " + ex.Message);
        }
    }

    /// <summary>
    /// Reconciles the saved preference with the registry at startup. The failure is returned so
    /// the window can show it; it is never only written to the trace log.
    /// </summary>
    public static OperationOutcome SyncWithSetting(bool enabled)
    {
        OperationOutcome result = SetEnabled(enabled);
        if (!result.Success)
        {
            System.Diagnostics.Trace.TraceWarning("CoreFixKit shell registration: {0}", result.Message);
        }

        return result;
    }

    private sealed record ValueSnapshot(string Name, object Value, RegistryValueKind Kind);
    private sealed record Snapshot(ValueSnapshot[] Values, System.Collections.Generic.Dictionary<string, Snapshot> Children);

    private static Snapshot? Capture(string path, int depth = 0)
    {
        if (depth > 8) throw new InvalidOperationException("Unexpected registry subtree below the CoreFixKit menu key.");
        using var key = Registry.CurrentUser.OpenSubKey(path);
        if (key is null) return null;
        var values = key.GetValueNames().Select(name => new ValueSnapshot(name,
            key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames)
                ?? throw new InvalidOperationException("A menu registry value could not be read."), key.GetValueKind(name))).ToArray();
        var children = new System.Collections.Generic.Dictionary<string, Snapshot>(StringComparer.OrdinalIgnoreCase);
        foreach (string child in key.GetSubKeyNames()) children[child] = Capture(path + "\\" + child, depth + 1)!;
        return new Snapshot(values, children);
    }

    private static void Restore(string path, Snapshot? snapshot)
    {
        Registry.CurrentUser.DeleteSubKeyTree(path, false);
        if (snapshot is null) return;
        using var key = Registry.CurrentUser.CreateSubKey(path, true)
            ?? throw new InvalidOperationException("Could not restore the previous menu key.");
        foreach (var value in snapshot.Values) key.SetValue(value.Name, value.Value, value.Kind);
        foreach (var child in snapshot.Children) Restore(path + "\\" + child.Key, child.Value);
    }

    private static void WriteVerb(string rootPath, string commandPath)
    {
        using RegistryKey rootKey = Registry.CurrentUser.CreateSubKey(rootPath, writable: true)
            ?? throw new InvalidOperationException("Could not create the context menu key.");
        rootKey.SetValue(null, VerbDisplayName, RegistryValueKind.String);
        rootKey.SetValue("Icon", VerbIconSource, RegistryValueKind.String);

        using RegistryKey commandKey = Registry.CurrentUser.CreateSubKey(commandPath, writable: true)
            ?? throw new InvalidOperationException("Could not create the context menu command key.");
        commandKey.SetValue(null, VerbCommandLine, RegistryValueKind.String);
    }
}

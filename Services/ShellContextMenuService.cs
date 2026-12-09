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
    public static bool IsRegistered()
    {
        try
        {
            using RegistryKey? commandKey = Registry.CurrentUser.OpenSubKey(FileVerbCommandPath, writable: false);

            if (commandKey is null)
            {
                return false;
            }

            string? command = commandKey.GetValue(null) as string;

            if (string.IsNullOrWhiteSpace(command))
            {
                return false;
            }

            string? executablePath = AppInfo.ExecutablePath;

            return !string.IsNullOrWhiteSpace(executablePath) &&
                   command.IndexOf(executablePath, StringComparison.OrdinalIgnoreCase) >= 0;
        }
        catch
        {
            // An unreadable registry view is reported as "not registered".
            return false;
        }
    }

    /// <summary>
    /// Creates or removes the per-user Explorer verbs for files and directories.
    /// </summary>
    public static OperationOutcome SetEnabled(bool enabled)
    {
        try
        {
            if (enabled)
            {
                WriteVerb(FileVerbRootPath, FileVerbCommandPath);
                WriteVerb(DirectoryVerbRootPath, DirectoryVerbCommandPath);
                return OperationOutcome.Ok("Explorer context menu enabled.");
            }

            Registry.CurrentUser.DeleteSubKeyTree(FileVerbRootPath, throwOnMissingSubKey: false);
            Registry.CurrentUser.DeleteSubKeyTree(DirectoryVerbRootPath, throwOnMissingSubKey: false);
            return OperationOutcome.Ok("Explorer context menu removed.");
        }
        catch (Exception ex)
        {
            return OperationOutcome.Fail("Could not update Explorer context menu: " + ex.Message);
        }
    }

    /// <summary>
    /// Keeps the registry in sync with the persisted preference at startup.
    /// Failures are swallowed so a locked-down profile never blocks the app.
    /// </summary>
    public static void SyncWithSetting(bool enabled)
    {
        try
        {
            if (enabled)
            {
                // Refreshing on every launch keeps the command line valid if the
                // executable was moved or the build output path changed.
                SetEnabled(true);
                return;
            }

            if (IsRegistered())
            {
                SetEnabled(false);
            }
        }
        catch
        {
            // Startup must never be interrupted by shell integration state.
        }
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

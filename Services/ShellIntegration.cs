using Microsoft.Win32;
using WhyCantIDelete.Models;

namespace WhyCantIDelete.Services;

/// <summary>
/// Per-user Explorer context menu registration under HKEY_CURRENT_USER (no administrator required).
/// </summary>
public static class ShellIntegration
{
    private const string MenuKeyName = "WhyCantIDelete";
    private const string MenuLabel = "Check Locks with WhyCantIDelete";
    private const string FileMenuPath = @"Software\Classes\*\shell\" + MenuKeyName;
    private const string DirectoryMenuPath = @"Software\Classes\Directory\shell\" + MenuKeyName;
    private const string BackgroundMenuPath = @"Software\Classes\Directory\Background\shell\" + MenuKeyName;

    public static string ExecutablePath
    {
        get
        {
            string? processPath = Environment.ProcessPath;

            if (!string.IsNullOrWhiteSpace(processPath) && File.Exists(processPath))
            {
                return processPath;
            }

            return Path.Combine(AppContext.BaseDirectory, "WhyCantIDelete.exe");
        }
    }

    public static bool IsContextMenuRegistered()
    {
        try
        {
            return IsMenuComplete(FileMenuPath) &&
                   IsMenuComplete(DirectoryMenuPath) &&
                   IsMenuComplete(BackgroundMenuPath);
        }
        catch
        {
            return false;
        }
    }

    public static OperationOutcome RegisterContextMenu()
    {
        try
        {
            string executable = ExecutablePath;

            if (!File.Exists(executable))
            {
                return OperationOutcome.Fail("The application executable could not be located: " + executable);
            }

            WriteMenu(FileMenuPath, executable, "\"%1\"");
            WriteMenu(DirectoryMenuPath, executable, "\"%1\"");
            WriteMenu(BackgroundMenuPath, executable, "\"%V\"");

            return OperationOutcome.Ok("Explorer context menu registered for files and folders.", 3);
        }
        catch (UnauthorizedAccessException ex)
        {
            return OperationOutcome.Fail("Windows blocked the registry update: " + ex.Message);
        }
        catch (Exception ex)
        {
            return OperationOutcome.Fail("Could not register the Explorer context menu: " + ex.Message);
        }
    }

    public static OperationOutcome UnregisterContextMenu()
    {
        try
        {
            Registry.CurrentUser.DeleteSubKeyTree(FileMenuPath, throwOnMissingSubKey: false);
            Registry.CurrentUser.DeleteSubKeyTree(DirectoryMenuPath, throwOnMissingSubKey: false);
            Registry.CurrentUser.DeleteSubKeyTree(BackgroundMenuPath, throwOnMissingSubKey: false);

            return OperationOutcome.Ok("Explorer context menu removed.", 3);
        }
        catch (UnauthorizedAccessException ex)
        {
            return OperationOutcome.Fail("Windows blocked the registry update: " + ex.Message);
        }
        catch (Exception ex)
        {
            return OperationOutcome.Fail("Could not remove the Explorer context menu: " + ex.Message);
        }
    }

    private static void WriteMenu(string keyPath, string executable, string argument)
    {
        using RegistryKey key = Registry.CurrentUser.CreateSubKey(keyPath, writable: true);

        key.SetValue(null, MenuLabel, RegistryValueKind.String);
        key.SetValue("Icon", executable, RegistryValueKind.String);

        using RegistryKey command = key.CreateSubKey("command", writable: true);
        command.SetValue(null, $"\"{executable}\" {argument}", RegistryValueKind.String);
    }

    private static bool IsMenuComplete(string keyPath)
    {
        using RegistryKey? key = Registry.CurrentUser.OpenSubKey(keyPath);
        using RegistryKey? command = key?.OpenSubKey("command");

        if (command?.GetValue(null) is not string commandLine)
        {
            return false;
        }

        return commandLine.Contains("WhyCantIDelete", StringComparison.OrdinalIgnoreCase);
    }
}

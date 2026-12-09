using System;
using Microsoft.Win32;
using WhyCantIDelete.Models;

namespace WhyCantIDelete.Services;

/// <summary>
/// Per-user "start with Windows" registration for the tray sentinel.
/// Uses the current user's Run key only; it never touches shell verbs, file associations or HKLM.
/// </summary>
public static class StartupRegistration
{
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";

    private const string ValueName = "CoreFixKit";

    /// <summary>Command line written to the Run key: the app starts hidden in the tray.</summary>
    internal static string BuildCommand(string executablePath)
        => "\"" + executablePath + "\" --tray";

    /// <summary>True when the Run value exists and still points at this executable.</summary>
    public static bool IsEnabled()
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: false);
            if (key?.GetValue(ValueName) is not string stored || string.IsNullOrWhiteSpace(stored))
            {
                return false;
            }

            return string.Equals(stored, BuildCommand(AppInfo.ExecutablePath), StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            // A restricted profile must read as "not registered" rather than crash the shell.
            return false;
        }
    }

    /// <summary>Creates or removes the per-user Run value.</summary>
    public static OperationOutcome SetEnabled(bool enabled)
    {
        try
        {
            using RegistryKey key = Registry.CurrentUser.CreateSubKey(RunKeyPath, writable: true)
                ?? throw new InvalidOperationException("The per-user Run key is not available.");

            if (!enabled)
            {
                key.DeleteValue(ValueName, throwOnMissingValue: false);
                return OperationOutcome.Ok("CoreFixKit will no longer start with Windows.");
            }

            key.SetValue(ValueName, BuildCommand(AppInfo.ExecutablePath), RegistryValueKind.String);
            return OperationOutcome.Ok("CoreFixKit will start in the tray with Windows.");
        }
        catch (UnauthorizedAccessException)
        {
            return OperationOutcome.Fail("This user profile does not allow start-up registration.");
        }
        catch (Exception ex)
        {
            return OperationOutcome.Fail("Start-up registration failed: " + ex.Message);
        }
    }
}

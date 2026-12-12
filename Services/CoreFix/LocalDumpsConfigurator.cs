using System;
using System.Collections.Generic;
using System.IO;
using Microsoft.Win32;
using WhyCantIDelete.Models;

namespace WhyCantIDelete.Services.CoreFix;

/// <summary>One registry value written by the LocalDumps wizard.</summary>
public sealed record RegistryValueSpec(string Name, object Value, RegistryValueKind Kind);

/// <summary>Current Windows Error Reporting LocalDumps configuration, as read from HKLM.</summary>
public sealed class LocalDumpsStatus
{
    public bool Enabled { get; init; }

    public string DumpFolder { get; init; } = string.Empty;

    public int DumpType { get; init; }

    public int DumpCount { get; init; }

    public bool IsAdministrator { get; init; }

    public string DumpTypeText => DumpType switch
    {
        0 => "custom",
        1 => "mini",
        2 => "full",
        _ => "type " + DumpType
    };

    public string BadgeText => Enabled ? "ENABLED" : "NOT CONFIGURED";

    public string SummaryText => Enabled
        ? "Windows writes a " + DumpTypeText + " dump for each crash (up to " +
          (DumpCount <= 0 ? "unlimited" : DumpCount.ToString()) + " per application)."
        : "Windows is not collecting local crash dumps on this PC.";

    public string DetailText => Enabled
        ? "Folder: " + DumpFolder +
          (IsAdministrator ? string.Empty : " · changes require Administrator rights")
        : "Enabling it lets the next crash produce a .dmp automatically, so CrashFix can resolve " +
          "the exact faulting module and offset instead of only the WER signature.";

    public string ActionHintText => IsAdministrator
        ? string.Empty
        : "Administrator rights are required to change this machine-wide setting.";
}

/// <summary>
/// Guided configuration of the Windows Error Reporting LocalDumps key
/// (<c>HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps</c>).
/// CrashFix already recommends this key when a WER report has no dump; the wizard turns that
/// recommendation into one click. The tool only writes the documented <c>DumpFolder</c>,
/// <c>DumpType</c> and <c>DumpCount</c> values.
/// </summary>
public static class LocalDumpsConfigurator
{
    public static event Action? ConfigurationChanged;
    private static void NotifyConfigurationChanged()
    {
        if (ConfigurationChanged is not { } handlers) return;
        foreach (Action handler in handlers.GetInvocationList())
            try { handler(); } catch (Exception ex) { System.Diagnostics.Trace.TraceWarning("LocalDumps watcher refresh: {0}", ex.Message); }
    }

    private const string OwnershipKeyPath = @"SOFTWARE\CoreFixKit\ManagedLocalDumps";

    internal const string GlobalKeyPath = @"SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps";

    /// <summary><c>MiniDumpNormal</c>: module list, exception record and system info without full memory.</summary>
    public const int RecommendedDumpType = 1;

    public const int RecommendedDumpCount = 10;

    public static string DefaultDumpFolder => Path.Combine(AppInfo.DataDirectory, "dumps");

    /// <summary>Reads the machine-wide configuration. Reading HKLM does not need elevation.</summary>
    public static LocalDumpsStatus Read()
    {
        bool isAdmin = ProcessInspector.IsAdministrator;

        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(GlobalKeyPath, writable: false);

            if (key is null)
            {
                return new LocalDumpsStatus
                {
                    Enabled = false,
                    DumpFolder = DefaultDumpFolder,
                    DumpType = RecommendedDumpType,
                    DumpCount = RecommendedDumpCount,
                    IsAdministrator = isAdmin
                };
            }

            string folder = key.GetValue("DumpFolder") as string ?? DefaultDumpFolder;
            folder = ExpandFolder(folder);

            int dumpType = ReadInt(key, "DumpType", RecommendedDumpType);
            int dumpCount = ReadInt(key, "DumpCount", RecommendedDumpCount);

            return new LocalDumpsStatus
            {
                Enabled = true,
                DumpFolder = folder,
                DumpType = dumpType,
                DumpCount = dumpCount,
                IsAdministrator = isAdmin
            };
        }
        catch
        {
            // An unreadable key must never break CrashFix; report it as "not configured".
            return new LocalDumpsStatus
            {
                Enabled = false,
                DumpFolder = DefaultDumpFolder,
                DumpType = RecommendedDumpType,
                DumpCount = RecommendedDumpCount,
                IsAdministrator = isAdmin
            };
        }
    }

    /// <summary>Enables machine-wide local dump collection in <see cref="DefaultDumpFolder"/>.</summary>
    public static OperationOutcome Enable(string? dumpFolder = null)
    {
        if (!ProcessInspector.IsAdministrator)
        {
            return new OperationOutcome
            {
                Success = false,
                RequiresRestartAsAdmin = true,
                Message = "Administrator privileges are required to enable local dump collection."
            };
        }

        string folder;
        try
        {
            folder = NormalizeDumpFolder(dumpFolder);
            Directory.CreateDirectory(folder);
        }
        catch (Exception ex)
        {
            return OperationOutcome.Fail("The dump folder could not be created: " + ex.Message);
        }

        try
        {
            using var mutex = new Mutex(false, @"Global\CoreFixKit-LocalDumps");
            bool acquired;
            try { acquired = mutex.WaitOne(TimeSpan.FromSeconds(10)); }
            catch (AbandonedMutexException) { acquired = true; }
            if (!acquired) return OperationOutcome.Fail("Another LocalDumps operation is in progress.");
            try
            {
                using RegistryKey key = Registry.LocalMachine.CreateSubKey(GlobalKeyPath, writable: true)
                    ?? throw new InvalidOperationException("The LocalDumps key could not be opened.");
                using RegistryKey? owned = Registry.LocalMachine.OpenSubKey(OwnershipKeyPath);
                if (owned is not null)
                    return OperationOutcome.Fail("CoreFixKit already manages a LocalDumps configuration. Disable it before changing the folder.");
                if (BuildValueSpecs(folder, RecommendedDumpType, RecommendedDumpCount).Any(spec =>
                    key.GetValueNames().Contains(spec.Name, StringComparer.OrdinalIgnoreCase)))
                    return OperationOutcome.Fail("Existing WER configuration belongs to another setup and has been preserved.");

                using RegistryKey state = Registry.LocalMachine.CreateSubKey(OwnershipKeyPath, writable: true)
                    ?? throw new InvalidOperationException("Could not record LocalDumps ownership.");
                state.SetValue("DumpFolder", folder, RegistryValueKind.String);
                state.Flush();
                try
                {
                    foreach (RegistryValueSpec spec in BuildValueSpecs(folder, RecommendedDumpType, RecommendedDumpCount))
                        key.SetValue(spec.Name, spec.Value, spec.Kind);
                }
                catch
                {
                    RemoveOwnedValues(key, folder);
                    Registry.LocalMachine.DeleteSubKey(OwnershipKeyPath, throwOnMissingSubKey: false);
                    throw;
                }
                NotifyConfigurationChanged();
                return OperationOutcome.Ok("Local dump collection enabled. The next crash will write a dump to " + folder + ".");
            }
            finally { mutex.ReleaseMutex(); }
        }
        catch (UnauthorizedAccessException)
        {
            return new OperationOutcome
            {
                Success = false,
                RequiresRestartAsAdmin = true,
                Message = "Administrator privileges are required to enable local dump collection."
            };
        }
        catch (Exception ex)
        {
            return OperationOutcome.Fail("Local dump collection could not be enabled: " + ex.Message);
        }
    }

    /// <summary>Removes only unchanged global values installed by CoreFixKit.</summary>
    public static OperationOutcome Disable()
    {
        if (!ProcessInspector.IsAdministrator)
        {
            return new OperationOutcome
            {
                Success = false,
                RequiresRestartAsAdmin = true,
                Message = "Administrator privileges are required to disable local dump collection."
            };
        }

        try
        {
            using var mutex = new Mutex(false, @"Global\CoreFixKit-LocalDumps");
            bool acquired;
            try { acquired = mutex.WaitOne(TimeSpan.FromSeconds(10)); }
            catch (AbandonedMutexException) { acquired = true; }
            if (!acquired) return OperationOutcome.Fail("Another LocalDumps operation is in progress.");
            try
            {
                using RegistryKey? state = Registry.LocalMachine.OpenSubKey(OwnershipKeyPath);
                if (state?.GetValue("DumpFolder") is not string managedFolder)
                    return OperationOutcome.Fail("CoreFixKit does not own the current WER settings. They have been preserved.");
                using (RegistryKey? key = Registry.LocalMachine.OpenSubKey(GlobalKeyPath, writable: true))
                {
                    if (key is not null) RemoveOwnedValues(key, managedFolder);
                }
                Registry.LocalMachine.DeleteSubKey(OwnershipKeyPath, throwOnMissingSubKey: false);
                using (RegistryKey? key = Registry.LocalMachine.OpenSubKey(GlobalKeyPath))
                {
                    if (key is null || key.ValueCount != 0 || key.SubKeyCount != 0)
                    {
                        NotifyConfigurationChanged();
                        return OperationOutcome.Ok("CoreFixKit's dump settings removed. Other WER configuration was preserved.");
                    }
                }
                // DeleteSubKey refuses a key containing application-specific subkeys.
                Registry.LocalMachine.DeleteSubKey(GlobalKeyPath, throwOnMissingSubKey: false);
                NotifyConfigurationChanged();
                return OperationOutcome.Ok("Local dump collection disabled. Existing dump files were kept.");
            }
            finally { mutex.ReleaseMutex(); }
        }
        catch (UnauthorizedAccessException)
        {
            return new OperationOutcome
            {
                Success = false,
                RequiresRestartAsAdmin = true,
                Message = "Administrator privileges are required to disable local dump collection."
            };
        }
        catch (Exception ex)
        {
            return OperationOutcome.Fail("Local dump collection could not be disabled: " + ex.Message);
        }
    }

    private static void RemoveOwnedValues(RegistryKey key, string folder)
    {
        foreach (RegistryValueSpec spec in BuildValueSpecs(folder, RecommendedDumpType, RecommendedDumpCount))
        {
            object? current = key.GetValue(spec.Name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (Equals(current, spec.Value) && key.GetValueKind(spec.Name) == spec.Kind)
                key.DeleteValue(spec.Name, throwOnMissingValue: false);
        }
    }

    /// <summary>Folder that CrashFix watches for newly written dumps.</summary>
    public static string ResolveDumpFolder()
    {
        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(GlobalKeyPath, writable: false);
            if (key?.GetValue("DumpFolder") is string configured && !string.IsNullOrWhiteSpace(configured))
            {
                return ExpandFolder(configured);
            }
        }
        catch
        {
            // Fall through to the default folder.
        }

        return DefaultDumpFolder;
    }

    /// <summary>
    /// The exact registry values the wizard writes. Kept pure so the contract can be tested
    /// without touching HKLM.
    /// </summary>
    internal static IReadOnlyList<RegistryValueSpec> BuildValueSpecs(string dumpFolder, int dumpType, int dumpCount)
        => new[]
        {
            new RegistryValueSpec(
                "DumpFolder",
                NormalizeDumpFolder(dumpFolder),
                RegistryValueKind.ExpandString),
            new RegistryValueSpec("DumpType", dumpType, RegistryValueKind.DWord),
            new RegistryValueSpec("DumpCount", dumpCount, RegistryValueKind.DWord)
        };

    /// <summary>Expands environment variables and returns a rooted, full path.</summary>
    internal static string NormalizeDumpFolder(string? dumpFolder)
    {
        string candidate = string.IsNullOrWhiteSpace(dumpFolder) ? DefaultDumpFolder : dumpFolder.Trim().Trim('"');
        candidate = ExpandFolder(candidate);

        if (!Path.IsPathRooted(candidate))
        {
            throw new ArgumentException("The dump folder must be an absolute path.", nameof(dumpFolder));
        }

        return Path.GetFullPath(candidate);
    }

    private static string ExpandFolder(string folder)
    {
        try
        {
            return Environment.ExpandEnvironmentVariables(folder);
        }
        catch
        {
            return folder;
        }
    }

    private static int ReadInt(RegistryKey key, string name, int fallback)
    {
        object? value = key.GetValue(name);
        return value switch
        {
            int number => number,
            long number => (int)number,
            string text when int.TryParse(text, out int parsed) => parsed,
            _ => fallback
        };
    }
}

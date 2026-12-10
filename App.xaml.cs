using System.IO;
using System.Windows;
using System.Windows.Threading;
using WhyCantIDelete.Services;
using WhyCantIDelete.Services.CoreFix;
using WhyCantIDelete.Services.Localization;

namespace WhyCantIDelete;

public partial class App : Application
{
    /// <summary>Path passed by the Explorer context menu or command line, if any.</summary>
    public static string? StartupPath { get; private set; }

    /// <summary>Target passed by an elevated CoreFixLib relaunch; must open in CoreFixLib, not DeleteFix.</summary>
    public static string? CoreFixStartupPath { get; private set; }

    /// <summary>Set by <c>--tray</c>: start in the notification area without showing the window.</summary>
    public static bool StartHidden { get; private set; }

    /// <summary>Set by <c>--crashfix</c>: open the CrashFix tab (used after an elevated dump enable).</summary>
    public static bool OpenCrashFixOnStart { get; private set; }

    protected override void OnStartup(StartupEventArgs e)
    {
        if (e.Args.Length > 0 &&
            string.Equals(e.Args[0], "--verify-json", StringComparison.OrdinalIgnoreCase))
        {
            string target = e.Args.Length > 1 ? e.Args[1] : string.Empty;
            int exitCode = Services.VerificationRunner.Run(target);
            Shutdown(exitCode);
            return;
        }

        if (e.Args.Length > 0 &&
            string.Equals(e.Args[0], "--diagnose-pe", StringComparison.OrdinalIgnoreCase))
        {
            string target = e.Args.Length > 1 ? e.Args[1] : string.Empty;
            int exitCode = DiagnosticRunner.Run(target);
            Shutdown(exitCode);
            return;
        }

        if (e.Args.Length > 0 &&
            string.Equals(e.Args[0], "--analyze-crash", StringComparison.OrdinalIgnoreCase))
        {
            string target = e.Args.Length > 1 ? e.Args[1] : string.Empty;
            int exitCode = DiagnosticRunner.RunAnalyzeCrash(target);
            Shutdown(exitCode);
            return;
        }

        if (e.Args.Length > 0 &&
            string.Equals(e.Args[0], "--monitor-exit", StringComparison.OrdinalIgnoreCase))
        {
            string target = e.Args.Length > 1 ? e.Args[1] : string.Empty;
            int exitCode = DiagnosticRunner.RunCrashMonitor(target);
            Shutdown(exitCode);
            return;
        }

        StartHidden = HasFlag(e.Args, "--tray");
        OpenCrashFixOnStart = HasFlag(e.Args, "--crashfix");
        CoreFixStartupPath = ParseCoreFixStartupPath(e.Args);
        StartupPath = CoreFixStartupPath is null ? ParseStartupPath(e.Args) : null;
        AttachGlobalExceptionHandlers();
        Services.PrivilegeManager.EnsureDebugPrivilege();

        // The language is fixed before the first window is parsed, so its XAML already uses the
        // saved preference or, on a fresh profile, the Windows display language.
        Loc.Initialize(AppSettings.Load().Language);
        base.OnStartup(e);

        var window = new MainWindow();
        MainWindow = window;

        // --tray keeps the process alive with only the sentinel and the notification icon.
        if (!StartHidden)
        {
            window.Show();
        }
    }

    private static bool HasFlag(string[] args, string flag)
        => args.Any(argument => string.Equals(argument, flag, StringComparison.OrdinalIgnoreCase));

    private static string? ParseCoreFixStartupPath(string[] args)
    {
        for (int i = 0; i < args.Length; i++)
        {
            if (!string.Equals(args[i], "--corefix-target", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (i + 1 >= args.Length)
            {
                return null;
            }

            string candidate = args[i + 1].Trim().Trim('"');

            if (string.IsNullOrWhiteSpace(candidate))
            {
                return null;
            }

            try
            {
                if (File.Exists(candidate) || Directory.Exists(candidate))
                {
                    return candidate;
                }
            }
            catch
            {
                // Invalid characters: ignore this argument.
            }

            return candidate;
        }

        return null;
    }

    private static string? ParseStartupPath(string[] args)
    {
        foreach (string argument in args)
        {
            string candidate = argument.Trim().Trim('"');

            if (string.IsNullOrWhiteSpace(candidate) || candidate.StartsWith('-'))
            {
                continue;
            }

            try
            {
                if (File.Exists(candidate) || Directory.Exists(candidate))
                {
                    return candidate;
                }
            }
            catch
            {
                // Invalid characters: ignore this argument.
            }
        }

        if (args.Length > 0)
        {
            string fallback = args[0].Trim().Trim('"');

            // A switch such as --tray / --crashfix is not a target path.
            return string.IsNullOrWhiteSpace(fallback) || fallback.StartsWith('-') ? null : fallback;
        }

        return null;
    }

    private void AttachGlobalExceptionHandlers()
    {
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        LogCrash("UI", e.Exception);
            MessageBox.Show(
            "An unexpected error occurred:\n\n" + e.Exception.Message +
            "\n\nA diagnostic log was written to %LOCALAPPDATA%\\CoreFixKit\\logs.",
            "CoreFixKit — Unexpected error",
            MessageBoxButton.OK,
            MessageBoxImage.Error);

        e.Handled = true;
    }

    private static void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        if (e.ExceptionObject is Exception exception)
        {
            LogCrash("AppDomain", exception);
        }
    }

    private static void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        LogCrash("Task", e.Exception);
        e.SetObserved();
    }

    private static void LogCrash(string source, Exception exception)
    {
        try
        {
            string directory = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                AppInfo.ProductName,
                "logs");

            Directory.CreateDirectory(directory);
            string file = Path.Combine(
                directory,
                $"crash-{DateTime.Now:yyyyMMdd}.log");

            string entry =
                $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] [{source}] {exception}\r\n" +
                new string('-', 100) + "\r\n";

            File.AppendAllText(file, entry);
        }
        catch
        {
            // Logging must never crash the application.
        }
    }
}

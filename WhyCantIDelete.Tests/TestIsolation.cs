using System;
using System.IO;
using System.Runtime.CompilerServices;
using WhyCantIDelete.Services;

namespace WhyCantIDelete.Tests;

/// <summary>
/// The dependency audit tests really quarantine a DLL, and the production journal hook would then
/// append that temp path to the developer's real <c>%LOCALAPPDATA%\CoreFixKit\journal</c>. A module
/// initializer runs before the first test and moves the process-wide journal into a throw-away
/// folder, so tests never touch real user data.
/// </summary>
internal static class TestIsolation
{
    [ModuleInitializer]
    internal static void Initialize()
    {
        string root = Path.Combine(
            Path.GetTempPath(),
            "CoreFixKitTests",
            "process-" + Guid.NewGuid().ToString("N"));

        Directory.CreateDirectory(root);
        ActionLog.PathOverride = Path.Combine(root, "actions.jsonl");
    }
}

using System;
using System.Linq;
using System.Text;
using Microsoft.Win32;
using WhyCantIDelete.Services;
using Xunit;

namespace WhyCantIDelete.Tests;

/// <summary>
/// Permanent guard for the repository-wide ban on Windows Explorer shell-verb registration.
/// These tests are strictly read-only: they never call <c>SetEnabled(true)</c>, so
/// <c>HKCU\Software\Classes\*\shell</c> and <c>Directory\shell</c> are never modified by test runs.
/// </summary>
public sealed class ShellContextMenuTests
{
    private const string FileVerbKeyPath = @"Software\Classes\*\shell\CoreFixKit";
    private const string DirectoryVerbKeyPath = @"Software\Classes\Directory\shell\CoreFixKit";
    private const string FileShellRootPath = @"Software\Classes\*\shell";
    private const string DirectoryShellRootPath = @"Software\Classes\Directory\shell";

    [Fact]
    public void ContextMenuIntegrationIsDisabledByDefault()
    {
        var settings = new AppSettings();

        Assert.False(settings.ExplorerContextMenuEnabled);
    }

    [Fact]
    public void IsRegisteredNeverCreatesShellVerbKeys()
    {
        string before = DescribeShellVerbKeys();

        bool registered = ShellContextMenuService.IsRegistered();

        string after = DescribeShellVerbKeys();

        // CoreFixKit ships with no shell verb: the query must report "not registered".
        Assert.False(registered);

        // A read must never mutate the user's shell namespace.
        Assert.Equal(before, after, ignoreCase: true);
    }

    [Fact]
    public void IsRegisteredIsIdempotent()
    {
        bool first = ShellContextMenuService.IsRegistered();
        bool second = ShellContextMenuService.IsRegistered();

        Assert.Equal(first, second);
    }

    [Theory]
    [InlineData(FileVerbKeyPath)]
    [InlineData(DirectoryVerbKeyPath)]
    public void NoCoreFixKitShellVerbKeyExists(string verbKeyPath)
    {
        using RegistryKey? key = Registry.CurrentUser.OpenSubKey(verbKeyPath, writable: false);

        Assert.Null(key);
    }

    [Theory]
    [InlineData(FileShellRootPath)]
    [InlineData(DirectoryShellRootPath)]
    public void ShellVerbRootsContainNoCoreFixKitEntry(string shellRootPath)
    {
        using RegistryKey? root = Registry.CurrentUser.OpenSubKey(shellRootPath, writable: false);

        if (root is null)
        {
            return;
        }

        string[] matches = root.GetSubKeyNames()
            .Where(name => name.Contains("CoreFixKit", StringComparison.OrdinalIgnoreCase))
            .ToArray();

        Assert.Empty(matches);
    }

    private static string DescribeShellVerbKeys()
    {
        var builder = new StringBuilder();
        AppendSubKeyNames(builder, FileShellRootPath);
        AppendSubKeyNames(builder, DirectoryShellRootPath);
        return builder.ToString();
    }

    private static void AppendSubKeyNames(StringBuilder builder, string shellRootPath)
    {
        using RegistryKey? root = Registry.CurrentUser.OpenSubKey(shellRootPath, writable: false);

        if (root is null)
        {
            builder.Append(shellRootPath).Append("=<absent>|");
            return;
        }

        foreach (string name in root.GetSubKeyNames().OrderBy(name => name, StringComparer.OrdinalIgnoreCase))
        {
            builder.Append(shellRootPath).Append('\\').Append(name).Append('|');
        }
    }
}

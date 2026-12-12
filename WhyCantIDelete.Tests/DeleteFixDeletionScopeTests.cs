using System;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;
using WhyCantIDelete.Services;
using Xunit;

namespace WhyCantIDelete.Tests;

public sealed class DeleteFixDeletionScopeTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "CoreFixKit-scope-" + Guid.NewGuid().ToString("N"));
    private string? _link;
    private bool _directoryLink;

    public DeleteFixDeletionScopeTests() => Directory.CreateDirectory(_root);

    [Fact]
    public void NormalTreeIsDeletedIncludingReadOnlyFiles()
    {
        string target = Directory.CreateDirectory(Path.Combine(_root, "target", "nested")).Parent!.FullName;
        string file = Path.Combine(target, "nested", "data.txt");
        File.WriteAllText(file, "data");
        File.SetAttributes(file, FileAttributes.ReadOnly);

        Assert.True(FileOperations.ForceDeletePermanentCore(target).Success);
        Assert.False(Directory.Exists(target));
    }

    [Theory]
    [InlineData("junction")]
    [InlineData("directory-symbolic-link")]
    [InlineData("file-symbolic-link")]
    [InlineData("broken-symbolic-link")]
    public async Task LinksBlockAllDeletionModesBeforeAnyMutation(string kind)
    {
        string target = Directory.CreateDirectory(Path.Combine(_root, "target")).FullName;
        string outside = Directory.CreateDirectory(Path.Combine(_root, "outside")).FullName;
        string sentinel = Path.Combine(outside, "sentinel.txt");
        string inside = Path.Combine(target, "inside.txt");
        File.WriteAllText(sentinel, "outside bytes");
        File.WriteAllText(inside, "inside bytes");
        File.SetAttributes(sentinel, FileAttributes.ReadOnly | FileAttributes.Hidden);
        FileAttributes originalAttributes = File.GetAttributes(sentinel);
        File.SetAttributes(inside, FileAttributes.ReadOnly);
        CreateLink(Path.Combine(target, "link"), outside, sentinel, kind);

        Assert.False(FileOperations.ForceDeletePermanentCore(target).Success);
        Assert.False((await FileOperations.MoveToRecycleBinAsync(target)).Success);
        // Reparse rejection happens in preflight, before any MoveFileEx registration.
        var scheduled = FileOperations.ScheduleDeleteOnReboot(target);
        Assert.False(scheduled.Success);
        Assert.Equal(0, scheduled.AffectedCount);
        Assert.Throws<IOException>(() => FileOperations.ClearRestrictiveAttributes(target));
        Assert.Equal("outside bytes", File.ReadAllText(sentinel));
        Assert.Equal(originalAttributes, File.GetAttributes(sentinel));
        Assert.Equal("inside bytes", File.ReadAllText(inside));
        Assert.True((File.GetAttributes(inside) & FileAttributes.ReadOnly) != 0);
    }

    [Fact]
    public void LinkInAnAncestorCannotBeUsedAsATargetAlias()
    {
        string outside = Directory.CreateDirectory(Path.Combine(_root, "outside")).FullName;
        string file = Path.Combine(outside, "sentinel.txt");
        File.WriteAllText(file, "outside bytes");
        CreateLink(Path.Combine(_root, "alias"), outside, file, "junction");

        Assert.False(FileOperations.ForceDeletePermanentCore(Path.Combine(_link!, "sentinel.txt")).Success);
        Assert.False(FileOperations.ForceDeletePermanentCore(_link!).Success);
        Assert.Equal("outside bytes", File.ReadAllText(file));
    }

    [Fact]
    public void ValidatedDirectoryCannotBeReplacedWhileScopeIsOpen()
    {
        string target = Directory.CreateDirectory(Path.Combine(_root, "target")).FullName;
        string child = Directory.CreateDirectory(Path.Combine(target, "child")).FullName;
        using (DeleteFixDeletionScope.Open(target))
        {
            // The validated target itself is pinned without delete sharing, so it cannot be
            // renamed or replaced while the scope is open.
            Assert.Throws<IOException>(
                () => Directory.Move(target, Path.Combine(_root, "target-moved")));
            Assert.True(Directory.Exists(target));
        }

        // A move inside the validated target stays normal work, because the scope pins the
        // target directory, not every child entry.
        Directory.Move(child, Path.Combine(target, "replaced"));
        Assert.True(Directory.Exists(Path.Combine(target, "replaced")));
    }

    private void CreateLink(string path, string directory, string file, string kind)
    {
        _directoryLink = kind is "junction" or "directory-symbolic-link";
        if (kind == "junction")
        {
            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
                Arguments = $"/d /c mklink /J \"{path}\" \"{directory}\"",
                CreateNoWindow = true,
                UseShellExecute = false,
                WindowStyle = ProcessWindowStyle.Hidden,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            }) ?? throw new InvalidOperationException("Junction creation failed.");
            process.WaitForExit();
            Assert.Equal(0, process.ExitCode);
        }
        else if (_directoryLink)
        {
            Directory.CreateSymbolicLink(path, directory);
        }
        else
        {
            File.CreateSymbolicLink(path, kind == "broken-symbolic-link" ? file + ".missing" : file);
        }
        _link = path;
    }

    public void Dispose()
    {
        // Remove the fixture link itself before recursively cleaning up the fixture.
        if (_link is not null)
        {
            if (_directoryLink) Directory.Delete(_link);
            else File.Delete(_link);
        }
        foreach (string file in Directory.EnumerateFiles(_root, "*", SearchOption.AllDirectories))
            File.SetAttributes(file, FileAttributes.Normal);
        Directory.Delete(_root, recursive: true);
    }
}

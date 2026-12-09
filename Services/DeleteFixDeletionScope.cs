using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using WhyCantIDelete.Interop;

namespace WhyCantIDelete.Services;

/// <summary>
/// Pins the directory chain while inspecting a deletion target. Reparse points are
/// refused, including links in ancestors, so a textual child cannot escape the tree.
/// </summary>
internal sealed class DeleteFixDeletionScope : IDisposable
{
    private const uint ReadAttributesAccess = 0x80;
    private const uint WriteAttributesAccess = 0x100;
    private const int FileBasicInfo = 0;
    private const int FileDispositionInfo = 4;
    private const int FileAttributeTagInfo = 9;
    private readonly Dictionary<string, SafeFileHandle> _directories = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _items = new();

    private DeleteFixDeletionScope(string path) => TargetPath = path;

    public string TargetPath { get; }
    public IReadOnlyList<string> Items => _items;

    public static DeleteFixDeletionScope Open(string path)
    {
        string fullPath = Path.GetFullPath(path);
        var scope = new DeleteFixDeletionScope(fullPath);
        try
        {
            var ancestors = new Stack<string>();
            string? parent = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(fullPath));
            while (parent is not null)
            {
                ancestors.Push(parent);
                parent = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(parent));
            }

            foreach (string ancestor in ancestors)
            {
                scope.PinDirectory(ancestor);
            }

            scope.Collect(fullPath);
            return scope;
        }
        catch
        {
            scope.Dispose();
            throw;
        }
    }

    private void PinDirectory(string path)
    {
        // Sharing excludes deletion, keeping this component from being replaced by a link.
        SafeFileHandle handle = OpenVerified(path, ReadAttributesAccess, NativeMethods.FILE_SHARE_READ, protectSystemPath: false);
        _directories.Add(path, handle);
    }

    private void Collect(string path)
    {
        if (CriticalProcessGuard.IsProtectedSystemPath(path))
        {
            throw new IOException("Deletion blocked for a protected system path: " + path);
        }
        using SafeFileHandle handle = OpenVerified(path, ReadAttributesAccess,
            NativeMethods.FILE_SHARE_READ | NativeMethods.FILE_SHARE_WRITE | NativeMethods.FILE_SHARE_DELETE);
        FileAttributes attributes = ReadAttributes(handle, path);
        if ((attributes & FileAttributes.Directory) != 0)
        {
            PinDirectory(path);
            foreach (string child in Directory.EnumerateFileSystemEntries(path, "*", new EnumerationOptions
            {
                RecurseSubdirectories = false,
                IgnoreInaccessible = false,
                AttributesToSkip = 0
            }))
            {
                if (!Path.GetFullPath(child).StartsWith(
                        Path.TrimEndingDirectorySeparator(TargetPath) + Path.DirectorySeparatorChar,
                        StringComparison.OrdinalIgnoreCase))
                {
                    throw new IOException("Deletion scope validation failed for " + child);
                }
                Collect(child);
            }
        }
        _items.Add(path);
    }

    private static SafeFileHandle OpenVerified(string path, uint access, uint sharing, bool protectSystemPath = true)
    {
        SafeFileHandle handle = NativeMethods.CreateFileW(path, access, sharing, IntPtr.Zero,
            NativeMethods.OPEN_EXISTING,
            NativeMethods.FILE_FLAG_BACKUP_SEMANTICS | NativeMethods.FILE_FLAG_OPEN_REPARSE_POINT,
            IntPtr.Zero);
        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new Win32Exception(error, "Could not verify deletion scope at " + path);
        }
        try
        {
            ReadAttributes(handle, path);
            var finalPath = new StringBuilder(32768);
            uint length = NativeMethods.GetFinalPathNameByHandleW(handle.DangerousGetHandle(),
                finalPath, (uint)finalPath.Capacity, 0);
            if (length == 0 || length >= finalPath.Capacity)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not resolve verified path " + path);
            if (protectSystemPath && CriticalProcessGuard.IsProtectedSystemPath(finalPath.ToString()))
                throw new IOException("Deletion blocked for a protected system path: " + path);
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private static FileAttributes ReadAttributes(SafeFileHandle handle, string path)
    {
        if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo, out AttributeTagInfo info, (uint)Marshal.SizeOf<AttributeTagInfo>()))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not inspect " + path);
        }
        if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException("Deletion blocked because the path contains a junction, symbolic link, or reparse point: " + path);
        }
        return info.Attributes;
    }

    public void Dispose()
    {
        foreach (SafeFileHandle handle in _directories.Values.Reverse())
        {
            handle.Dispose();
        }
        _directories.Clear();
    }

    public void Release(string path)
    {
        if (_directories.Remove(path, out SafeFileHandle? handle))
        {
            handle.Dispose();
        }
    }

    public void PrepareShellItem(string path)
    {
        Release(path);
        using SafeFileHandle handle = OpenVerified(path, ReadAttributesAccess,
            NativeMethods.FILE_SHARE_READ | NativeMethods.FILE_SHARE_WRITE | NativeMethods.FILE_SHARE_DELETE);
        if ((ReadAttributes(handle, path) & FileAttributes.Directory) != 0 &&
            Directory.EnumerateFileSystemEntries(path).Any())
        {
            throw new IOException("The directory changed during deletion. Rescan before retrying: " + path);
        }
    }

    public void DeleteItem(string path, byte[]? expectedContentHash = null)
    {
        Release(path);
        using SafeFileHandle handle = OpenVerified(path, NativeMethods.DELETE_ACCESS | ReadAttributesAccess | WriteAttributesAccess |
            (expectedContentHash is null ? 0u : NativeMethods.GENERIC_READ),
            expectedContentHash is null ? NativeMethods.FILE_SHARE_READ | NativeMethods.FILE_SHARE_WRITE | NativeMethods.FILE_SHARE_DELETE
                : NativeMethods.FILE_SHARE_READ);
        if (expectedContentHash is not null)
        {
            using var borrowed = new SafeFileHandle(handle.DangerousGetHandle(), ownsHandle: false);
            using var content = new FileStream(borrowed, FileAccess.Read);
            byte[] actual = System.Security.Cryptography.SHA256.HashData(content);
            if (!System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(actual, expectedContentHash))
                throw new IOException("Source changed after copy; it was preserved: " + path);
        }
        ResetAttributes(handle, path);
        byte delete = 1;
        if (!SetFileInformationByHandle(handle, FileDispositionInfo, ref delete, 1))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not delete verified item " + path);
        }
    }

    public bool ResetItemAttributes(string path)
    {
        Release(path);
        using SafeFileHandle handle = OpenVerified(path, ReadAttributesAccess | WriteAttributesAccess,
            NativeMethods.FILE_SHARE_READ | NativeMethods.FILE_SHARE_WRITE | NativeMethods.FILE_SHARE_DELETE);
        return ResetAttributes(handle, path);
    }

    private static bool ResetAttributes(SafeFileHandle handle, string path)
    {
        FileAttributes attributes = ReadAttributes(handle, path);
        // Attribute changes on a hard link would also affect names outside the selected tree.
        if (!GetFileInformationByHandle(handle, out ByHandleInfo fileInfo))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        FileAttributes cleaned = attributes & ~(FileAttributes.ReadOnly | FileAttributes.Hidden |
                                                FileAttributes.System | FileAttributes.Temporary);
        if (cleaned == attributes || fileInfo.LinkCount > 1) return false;
        var basic = new BasicInfo { Attributes = cleaned == 0 ? FileAttributes.Normal : cleaned };
        if (!SetBasicInformation(handle, FileBasicInfo, ref basic, (uint)Marshal.SizeOf<BasicInfo>()))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not update verified item " + path);
        return true;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicInfo
    {
        public long CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
        public FileAttributes Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleInfo
    {
        public uint Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime, LastAccessTime, LastWriteTime;
        public uint VolumeSerialNumber, SizeHigh, SizeLow, LinkCount, IndexHigh, IndexLow;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file, out ByHandleInfo information);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle file, int informationClass, ref byte information, uint size);

    [DllImport("kernel32.dll", EntryPoint = "SetFileInformationByHandle", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetBasicInformation(SafeFileHandle file, int informationClass, ref BasicInfo information, uint size);

    [StructLayout(LayoutKind.Sequential)]
    private struct AttributeTagInfo
    {
        public FileAttributes Attributes;
        public uint ReparseTag;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(
        SafeFileHandle file, int informationClass, out AttributeTagInfo information, uint size);
}

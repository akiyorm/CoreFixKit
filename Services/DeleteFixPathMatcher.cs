using System.IO;
using WhyCantIDelete.Interop;

namespace WhyCantIDelete.Services;

internal static class DeleteFixPathMatcher
{
    /// <summary>
    /// Canonical boundary-safe path match. Returns true when candidate is the same path as target,
    /// or a descendant inside target directory. Never matches sibling prefix collisions such as
    /// C:\...\sdfsad2 against C:\...\sdfsad.
    /// </summary>
    public static bool IsPathMatchOrDescendant(string? candidatePath, string? targetPath, bool targetIsDirectory)
    {
        string candidate = Normalize(candidatePath);
        string target = Normalize(targetPath);

        if (string.IsNullOrWhiteSpace(candidate) || string.IsNullOrWhiteSpace(target))
        {
            return false;
        }

        if (string.Equals(candidate, target, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!targetIsDirectory)
        {
            return false;
        }

        string targetDirWithSlash = target.TrimEnd('\\') + "\\";
        return candidate.StartsWith(targetDirWithSlash, StringComparison.OrdinalIgnoreCase);
    }

    public static string Normalize(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        string value = NativeMethods.StripLongPathPrefix(path.Trim());

        // NT device paths are left as-is except normalization; callers may map as needed.
        if (value.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
        {
            return value.TrimEnd('\\');
        }

        try
        {
            value = Path.GetFullPath(value);
        }
        catch
        {
            // Keep best-effort normalized form.
        }

        string root = Path.GetPathRoot(value) ?? string.Empty;
        return value.Length <= root.Length ? root : value.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    }
}

using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace WhyCantIDelete.Services;

/// <summary>Serializes read/modify/write transactions for the same per-user file across processes.</summary>
internal static class PersistentFile
{
    public static IDisposable Acquire(string path)
    {
        string identity = Path.GetFullPath(path).ToUpperInvariant();
        var mutex = new Mutex(false, @"Global\CoreFixKit-state-" +
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(identity))));
        try
        {
            bool acquired;
            try { acquired = mutex.WaitOne(TimeSpan.FromSeconds(10)); }
            catch (AbandonedMutexException) { acquired = true; }
            if (!acquired) throw new IOException("Another CoreFixKit instance is updating this data file.");
            return new Lease(mutex);
        }
        catch { mutex.Dispose(); throw; }
    }

    // Temp file is on the same volume. Readers see either complete old or complete new content.
    public static void Write(string path, string content)
    {
        string fullPath = Path.GetFullPath(path);
        Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);
        string temporary = fullPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                byte[] bytes = new UTF8Encoding(false).GetBytes(content);
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporary, fullPath, overwrite: true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    private sealed class Lease(Mutex mutex) : IDisposable
    {
        public void Dispose() { mutex.ReleaseMutex(); mutex.Dispose(); }
    }
}

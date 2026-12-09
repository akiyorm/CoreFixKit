using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using WhyCantIDelete.Models.CoreFix;

namespace WhyCantIDelete.Services.CoreFix;

/// <summary>
/// Event-driven crash sentinel. Watches the Windows Error Reporting archive/queue and the
/// CoreFixKit dump folder, so a crash is noticed while the window is closed or minimised.
/// Only new files are reported: the watcher never raises for the existing archive on start-up,
/// non-crash WER records are discarded, and paths are de-duplicated for a short window.
/// </summary>
public sealed class CrashSentinel : IDisposable
{
    /// <summary>WER and WerFault may still be writing when the file appears; settle first.</summary>
    private const int DebounceMilliseconds = 1200;

    /// <summary>Reports older than this are part of the archive, not a live event.</summary>
    private static readonly TimeSpan MaxReportAge = TimeSpan.FromMinutes(10);

    private static readonly TimeSpan PathRepeatWindow = TimeSpan.FromMinutes(5);

    private const int MaxRetries = 2;

    private readonly object _gate = new();
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly ConcurrentDictionary<string, PendingReport> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTime> _recentPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly Timer _timer;

    private bool _running;
    private bool _disposed;

    public CrashSentinel()
    {
        _timer = new Timer(OnTimer, null, Timeout.Infinite, Timeout.Infinite);
    }

    /// <summary>Raised on a worker thread with the full path of a new crash report or dump.</summary>
    public event Action<string>? ReportDetected;

    public bool IsRunning
    {
        get
        {
            lock (_gate)
            {
                return _running;
            }
        }
    }

    /// <summary>Folders the sentinel watches on this PC.</summary>
    public static IReadOnlyList<string> GetWatchDirectories()
    {
        var directories = new List<string>();

        foreach (string wer in WerReportReader.GetStandardReportDirectories())
        {
            if (!directories.Contains(wer, StringComparer.OrdinalIgnoreCase))
            {
                directories.Add(wer);
            }
        }

        // Watching the data root means a dumps folder created later (by the LocalDumps wizard)
        // is picked up without restarting the sentinel.
        if (!directories.Contains(AppInfo.DataDirectory, StringComparer.OrdinalIgnoreCase))
        {
            directories.Add(AppInfo.DataDirectory);
        }

        return directories;
    }

    public void Start()
    {
        lock (_gate)
        {
            if (_running || _disposed)
            {
                return;
            }

            try
            {
                Directory.CreateDirectory(AppInfo.DataDirectory);
            }
            catch
            {
                // A read-only profile simply gets no dump-folder watcher.
            }

            foreach (string directory in GetWatchDirectories())
            {
                string filter = string.Equals(directory, AppInfo.DataDirectory, StringComparison.OrdinalIgnoreCase)
                    ? "*.dmp"
                    : "Report.wer";

                TryAddWatcher(directory, filter);
            }

            _running = _watchers.Count > 0;
        }
    }

    public void Stop()
    {
        lock (_gate)
        {
            _running = false;

            foreach (FileSystemWatcher watcher in _watchers)
            {
                try
                {
                    watcher.EnableRaisingEvents = false;
                    watcher.Dispose();
                }
                catch
                {
                    // Shutdown must never be blocked by a watcher.
                }
            }

            _watchers.Clear();
            _pending.Clear();
            _recentPaths.Clear();

            try
            {
                _timer.Change(Timeout.Infinite, Timeout.Infinite);
            }
            catch (ObjectDisposedException)
            {
                // Already disposed.
            }
        }
    }

    public void Dispose()
    {
        Stop();

        lock (_gate)
        {
            _disposed = true;
        }

        _timer.Dispose();
    }

    /// <summary>True when the path is a dump file the sentinel should report.</summary>
    internal static bool IsDumpPath(string path)
        => path.EndsWith(".dmp", StringComparison.OrdinalIgnoreCase) ||
           path.EndsWith(".mdmp", StringComparison.OrdinalIgnoreCase);

    private void TryAddWatcher(string directory, string filter)
    {
        try
        {
            if (!Directory.Exists(directory))
            {
                return;
            }

            var watcher = new FileSystemWatcher(directory, filter)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.CreationTime,
                InternalBufferSize = 64 * 1024,
                EnableRaisingEvents = false
            };

            watcher.Created += OnFileChanged;
            watcher.Changed += OnFileChanged;
            watcher.Renamed += OnFileRenamed;
            watcher.Error += OnWatcherError;
            watcher.EnableRaisingEvents = true;

            _watchers.Add(watcher);
        }
        catch
        {
            // Access-denied or invalid folders are skipped silently.
        }
    }

    private void OnFileChanged(object sender, FileSystemEventArgs e) => Enqueue(e.FullPath);

    private void OnFileRenamed(object sender, RenamedEventArgs e) => Enqueue(e.FullPath);

    private void OnWatcherError(object sender, ErrorEventArgs e)
    {
        // A buffer overflow can drop events; the next change re-arms the debounce timer.
        _ = e.GetException();
    }

    private void Enqueue(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || _disposed)
        {
            return;
        }

        _pending.TryAdd(path, new PendingReport());
        Schedule(DebounceMilliseconds);
    }

    private void Schedule(int milliseconds)
    {
        try
        {
            _timer.Change(milliseconds, Timeout.Infinite);
        }
        catch (ObjectDisposedException)
        {
            // The sentinel is shutting down.
        }
    }

    private void OnTimer(object? state)
    {
        if (_disposed)
        {
            return;
        }

        var batch = new List<KeyValuePair<string, PendingReport>>(_pending.ToArray());
        foreach (var item in batch)
        {
            _pending.TryRemove(item.Key, out _);
        }

        PruneRecentPaths();

        foreach (var item in batch)
        {
            Process(item.Key, item.Value);
        }
    }

    private void Process(string path, PendingReport pending)
    {
        try
        {
            if (!File.Exists(path))
            {
                return;
            }

            var info = new FileInfo(path);
            if (DateTime.UtcNow - info.LastWriteTimeUtc > MaxReportAge)
            {
                return;
            }

            if (IsDumpPath(path))
            {
                RaiseOnce(path);
                return;
            }

            WerReportData data = WerReportReader.Read(path);

            if (data.Values.Count == 0)
            {
                // The file appeared but is not readable yet: retry briefly, then give up.
                if (pending.Attempts < MaxRetries)
                {
                    pending.Attempts++;
                    _pending[path] = pending;
                    Schedule(2000);
                }

                return;
            }

            if (!WerReportReader.IsCrashReport(data))
            {
                return;
            }

            RaiseOnce(path);
        }
        catch
        {
            // A single unreadable record must never stop the sentinel.
        }
    }

    private void RaiseOnce(string path)
    {
        if (_recentPaths.TryGetValue(path, out DateTime seen) &&
            DateTime.UtcNow - seen < PathRepeatWindow)
        {
            return;
        }

        _recentPaths[path] = DateTime.UtcNow;
        ReportDetected?.Invoke(path);
    }

    private void PruneRecentPaths()
    {
        if (_recentPaths.Count < 64)
        {
            return;
        }

        DateTime threshold = DateTime.UtcNow - PathRepeatWindow;
        foreach (var item in _recentPaths)
        {
            if (item.Value < threshold)
            {
                _recentPaths.TryRemove(item.Key, out _);
            }
        }
    }

    private sealed class PendingReport
    {
        public int Attempts { get; set; }
    }
}

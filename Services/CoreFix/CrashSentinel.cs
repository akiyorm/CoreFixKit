using System.Collections.Concurrent;
using System.IO;
using WhyCantIDelete.Models.CoreFix;

namespace WhyCantIDelete.Services.CoreFix;

/// <summary>Watches stable crash artifacts and acknowledges them only after successful persistence.</summary>
public sealed class CrashSentinel : IDisposable
{
    private readonly object _gate = new();
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly ConcurrentDictionary<string, PendingReport> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string> _completed = new(StringComparer.OrdinalIgnoreCase);
    private readonly Timer _timer;
    private volatile bool _running;
    private volatile bool _disposed;
    private int _processing;
    private int _rescanRequested;
    private int _refreshRequested;
    private DateTime _lastRefresh;
    private string[] _roots = Array.Empty<string>();
    private const int MaxRetries = 12;
    private const int MaxPending = 1024;

    public CrashSentinel() => _timer = new Timer(OnTimer, null, Timeout.Infinite, Timeout.Infinite);

    /// <summary>Returns true only after successful analysis and a saved or already-existing diary entry.</summary>
    public event Func<string, Task<bool>>? ReportDetected;
    public bool IsRunning => _running;
    public string? LastWarning { get; private set; }

    public static IReadOnlyList<string> GetWatchDirectories()
    {
        var roots = WerReportReader.GetStandardReportDirectories(includeMissing: true).ToList();
        roots.Add(AppInfo.DataDirectory);
        roots.Add(LocalDumpsConfigurator.DefaultDumpFolder);
        roots.Add(LocalDumpsConfigurator.Read().DumpFolder);

        try
        {
            roots.AddRange(AppSettings.Load().SentinelFolders);
        }
        catch (Exception ex)
        {
            System.Diagnostics.Trace.TraceWarning("Sentinel folder settings could not be read: {0}", ex.Message);
        }

        var normalized = new List<string>();
        foreach (string root in roots)
        {
            if (string.IsNullOrWhiteSpace(root)) continue;
            try { normalized.Add(Path.GetFullPath(Environment.ExpandEnvironmentVariables(root))); }
            catch (Exception ex) { System.Diagnostics.Trace.TraceWarning("Invalid dump watch folder: {0}", ex.Message); }
        }
        return normalized.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    public void Start()
    {
        lock (_gate)
        {
            if (_running || _disposed) return;
            _running = true;
            LocalDumpsConfigurator.ConfigurationChanged += OnConfigurationChanged;
            AppSettings.SentinelFoldersChanged += OnConfigurationChanged;
            RefreshWatchers();
            _timer.Change(1000, 1000);
        }
    }

    public void Stop()
    {
        lock (_gate)
        {
            _running = false;
            LocalDumpsConfigurator.ConfigurationChanged -= OnConfigurationChanged;
            AppSettings.SentinelFoldersChanged -= OnConfigurationChanged;
            _timer.Change(Timeout.Infinite, Timeout.Infinite);
            foreach (var watcher in _watchers) watcher.Dispose();
            _watchers.Clear();
            _pending.Clear();
            _completed.Clear();
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        Stop();
        _disposed = true;
        _timer.Dispose();
    }

    internal static bool IsDumpPath(string path) =>
        path.EndsWith(".dmp", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".mdmp", StringComparison.OrdinalIgnoreCase);

    private void OnConfigurationChanged() => Interlocked.Exchange(ref _refreshRequested, 1);

    private void RefreshWatchers()
    {
        _lastRefresh = DateTime.UtcNow;
        string[] roots = GetWatchDirectories().ToArray();
        // Watch an existing parent as well, so a missing dump/archive directory can appear later.
        var locations = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string root in roots)
        {
            string? location = root;
            while (!string.IsNullOrEmpty(location) && !Directory.Exists(location)) location = Path.GetDirectoryName(location);
            if (!string.IsNullOrEmpty(location) && !string.Equals(location, Path.GetPathRoot(location), StringComparison.OrdinalIgnoreCase))
                locations.Add(location);
        }
        if (_roots.Length > 0 && !_roots.OrderBy(path => path).SequenceEqual(roots.OrderBy(path => path), StringComparer.OrdinalIgnoreCase))
            Interlocked.Exchange(ref _rescanRequested, 1);
        _roots = roots;
        foreach (var old in _watchers.Where(w => !locations.Contains(w.Path)).ToList())
        {
            _watchers.Remove(old);
            old.Dispose();
        }
        foreach (string location in locations)
        {
            if (_watchers.Any(w => string.Equals(w.Path, location, StringComparison.OrdinalIgnoreCase))) continue;
            try
            {
                var watcher = new FileSystemWatcher(location, "*")
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size,
                    InternalBufferSize = 64 * 1024
                };
                watcher.Created += (_, e) => Enqueue(e.FullPath);
                watcher.Changed += (_, e) => Enqueue(e.FullPath);
                watcher.Renamed += (_, e) => Enqueue(e.FullPath);
                watcher.Error += (_, e) =>
                {
                    LastWarning = "Watcher events may be incomplete; a bounded rescan was requested: " + e.GetException().Message;
                    System.Diagnostics.Trace.TraceWarning(LastWarning);
                    Interlocked.Exchange(ref _rescanRequested, 1);
                };
                watcher.EnableRaisingEvents = true;
                _watchers.Add(watcher);
            }
            catch (Exception ex) { System.Diagnostics.Trace.TraceWarning("Crash watcher unavailable: {0}", ex.Message); }
        }
    }

    private void Enqueue(string path)
    {
        if (!_running || _disposed || (!IsDumpPath(path) && !WerReportReader.LooksLikeWerReport(path))) return;
        if (!_roots.Any(root => DeleteFixPathMatcher.IsPathMatchOrDescendant(path, root, true))) return;
        if (_pending.Count >= MaxPending) { Interlocked.Exchange(ref _rescanRequested, 1); return; }
        _pending.TryAdd(path, new PendingReport());
    }

    private async void OnTimer(object? state)
    {
        if (!_running || _disposed || Interlocked.CompareExchange(ref _processing, 1, 0) != 0) return;
        try
        {
            if (Interlocked.Exchange(ref _refreshRequested, 0) != 0 || DateTime.UtcNow - _lastRefresh > TimeSpan.FromSeconds(30))
            {
                lock (_gate) { if (_running) RefreshWatchers(); }
            }
            if (Interlocked.Exchange(ref _rescanRequested, 0) != 0)
            {
                foreach (string root in _roots)
                    foreach (string file in WerReportReader.EnumerateAccessibleFiles(root, "*", maxEntries: 10000).Take(5000))
                    {
                        if (!_running) return;
                        try { if (DateTime.UtcNow - File.GetLastWriteTimeUtc(file) < TimeSpan.FromMinutes(10)) Enqueue(file); }
                        catch { }
                    }
            }
            foreach (var item in _pending.ToArray().Where(item => item.Value.NextAttemptUtc <= DateTime.UtcNow).Take(32))
            {
                if (!_running) return;
                bool complete = false;
                try { complete = await ProcessAsync(item.Key, item.Value).ConfigureAwait(false); }
                catch (Exception ex) { System.Diagnostics.Trace.TraceWarning("Crash artifact retry: {0}", ex.Message); }
                if (complete || ++item.Value.Attempts >= MaxRetries || DateTime.UtcNow - item.Value.FirstSeenUtc > TimeSpan.FromMinutes(10))
                {
                    if (!complete)
                    {
                        LastWarning = "Crash artifact could not be processed within the bounded retry window: " + item.Key;
                        System.Diagnostics.Trace.TraceWarning(LastWarning);
                    }
                    _pending.TryRemove(item.Key, out _);
                }
                else item.Value.NextAttemptUtc = DateTime.UtcNow.AddSeconds(Math.Min(30, item.Value.Attempts * 2));
            }
        }
        catch (Exception ex) { System.Diagnostics.Trace.TraceWarning("Crash sentinel: {0}", ex.Message); }
        finally { Interlocked.Exchange(ref _processing, 0); }
    }

    private async Task<bool> ProcessAsync(string path, PendingReport pending)
    {
        var info = new FileInfo(path);
        if (!info.Exists) return true;
        if (DateTime.UtcNow - info.LastWriteTimeUtc > TimeSpan.FromMinutes(10)) return true;
        string fingerprint = info.Length + ":" + info.LastWriteTimeUtc.Ticks;
        if (_completed.TryGetValue(path, out string? previous) && previous == fingerprint) return true;
        if (pending.Fingerprint != fingerprint)
        {
            pending.Attempts = 0;
            pending.Fingerprint = fingerprint;
            pending.StableSince = DateTime.UtcNow;
            return false;
        }
        if (DateTime.UtcNow - pending.StableSince < TimeSpan.FromMilliseconds(1200)) return false;
        // Reject an active writer and preserve this stable identity throughout analysis and persistence.
        using var stable = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stable.Length != info.Length || File.GetLastWriteTimeUtc(path) != info.LastWriteTimeUtc) return false;
        if (!IsDumpPath(path))
        {
            var report = WerReportReader.Read(path);
            if (report.Values.Count == 0 || report.Values.ContainsKey("ReadError")) return false;
            if (string.IsNullOrWhiteSpace(report.Value("EventType"))) return false;
            if (!WerReportReader.IsCrashReport(report)) return true;
        }
        if (IsDumpPath(path))
        {
            MiniDumpData dump = MiniDumpReader.Read(path);
            if (!dump.IsValid) return false;
            if (dump.IsPartial && DateTime.UtcNow - pending.FirstSeenUtc < TimeSpan.FromSeconds(30)) return false;
        }
        var handlers = ReportDetected;
        if (handlers is null) return false;
        foreach (Func<string, Task<bool>> handler in handlers.GetInvocationList())
            if (!await handler(path).ConfigureAwait(false)) return false;
        _completed[path] = fingerprint;
        if (_completed.Count > 1024) _completed.Clear();
        return true;
    }

    private sealed class PendingReport
    {
        public int Attempts;
        public DateTime FirstSeenUtc = DateTime.UtcNow;
        public DateTime NextAttemptUtc;
        public string Fingerprint = string.Empty;
        public DateTime StableSince;
    }
}

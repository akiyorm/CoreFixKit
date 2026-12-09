using System.Net.Http;
using System.Reflection;
using System.Text.Json;

namespace WhyCantIDelete.Services;

/// <summary>Result of one GitHub release check.</summary>
public sealed class UpdateCheckResult
{
    public bool Configured { get; init; }

    public bool CheckSucceeded { get; init; }

    public bool UpdateAvailable { get; init; }

    public string CurrentVersion { get; init; } = string.Empty;

    public string LatestVersion { get; init; } = string.Empty;

    public string? ReleaseUrl { get; init; }

    public string? Notes { get; init; }

    public string Summary { get; init; } = string.Empty;
}

/// <summary>
/// GitHub Releases update channel. The endpoint is intentionally a placeholder until a real
/// repository is configured; while it still contains <c>OWNER</c> the service reports a clean
/// "endpoint ready" state without touching the network.
/// </summary>
public sealed class UpdateService
{
    private const string GitHubReleasesApiUrl =
        "https://api.github.com/repos/OWNER/CoreFixKit/releases/latest";

    private static readonly HttpClient Client = CreateClient();

    public static string CurrentVersion => AppInfo.AppVersion;

    public async Task<UpdateCheckResult> CheckAsync(CancellationToken cancellationToken = default)
    {
        string current = CurrentVersion;

        if (GitHubReleasesApiUrl.Contains("OWNER", StringComparison.OrdinalIgnoreCase))
        {
            return new UpdateCheckResult
            {
                Configured = false,
                UpdateAvailable = false,
                CurrentVersion = current,
                LatestVersion = current,
                Summary = "Update status unknown: the GitHub release endpoint is not configured."
            };
        }

        try
        {
            using HttpResponseMessage response = await Client
                .GetAsync(GitHubReleasesApiUrl, cancellationToken)
                .ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                return new UpdateCheckResult
                {
                    Configured = true,
                    CurrentVersion = current,
                    LatestVersion = current,
                    Summary = $"Update check failed (HTTP {(int)response.StatusCode}). Try again later."
                };
            }

            string json = await response.Content
                .ReadAsStringAsync(cancellationToken)
                .ConfigureAwait(false);

            using JsonDocument document = JsonDocument.Parse(json);
            JsonElement root = document.RootElement;

            string tag = root.TryGetProperty("tag_name", out JsonElement tagElement)
                ? tagElement.GetString() ?? string.Empty
                : string.Empty;

            string releaseUrl = root.TryGetProperty("html_url", out JsonElement urlElement)
                ? urlElement.GetString() ?? string.Empty
                : string.Empty;

            string notes = root.TryGetProperty("body", out JsonElement bodyElement)
                ? bodyElement.GetString() ?? string.Empty
                : string.Empty;

            string latest = tag.TrimStart('v', 'V');

            int? comparison = CompareReleaseVersions(latest, current);
            bool newer = comparison > 0;

            return new UpdateCheckResult
            {
                Configured = true,
                UpdateAvailable = newer,
                CheckSucceeded = comparison is not null,
                CurrentVersion = current,
                LatestVersion = string.IsNullOrWhiteSpace(latest) ? current : latest,
                ReleaseUrl = string.IsNullOrWhiteSpace(releaseUrl) ? null : releaseUrl,
                Notes = string.IsNullOrWhiteSpace(notes) ? null : notes,
                Summary = comparison is null
                    ? "Update status unknown: a release version could not be compared."
                    : newer
                    ? $"Update available: v{latest} — current v{current}"
                    : $"Up to date (v{current})"
            };
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or InvalidOperationException)
        {
            return new UpdateCheckResult
            {
                Configured = true,
                CurrentVersion = current,
                LatestVersion = current,
                Summary = "Update check failed: " + ex.Message
            };
        }
    }

    internal static int? CompareReleaseVersions(string left, string right)
    {
        static (Version Core, string[] Pre)? Parse(string value)
        {
            value = value.Trim().TrimStart('v', 'V').Split('+')[0];
            string[] halves = value.Split('-', 2);
            if (!Version.TryParse(halves[0], out var core)) return null;
            string[] pre = halves.Length == 1 ? Array.Empty<string>() : halves[1].Split('.');
            if (pre.Any(part => part.Length == 0 || part.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-') ||
                (part.All(char.IsAsciiDigit) && part.Length > 1 && part[0] == '0'))) return null;
            return (new Version(core.Major, core.Minor, Math.Max(0, core.Build), Math.Max(0, core.Revision)), pre);
        }
        var a = Parse(left);
        var b = Parse(right);
        if (a is null || b is null) return null;
        int coreResult = a.Value.Core.CompareTo(b.Value.Core);
        if (coreResult != 0) return coreResult;
        string[] ap = a.Value.Pre, bp = b.Value.Pre;
        if (ap.Length == 0 || bp.Length == 0) return ap.Length == bp.Length ? 0 : ap.Length == 0 ? 1 : -1;
        for (int i = 0; i < Math.Min(ap.Length, bp.Length); i++)
        {
            bool an = ap[i].All(char.IsAsciiDigit), bn = bp[i].All(char.IsAsciiDigit);
            int result = an && bn
                ? (ap[i].Length != bp[i].Length ? ap[i].Length.CompareTo(bp[i].Length) : string.CompareOrdinal(ap[i], bp[i]))
                : an != bn ? (an ? -1 : 1) : string.CompareOrdinal(ap[i], bp[i]);
            if (result != 0) return result;
        }
        return ap.Length.CompareTo(bp.Length);
    }

    private static HttpClient CreateClient()
    {
        var client = new HttpClient
        {
            Timeout = TimeSpan.FromSeconds(15)
        };

        client.DefaultRequestHeaders.UserAgent.ParseAdd(AppInfo.ProductName);
        client.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");

        return client;
    }
}

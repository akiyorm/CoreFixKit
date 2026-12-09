using System.Net.Http;
using System.Reflection;
using System.Text.Json;

namespace WhyCantIDelete.Services;

/// <summary>Result of one GitHub release check.</summary>
public sealed class UpdateCheckResult
{
    public bool Configured { get; init; }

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

    public static string CurrentVersion
    {
        get
        {
            Assembly assembly = Assembly.GetExecutingAssembly();

            // The informational version carries the prerelease suffix (0.2.1-beta);
            // the assembly version is numeric only, so prefer the former.
            string? informational = assembly
                .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?
                .InformationalVersion;

            if (!string.IsNullOrWhiteSpace(informational))
            {
                // Drop the prerelease suffix: the update channel compares plain numbers
                // and the header badge adds -BETA itself.
                int dash = informational.IndexOf('-');
                int plus = informational.IndexOf('+');
                int cut = dash >= 0 ? dash : plus;
                return cut > 0 ? informational.Substring(0, cut).Trim() : informational.Trim();
            }

            Version? version = assembly.GetName().Version;
            return version is null ? "0.2.1" : version.ToString(3);
        }
    }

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
                Summary = $"Up to date (v{current}) — GitHub repo endpoint ready"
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

            bool newer =
                Version.TryParse(latest, out Version? latestVersion) &&
                Version.TryParse(current, out Version? currentVersion) &&
                latestVersion > currentVersion;

            return new UpdateCheckResult
            {
                Configured = true,
                UpdateAvailable = newer,
                CurrentVersion = current,
                LatestVersion = string.IsNullOrWhiteSpace(latest) ? current : latest,
                ReleaseUrl = string.IsNullOrWhiteSpace(releaseUrl) ? null : releaseUrl,
                Notes = string.IsNullOrWhiteSpace(notes) ? null : notes,
                Summary = newer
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

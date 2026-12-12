using System.IO;
using System.Net.Http;
using System.Reflection;
using System.Text.Json;
using WhyCantIDelete.Services.Localization;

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

    /// <summary>Direct download address of the release installer, when the release has one.</summary>
    public string? DownloadUrl { get; init; }

    public string? Notes { get; init; }

    public string Summary { get; init; } = string.Empty;
}

/// <summary>
/// GitHub Releases update channel for the published CoreFixKit repository. A check reads the
/// latest release; a network or parsing failure is reported as its own outcome and never
/// disturbs the rest of the application.
/// </summary>
public sealed class UpdateService
{
    private const string GitHubReleasesApiUrl =
        "https://api.github.com/repos/akiyorm/CoreFixKit/releases/latest";

    private static readonly HttpClient Client = CreateClient();

    public static string CurrentVersion => AppInfo.AppVersion;

    public async Task<UpdateCheckResult> CheckAsync(CancellationToken cancellationToken = default)
    {
        string current = CurrentVersion;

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
                    Summary = Loc.Format("Update check failed (HTTP {0}). Try again later.", (int)response.StatusCode)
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

            string downloadUrl = ReadInstallerAssetUrl(root);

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
                DownloadUrl = string.IsNullOrWhiteSpace(downloadUrl) ? null : downloadUrl,
                Notes = string.IsNullOrWhiteSpace(notes) ? null : notes,
                Summary = comparison is null
                    ? Loc.T("Update status unknown: a release version could not be compared.")
                    : newer
                    ? Loc.Format("Update available: v{0} — current v{1}", latest, current)
                    : Loc.Format("Up to date (v{0})", current)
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
                Summary = Loc.T("Update check failed: ") + ex.Message
            };
        }
    }

    /// <summary>
    /// Picks the installer asset of a release. A file name that contains "setup" wins over any
    /// other executable, so the check never downloads a helper tool by accident.
    /// </summary>
    private static string ReadInstallerAssetUrl(JsonElement root)
    {
        if (!root.TryGetProperty("assets", out JsonElement assets) ||
            assets.ValueKind != JsonValueKind.Array)
        {
            return string.Empty;
        }

        string firstExecutable = string.Empty;

        foreach (JsonElement asset in assets.EnumerateArray())
        {
            if (asset.ValueKind != JsonValueKind.Object ||
                !asset.TryGetProperty("name", out JsonElement nameElement) ||
                !asset.TryGetProperty("browser_download_url", out JsonElement urlElement))
            {
                continue;
            }

            string assetName = nameElement.GetString() ?? string.Empty;
            string assetUrl = urlElement.GetString() ?? string.Empty;

            if (assetUrl.Length == 0 ||
                !assetName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                !Uri.TryCreate(assetUrl, UriKind.Absolute, out Uri? assetUri) ||
                assetUri.Scheme != Uri.UriSchemeHttps)
            {
                continue;
            }

            if (assetName.Contains("setup", StringComparison.OrdinalIgnoreCase))
            {
                return assetUrl;
            }

            if (firstExecutable.Length == 0)
            {
                firstExecutable = assetUrl;
            }
        }

        return firstExecutable;
    }

    /// <summary>
    /// Downloads the release installer into the staging folder. The size is bounded, the address
    /// must be HTTPS, and the caller receives the fraction completed.
    /// </summary>
    public async Task<string> DownloadInstallerAsync(
        string url,
        IProgress<double>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) ||
            uri.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidOperationException(Loc.T("The update download address is not valid."));
        }

        string name = Path.GetFileName(uri.LocalPath);
        if (string.IsNullOrWhiteSpace(name))
        {
            name = "CoreFixKit-setup.exe";
        }

        foreach (char invalid in Path.GetInvalidFileNameChars())
        {
            name = name.Replace(invalid, '_');
        }

        UpdateInstaller.ClearStaging();
        Directory.CreateDirectory(UpdateInstaller.StagingDirectory);
        string targetPath = Path.Combine(UpdateInstaller.StagingDirectory, name);

        using HttpResponseMessage response = await Client
            .GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);

        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException(
                Loc.Format("The update download failed (HTTP {0}).", (int)response.StatusCode));
        }

        long? declaredLength = response.Content.Headers.ContentLength;
        if (declaredLength > UpdateInstaller.MaxInstallerBytes)
        {
            throw new InvalidOperationException(Loc.T("The update file is larger than expected."));
        }

        await using Stream source = await response.Content
            .ReadAsStreamAsync(cancellationToken)
            .ConfigureAwait(false);

        await using var file = new FileStream(
            targetPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);

        byte[] buffer = new byte[81920];
        long received = 0;
        int read;

        while ((read = await source.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
        {
            received += read;

            if (received > UpdateInstaller.MaxInstallerBytes)
            {
                throw new InvalidOperationException(Loc.T("The update file is larger than expected."));
            }

            await file.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);

            if (declaredLength > 0)
            {
                progress?.Report(Math.Min(1d, (double)received / declaredLength.Value));
            }
        }

        progress?.Report(1d);

        return targetPath;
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

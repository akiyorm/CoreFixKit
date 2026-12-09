using System.Collections.Generic;
using System.ComponentModel;
using WhyCantIDelete.Models.CoreFix;
using WhyCantIDelete.Services.CoreFix;
using Xunit;

namespace WhyCantIDelete.Tests;

/// <summary>
/// Verifies the CoreFixLib card presentation contract: action buttons appear only for the
/// states that can actually be acted on, and the inline progress panel is driven by real
/// install state transitions (never by a fake timer).
/// </summary>
public sealed class DependencyFindingUiTests
{
    private static DependencyFinding Finding(
        DependencyStatus status,
        string dllName = "vcruntime140.dll",
        PeArchitecture architecture = PeArchitecture.X64)
    {
        return new DependencyFinding
        {
            DllName = dllName,
            Status = status,
            ExpectedArchitecture = architecture,
            Runtime = RuntimeKnowledgeBase.Resolve(dllName, architecture)
        };
    }

    [Fact]
    public void SilentRuntimeOfferedForMissingDll()
    {
        DependencyFinding finding = Finding(DependencyStatus.Missing);

        Assert.True(finding.CanInstallRuntime);
        Assert.False(finding.CanOpenDownloadPage);
        Assert.False(finding.CanRestoreQuarantine);
    }

    [Fact]
    public void NoInstallActionForResolvedOrUnknownDependencies()
    {
        Assert.False(Finding(DependencyStatus.OkSystem).CanInstallRuntime);
        Assert.False(Finding(DependencyStatus.ArchitectureMismatch).CanInstallRuntime);
        Assert.False(Finding(DependencyStatus.Missing, "totally_unknown_plugin.dll").CanInstallRuntime);
    }

    [Fact]
    public void ManualComponentOffersDownloadPageInsteadOfInstall()
    {
        DependencyFinding steam = Finding(DependencyStatus.Missing, "steam_api64.dll");

        Assert.False(steam.CanInstallRuntime);
        Assert.True(steam.CanOpenDownloadPage);
        Assert.Equal("https://help.steampowered.com/en/faqs/view/0C48-FCBD-DA71-93EB", steam.Runtime!.InfoOrManualUrl);
    }

    [Fact]
    public void DelayLoadBadgeMirrorsTheParserFlag()
    {
        var finding = new DependencyFinding { DllName = "dbghelp.dll", Status = DependencyStatus.OkSystem };

        Assert.False(finding.ShowDelayLoadBadge);

        finding.IsDelayLoad = true;

        Assert.True(finding.ShowDelayLoadBadge);
    }

    [Fact]
    public void InstallButtonLabelReflectsTheCurrentPrivilegeLevel()
    {
        DependencyFinding finding = Finding(DependencyStatus.Missing);

        Assert.Contains(finding.InstallButtonText, new[] { "Install Runtime", "Install (Admin)" });
        Assert.Equal(
            finding.InstallButtonText,
            Finding(DependencyStatus.Missing).InstallButtonText);
    }

    [Fact]
    public void InstallStateRaisesPropertyChangedForTheProgressPanel()
    {
        DependencyFinding finding = Finding(DependencyStatus.Missing);
        var changed = new List<string?>();

        ((INotifyPropertyChanged)finding).PropertyChanged += (_, args) => changed.Add(args.PropertyName);

        finding.IsInstalling = true;
        finding.IsInstallProgressIndeterminate = true;
        finding.InstallProgressValue = 42.5;
        finding.InstallStatusText = "Downloading vc_redist.x64.exe (14.2 / 24.4 MB)...";

        Assert.Contains("IsInstalling", changed);
        Assert.Contains("CanStartInstall", changed);
        Assert.Contains("IsInstallProgressIndeterminate", changed);

        // The Install button stays bound to a bool, never to a Visibility value.
        Assert.False(finding.CanStartInstall);
        Assert.Contains("InstallProgressValue", changed);
        Assert.Contains("InstallStatusText", changed);

        Assert.Equal(42.5, finding.InstallProgressValue);
        Assert.Equal("Downloading vc_redist.x64.exe (14.2 / 24.4 MB)...", finding.InstallStatusText);
    }

    [Fact]
    public void ProgressValueIsClampedToTheBarRange()
    {
        var finding = new DependencyFinding { DllName = "x.dll" };

        finding.InstallProgressValue = 250;
        Assert.Equal(100d, finding.InstallProgressValue);

        finding.InstallProgressValue = -30;
        Assert.Equal(0d, finding.InstallProgressValue);
    }

    [Fact]
    public void LegacyRuntimeLabelCarriesTheArchitecture()
    {
        DependencyFinding x86 = Finding(DependencyStatus.Missing, "msvcr90.dll", PeArchitecture.X86);

        Assert.True(x86.CanInstallRuntime);
        Assert.Contains("(x86)", x86.RemediationText, System.StringComparison.Ordinal);
    }
}

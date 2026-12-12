using WhyCantIDelete.Models.CoreFix;

namespace WhyCantIDelete.Services.CoreFix;

/// <summary>
/// Maps a required DLL name and target architecture to the exact redistributable,
/// official download page and silent winget package. This is the actionable half of a missing-DLL finding.
/// </summary>
public static class RuntimeKnowledgeBase
{
    private const string Vc2015X86 = "https://aka.ms/vs/17/release/vc_redist.x86.exe";
    private const string Vc2015X64 = "https://aka.ms/vs/17/release/vc_redist.x64.exe";

    // Direct installers are immutable, versioned URLs. Each pinned digest was checked against
    // the matching Microsoft winget manifest and against the downloaded bytes.
    private const string Vc2015PinnedX86 =
        "https://download.visualstudio.microsoft.com/download/pr/78d061c5-9ef3-42ab-98ed-3309d1095dc4/7B0117E6E20E9E349029C000A8A2715A52CF37C15B6BB697B2908E8BC7066CDF/VC_redist.x86.exe";
    private const string Vc2015PinnedX64 =
        "https://download.visualstudio.microsoft.com/download/pr/78d061c5-9ef3-42ab-98ed-3309d1095dc4/9C02C9ED120F671B900E6B9471D890E3B2414117A7E53F4AE2E855466FA2B7C9/VC_redist.x64.exe";
    private const string DotNet8PinnedX86 =
        "https://download.microsoft.com/download/f5126c7f-c450-4883-a6ac-db5a8625bd16/46384efe-3075-4e8b-a593-32d224605bd5/windowsdesktop-runtime-8.0.34-win-x86.exe";
    private const string DotNet8PinnedX64 =
        "https://download.microsoft.com/download/f5126c7f-c450-4883-a6ac-db5a8625bd16/3a6bc153-80ae-4859-80d1-3f251d2485e0/windowsdesktop-runtime-8.0.34-win-x64.exe";
    private const string DirectXUrl = "https://www.microsoft.com/en-us/download/details.aspx?id=35";
    private const string PhysXUrl = "https://www.nvidia.com/en-us/drivers/physx-system-software/";
    private const string OpenAlUrl = "https://www.openal.org/downloads/";
    private const string VulkanUrl = "https://vulkan.lunarg.com/sdk/home";
    private const string SteamSupportUrl = "https://help.steampowered.com/en/faqs/view/0C48-FCBD-DA71-93EB";

    // Silent switch sets: legacy VC++ MSI wrappers accept /q, the newer WiX burn
    // bundles (2012+) require the full /install /quiet /norestart triple.
    private const string LegacySilentArgs = "/q";
    private const string BundleSilentArgs = "/install /quiet /norestart";

    private static readonly RuntimePackage Vc2005 = new()
    {
        Id = "vc2005",
        FamilyName = "Microsoft Visual C++ 2005 Redistributable",
        Guidance = "Install both x86 and x64 packages when the application mixes architectures.",
        WingetIdX86 = "Microsoft.VCRedist.2005.x86",
        WingetIdX64 = "Microsoft.VCRedist.2005.x64",
        DownloadUrlX86 = "https://www.microsoft.com/en-us/download/details.aspx?id=3387",
        DownloadUrlX64 = "https://www.microsoft.com/en-us/download/details.aspx?id=5638",
        DirectDownloadUrlX86 = "https://download.microsoft.com/download/8/B/4/8B42259F-5D70-43F4-AC2E-4B208FD8D66A/vcredist_x86.exe",
        DirectDownloadUrlX64 = "https://download.microsoft.com/download/8/B/4/8B42259F-5D70-43F4-AC2E-4B208FD8D66A/vcredist_x64.exe",
        InstallerFileNameX86 = "vcredist_x86_2005.exe",
        InstallerFileNameX64 = "vcredist_x64_2005.exe",
        ExpectedSha256X86 = "8648C5FC29C44B9112FE52F9A33F80E7FC42D10F3B5B42B2121542A13E44ADFD",
        ExpectedSha256X64 = "4487570BD86E2E1AAC29DB2A1D0A91EB63361FCAAC570808EB327CD4E0E2240D",
        SilentInstallArgs = LegacySilentArgs,
        InfoOrManualUrl = "https://www.microsoft.com/en-us/download/details.aspx?id=3387"
    };

    private static readonly RuntimePackage Vc2008 = new()
    {
        Id = "vc2008",
        FamilyName = "Microsoft Visual C++ 2008 Redistributable",
        Guidance = "Use the SP1 redistributable; it supersedes the RTM build.",
        WingetIdX86 = "Microsoft.VCRedist.2008.x86",
        WingetIdX64 = "Microsoft.VCRedist.2008.x64",
        DownloadUrlX86 = "https://www.microsoft.com/en-us/download/details.aspx?id=29",
        DownloadUrlX64 = "https://www.microsoft.com/en-us/download/details.aspx?id=2092",
        DirectDownloadUrlX86 = "https://download.microsoft.com/download/5/D/8/5D8C65CB-C849-4025-8E95-C3966CAFD8AE/vcredist_x86.exe",
        DirectDownloadUrlX64 = "https://download.microsoft.com/download/5/D/8/5D8C65CB-C849-4025-8E95-C3966CAFD8AE/vcredist_x64.exe",
        InstallerFileNameX86 = "vcredist_x86_2008.exe",
        InstallerFileNameX64 = "vcredist_x64_2008.exe",
        ExpectedSha256X86 = "8742BCBF24EF328A72D2A27B693CC7071E38D3BB4B9B44DEC42AA3D2C8D61D92",
        ExpectedSha256X64 = "C5E273A4A16AB4D5471E91C7477719A2F45DDADB76C7F98A38FA5074A6838654",
        SilentInstallArgs = LegacySilentArgs,
        InfoOrManualUrl = "https://www.microsoft.com/en-us/download/details.aspx?id=29"
    };

    private static readonly RuntimePackage Vc2010 = new()
    {
        Id = "vc2010",
        FamilyName = "Microsoft Visual C++ 2010 Redistributable",
        Guidance = "Install SP1; the 2010 runtime is still required by many older games.",
        WingetIdX86 = "Microsoft.VCRedist.2010.x86",
        WingetIdX64 = "Microsoft.VCRedist.2010.x64",
        DownloadUrlX86 = "https://www.microsoft.com/en-us/download/details.aspx?id=8324",
        DownloadUrlX64 = "https://www.microsoft.com/en-us/download/details.aspx?id=1355",
        DirectDownloadUrlX86 = "https://download.microsoft.com/download/1/6/5/165255E7-1014-4D0A-B094-B6A430A6BFFC/vcredist_x86.exe",
        DirectDownloadUrlX64 = "https://download.microsoft.com/download/1/6/5/165255E7-1014-4D0A-B094-B6A430A6BFFC/vcredist_x64.exe",
        InstallerFileNameX86 = "vcredist_x86_2010.exe",
        InstallerFileNameX64 = "vcredist_x64_2010.exe",
        ExpectedSha256X86 = "99DCE3C841CC6028560830F7866C9CE2928C98CF3256892EF8E6CF755147B0D8",
        ExpectedSha256X64 = "F3B7A76D84D23F91957AA18456A14B4E90609E4CE8194C5653384ED38DADA6F3",
        SilentInstallArgs = LegacySilentArgs,
        InfoOrManualUrl = "https://www.microsoft.com/en-us/download/details.aspx?id=8324"
    };

    private static readonly RuntimePackage Vc2012 = new()
    {
        Id = "vc2012",
        FamilyName = "Microsoft Visual C++ 2012 Redistributable",
        Guidance = "Update 4 is the final and recommended release.",
        WingetIdX86 = "Microsoft.VCRedist.2012.x86",
        WingetIdX64 = "Microsoft.VCRedist.2012.x64",
        DownloadUrlX86 = "https://www.microsoft.com/en-us/download/details.aspx?id=30679",
        DownloadUrlX64 = "https://www.microsoft.com/en-us/download/details.aspx?id=30679",
        DirectDownloadUrlX86 = "https://download.microsoft.com/download/1/6/B/16B06F60-3B20-4FF2-B699-5E9B7962F9AE/VSU_4/vcredist_x86.exe",
        DirectDownloadUrlX64 = "https://download.microsoft.com/download/1/6/B/16B06F60-3B20-4FF2-B699-5E9B7962F9AE/VSU_4/vcredist_x64.exe",
        InstallerFileNameX86 = "vcredist_x86_2012.exe",
        ExpectedSha256X86 = "B924AD8062EAF4E70437C8BE50FA612162795FF0839479546CE907FFA8D6E386",
        ExpectedSha256X64 = "681BE3E5BA9FD3DA02C09D7E565ADFA078640ED66A0D58583EFAD2C1E3CC4064",
        InstallerFileNameX64 = "vcredist_x64_2012.exe",
        SilentInstallArgs = BundleSilentArgs,
        InfoOrManualUrl = "https://www.microsoft.com/en-us/download/details.aspx?id=30679"
    };

    private static readonly RuntimePackage Vc2013 = new()
    {
        Id = "vc2013",
        FamilyName = "Microsoft Visual C++ 2013 Redistributable",
        Guidance = "Install the latest 2013 update (v12.0.40664 or newer).",
        WingetIdX86 = "Microsoft.VCRedist.2013.x86",
        WingetIdX64 = "Microsoft.VCRedist.2013.x64",
        DownloadUrlX86 = "https://www.microsoft.com/en-us/download/details.aspx?id=40784",
        DownloadUrlX64 = "https://www.microsoft.com/en-us/download/details.aspx?id=40784",
        DirectDownloadUrlX86 = "https://download.visualstudio.microsoft.com/download/pr/10912113/5da66ddebb0ad32ebd4b922fd82e8e25/vcredist_x86.exe",
        DirectDownloadUrlX64 = "https://download.visualstudio.microsoft.com/download/pr/10912041/cee5d6bca2ddbcd039da727bf4acb48a/vcredist_x64.exe",
        InstallerFileNameX86 = "vcredist_x86_2013.exe",
        InstallerFileNameX64 = "vcredist_x64_2013.exe",
        ExpectedSha256X86 = "53B605D1100AB0A88B867447BBF9274B5938125024BA01F5105A9E178A3DCDBD",
        ExpectedSha256X64 = "A4BBA7701E355AE29C403431F871A537897C363E215CAFE706615E270984F17C",
        SilentInstallArgs = BundleSilentArgs,
        InfoOrManualUrl = "https://www.microsoft.com/en-us/download/details.aspx?id=40784"
    };

    private static readonly RuntimePackage Vc2015Plus = new()
    {
        Id = "vc2015plus",
        FamilyName = "Microsoft Visual C++ 2015–2022 Redistributable",
        Guidance = "One unified package covers 2015, 2017, 2019 and 2022. Keep both x86 and x64 installed.",
        WingetIdX86 = "Microsoft.VCRedist.2015+.x86",
        WingetIdX64 = "Microsoft.VCRedist.2015+.x64",
        DownloadUrlX86 = Vc2015X86,
        DownloadUrlX64 = Vc2015X64,
        DirectDownloadUrlX86 = Vc2015PinnedX86,
        DirectDownloadUrlX64 = Vc2015PinnedX64,
        InstallerFileNameX86 = "vc_redist.x86.exe",
        InstallerFileNameX64 = "vc_redist.x64.exe",
        ExpectedSha256X86 = "7B0117E6E20E9E349029C000A8A2715A52CF37C15B6BB697B2908E8BC7066CDF",
        ExpectedSha256X64 = "9C02C9ED120F671B900E6B9471D890E3B2414117A7E53F4AE2E855466FA2B7C9",
        SilentInstallArgs = BundleSilentArgs,
        InfoOrManualUrl = "https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist"
    };

    private static readonly RuntimePackage DotNetDesktop8 = new()
    {
        Id = "dotnet8-desktop",
        FamilyName = ".NET Desktop Runtime 8.0",
        Guidance = "Required by .NET 8 desktop applications. Install the architecture that matches the inspected executable.",
        WingetIdX86 = "Microsoft.DotNet.DesktopRuntime.8",
        WingetIdX64 = "Microsoft.DotNet.DesktopRuntime.8",
        DownloadUrlX86 = "https://dotnet.microsoft.com/download/dotnet/8.0",
        DownloadUrlX64 = "https://dotnet.microsoft.com/download/dotnet/8.0",
        DirectDownloadUrlX86 = DotNet8PinnedX86,
        DirectDownloadUrlX64 = DotNet8PinnedX64,
        InstallerFileNameX86 = "windowsdesktop-runtime-8.0.34-win-x86.exe",
        InstallerFileNameX64 = "windowsdesktop-runtime-8.0.34-win-x64.exe",
        ExpectedSha256X86 = "5C3B9172C69593B28B42DF5E9DEF6D4E1E35085F7BC9B38FB3AC085ED790BCAE",
        ExpectedSha256X64 = "37AA8A02ACC1973DDD7E3DE993A02007CCEF26B48FA35B09D087FA8AB4602795",
        SilentInstallArgs = BundleSilentArgs,
        InfoOrManualUrl = "https://dotnet.microsoft.com/download/dotnet/8.0"
    };

    private static readonly RuntimePackage DirectX = new()
    {
        Id = "directx",
        FamilyName = "DirectX End-User Runtime (June 2010, legacy)",
        Guidance = "The June 2010 runtime restores d3dx9/d3dx10/d3dx11, xinput and xaudio libraries used by older games.",
        WingetIdX86 = "Microsoft.DirectX",
        WingetIdX64 = "Microsoft.DirectX",
        DownloadUrlX86 = DirectXUrl,
        DownloadUrlX64 = DirectXUrl,
        InfoOrManualUrl = DirectXUrl
    };

    private static readonly RuntimePackage OpenAl = new()
    {
        Id = "openal",
        FamilyName = "OpenAL Runtime",
        Guidance = "Install the official OpenAL installer (or the runtime bundled with the game).",
        DownloadUrlX86 = OpenAlUrl,
        DownloadUrlX64 = OpenAlUrl,
        InfoOrManualUrl = OpenAlUrl
    };

    private static readonly RuntimePackage PhysX = new()
    {
        Id = "physx",
        FamilyName = "NVIDIA PhysX System Software",
        Guidance = "Install the latest PhysX System Software; legacy games may need the 9.xx branch.",
        WingetIdX86 = "Nvidia.PhysX",
        WingetIdX64 = "Nvidia.PhysX",
        DownloadUrlX86 = PhysXUrl,
        DownloadUrlX64 = PhysXUrl,
        InfoOrManualUrl = PhysXUrl
    };

    private static readonly RuntimePackage Vulkan = new()
    {
        Id = "vulkan",
        FamilyName = "Vulkan Runtime (LunarG)",
        Guidance = "Install the Vulkan Runtime; a GPU driver update may also supply it.",
        WingetIdX86 = "KhronosGroup.VulkanRT",
        WingetIdX64 = "KhronosGroup.VulkanRT",
        DownloadUrlX86 = VulkanUrl,
        DownloadUrlX64 = VulkanUrl,
        InfoOrManualUrl = VulkanUrl
    };

    private static readonly RuntimePackage SteamBundled = new()
    {
        Id = "steamworks",
        FamilyName = "Steamworks client library (game-bundled)",
        Guidance = "Never download DLLs from third-party sites. Restore steam_api.dll from Windows Security Protection History or verify the game files in Steam.",
        IsQuarantineAdvisory = true,
        InfoOrManualUrl = SteamSupportUrl
    };

    public static RuntimePackage? Resolve(string dllName, PeArchitecture architecture)
    {
        if (string.IsNullOrWhiteSpace(dllName))
        {
            return null;
        }

        string name = Path.GetFileName(dllName.Trim()).ToLowerInvariant();

        if (name is "steam_api.dll" or "steam_api64.dll")
        {
            return SteamBundled;
        }

        if (name.StartsWith("msvcr80", StringComparison.Ordinal) ||
            name.StartsWith("msvcp80", StringComparison.Ordinal) ||
            name.StartsWith("atl80", StringComparison.Ordinal) ||
            name.StartsWith("mfc80", StringComparison.Ordinal) ||
            name.StartsWith("mfcm80", StringComparison.Ordinal))
        {
            return Vc2005;
        }

        if (name.StartsWith("msvcr90", StringComparison.Ordinal) ||
            name.StartsWith("msvcp90", StringComparison.Ordinal) ||
            name.StartsWith("atl90", StringComparison.Ordinal) ||
            name.StartsWith("mfc90", StringComparison.Ordinal) ||
            name.StartsWith("mfcm90", StringComparison.Ordinal))
        {
            return Vc2008;
        }

        if (name.StartsWith("msvcr100", StringComparison.Ordinal) ||
            name.StartsWith("msvcp100", StringComparison.Ordinal) ||
            name.StartsWith("atl100", StringComparison.Ordinal) ||
            name.StartsWith("mfc100", StringComparison.Ordinal) ||
            name.StartsWith("mfcm100", StringComparison.Ordinal))
        {
            return Vc2010;
        }

        if (name.StartsWith("msvcr110", StringComparison.Ordinal) ||
            name.StartsWith("msvcp110", StringComparison.Ordinal) ||
            name.StartsWith("vcomp110", StringComparison.Ordinal) ||
            name.StartsWith("mfc110", StringComparison.Ordinal) ||
            name.StartsWith("mfcm110", StringComparison.Ordinal))
        {
            return Vc2012;
        }

        if (name.StartsWith("msvcr120", StringComparison.Ordinal) ||
            name.StartsWith("msvcp120", StringComparison.Ordinal) ||
            name.StartsWith("vcomp120", StringComparison.Ordinal) ||
            name.StartsWith("mfc120", StringComparison.Ordinal) ||
            name.StartsWith("mfcm120", StringComparison.Ordinal))
        {
            return Vc2013;
        }

        if (name.StartsWith("vcruntime140", StringComparison.Ordinal) ||
            name.StartsWith("msvcp140", StringComparison.Ordinal) ||
            name.StartsWith("concrt140", StringComparison.Ordinal) ||
            name.StartsWith("vcomp140", StringComparison.Ordinal) ||
            name.StartsWith("mfc140", StringComparison.Ordinal) ||
            name.StartsWith("mfcm140", StringComparison.Ordinal) ||
            name == "ucrtbase.dll" ||
            name.StartsWith("api-ms-win-crt-", StringComparison.Ordinal))
        {
            return Vc2015Plus;
        }

        if (name.StartsWith("d3dx9_", StringComparison.Ordinal) ||
            name.StartsWith("d3dx10_", StringComparison.Ordinal) ||
            name.StartsWith("d3dx11_", StringComparison.Ordinal) ||
            name.StartsWith("d3dcompiler_", StringComparison.Ordinal) ||
            name.StartsWith("xinput1_", StringComparison.Ordinal) ||
            name == "xinput9_1_0.dll" ||
            name.StartsWith("xaudio2_", StringComparison.Ordinal) ||
            name.StartsWith("x3daudio1_", StringComparison.Ordinal) ||
            name.StartsWith("xapofx1_", StringComparison.Ordinal) ||
            name.StartsWith("d3dcsx_", StringComparison.Ordinal))
        {
            return DirectX;
        }

        if (name is "openal32.dll" or "wrap_oal.dll")
        {
            return OpenAl;
        }

        if (name is "physxloader.dll" or "physxcudart_20.dll" or "physxcore.dll" or
            "physxdevice.dll" or "physxcooking.dll" or "physxextensions.dll")
        {
            return PhysX;
        }

        if (name == "vulkan-1.dll")
        {
            return Vulkan;
        }

        if (name is "hostfxr.dll" or "hostpolicy.dll" or "coreclr.dll" or "clrjit.dll")
        {
            return DotNetDesktop8;
        }

        return null;
    }
}

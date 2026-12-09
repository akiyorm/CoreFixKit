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
    private const string DirectXUrl = "https://www.microsoft.com/en-us/download/details.aspx?id=35";
    private const string PhysXUrl = "https://www.nvidia.com/en-us/drivers/physx-system-software/";
    private const string OpenAlUrl = "https://www.openal.org/downloads/";
    private const string VulkanUrl = "https://vulkan.lunarg.com/sdk/home";

    private static readonly RuntimePackage Vc2005 = new()
    {
        Id = "vc2005",
        FamilyName = "Microsoft Visual C++ 2005 Redistributable",
        Guidance = "Install both x86 and x64 packages when the application mixes architectures.",
        WingetIdX86 = "Microsoft.VCRedist.2005.x86",
        WingetIdX64 = "Microsoft.VCRedist.2005.x64",
        DownloadUrlX86 = "https://www.microsoft.com/en-us/download/details.aspx?id=3387",
        DownloadUrlX64 = "https://www.microsoft.com/en-us/download/details.aspx?id=5638"
    };

    private static readonly RuntimePackage Vc2008 = new()
    {
        Id = "vc2008",
        FamilyName = "Microsoft Visual C++ 2008 Redistributable",
        Guidance = "Use the SP1 redistributable; it supersedes the RTM build.",
        WingetIdX86 = "Microsoft.VCRedist.2008.x86",
        WingetIdX64 = "Microsoft.VCRedist.2008.x64",
        DownloadUrlX86 = "https://www.microsoft.com/en-us/download/details.aspx?id=29",
        DownloadUrlX64 = "https://www.microsoft.com/en-us/download/details.aspx?id=2092"
    };

    private static readonly RuntimePackage Vc2010 = new()
    {
        Id = "vc2010",
        FamilyName = "Microsoft Visual C++ 2010 Redistributable",
        Guidance = "Install SP1; the 2010 runtime is still required by many older games.",
        WingetIdX86 = "Microsoft.VCRedist.2010.x86",
        WingetIdX64 = "Microsoft.VCRedist.2010.x64",
        DownloadUrlX86 = "https://www.microsoft.com/en-us/download/details.aspx?id=8324",
        DownloadUrlX64 = "https://www.microsoft.com/en-us/download/details.aspx?id=1355"
    };

    private static readonly RuntimePackage Vc2012 = new()
    {
        Id = "vc2012",
        FamilyName = "Microsoft Visual C++ 2012 Redistributable",
        Guidance = "Update 4 is the final and recommended release.",
        WingetIdX86 = "Microsoft.VCRedist.2012.x86",
        WingetIdX64 = "Microsoft.VCRedist.2012.x64",
        DownloadUrlX86 = "https://www.microsoft.com/en-us/download/details.aspx?id=30679",
        DownloadUrlX64 = "https://www.microsoft.com/en-us/download/details.aspx?id=30679"
    };

    private static readonly RuntimePackage Vc2013 = new()
    {
        Id = "vc2013",
        FamilyName = "Microsoft Visual C++ 2013 Redistributable",
        Guidance = "Install the latest 2013 update (v12.0.40664 or newer).",
        WingetIdX86 = "Microsoft.VCRedist.2013.x86",
        WingetIdX64 = "Microsoft.VCRedist.2013.x64",
        DownloadUrlX86 = "https://www.microsoft.com/en-us/download/details.aspx?id=40784",
        DownloadUrlX64 = "https://www.microsoft.com/en-us/download/details.aspx?id=40784"
    };

    private static readonly RuntimePackage Vc2015Plus = new()
    {
        Id = "vc2015plus",
        FamilyName = "Microsoft Visual C++ 2015–2022 Redistributable",
        Guidance = "One unified package covers 2015, 2017, 2019 and 2022. Keep both x86 and x64 installed.",
        WingetIdX86 = "Microsoft.VCRedist.2015+.x86",
        WingetIdX64 = "Microsoft.VCRedist.2015+.x64",
        DownloadUrlX86 = Vc2015X86,
        DownloadUrlX64 = Vc2015X64
    };

    private static readonly RuntimePackage DirectX = new()
    {
        Id = "directx",
        FamilyName = "DirectX End-User Runtime (June 2010, legacy)",
        Guidance = "The June 2010 runtime restores d3dx9/d3dx10/d3dx11, xinput and xaudio libraries used by older games.",
        WingetIdX86 = "Microsoft.DirectX",
        WingetIdX64 = "Microsoft.DirectX",
        DownloadUrlX86 = DirectXUrl,
        DownloadUrlX64 = DirectXUrl
    };

    private static readonly RuntimePackage OpenAl = new()
    {
        Id = "openal",
        FamilyName = "OpenAL Runtime",
        Guidance = "Install the official OpenAL installer (or the runtime bundled with the game).",
        DownloadUrlX86 = OpenAlUrl,
        DownloadUrlX64 = OpenAlUrl
    };

    private static readonly RuntimePackage PhysX = new()
    {
        Id = "physx",
        FamilyName = "NVIDIA PhysX System Software",
        Guidance = "Install the latest PhysX System Software; legacy games may need the 9.xx branch.",
        WingetIdX86 = "Nvidia.PhysX",
        WingetIdX64 = "Nvidia.PhysX",
        DownloadUrlX86 = PhysXUrl,
        DownloadUrlX64 = PhysXUrl
    };

    private static readonly RuntimePackage Vulkan = new()
    {
        Id = "vulkan",
        FamilyName = "Vulkan Runtime (LunarG)",
        Guidance = "Install the Vulkan Runtime; a GPU driver update may also supply it.",
        WingetIdX86 = "KhronosGroup.VulkanRT",
        WingetIdX64 = "KhronosGroup.VulkanRT",
        DownloadUrlX86 = VulkanUrl,
        DownloadUrlX64 = VulkanUrl
    };

    private static readonly RuntimePackage SteamBundled = new()
    {
        Id = "steamworks",
        FamilyName = "Steamworks client library (game-bundled)",
        Guidance = "Never download DLLs from third-party sites. Restore steam_api.dll from Windows Security Protection History or verify the game files in Steam.",
        IsQuarantineAdvisory = true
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

        return null;
    }
}

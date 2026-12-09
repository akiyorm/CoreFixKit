using Microsoft.Win32;
using WhyCantIDelete.Models.CoreFix;

namespace WhyCantIDelete.Services.CoreFix;

/// <summary>
/// Audits which Visual C++ Redistributables (2005–2022, x86 &amp; x64) and multimedia runtimes
/// (DirectX Legacy, OpenAL, NVIDIA PhysX, Vulkan) are actually installed on the machine.
/// </summary>
public static class InstalledRuntimeScanner
{
    public static List<InstalledRuntime> Scan()
    {
        var results = new List<InstalledRuntime>();

        string sys64 = Environment.SystemDirectory;
        string sys86 = Environment.GetFolderPath(Environment.SpecialFolder.SystemX86);
        if (string.IsNullOrWhiteSpace(sys86) || !Directory.Exists(sys86))
        {
            sys86 = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SysWOW64");
        }

        List<UninstallEntry> uninstallEntries = ReadUninstallEntries();

        // VC++ 2015–2022 (primary)
        results.Add(CheckVc14("x64", RegistryView.Registry64, sys64, "vcruntime140.dll"));
        results.Add(CheckVc14("x86", RegistryView.Registry32, sys86, "vcruntime140.dll"));

        // VC++ 2013
        results.Add(CheckVcLegacy(
            "Visual C++ 2013",
            "x64",
            @"SOFTWARE\Microsoft\VisualStudio\12.0\VC\Runtimes\x64",
            RegistryView.Registry64,
            sys64,
            "msvcr120.dll",
            uninstallEntries,
            "2013",
            "x64"));
        results.Add(CheckVcLegacy(
            "Visual C++ 2013",
            "x86",
            @"SOFTWARE\Microsoft\VisualStudio\12.0\VC\Runtimes\x86",
            RegistryView.Registry32,
            sys86,
            "msvcr120.dll",
            uninstallEntries,
            "2013",
            "x86"));

        // VC++ 2012
        results.Add(CheckVcLegacy(
            "Visual C++ 2012",
            "x64",
            @"SOFTWARE\Microsoft\VisualStudio\11.0\VC\Runtimes\x64",
            RegistryView.Registry64,
            sys64,
            "msvcr110.dll",
            uninstallEntries,
            "2012",
            "x64"));
        results.Add(CheckVcLegacy(
            "Visual C++ 2012",
            "x86",
            @"SOFTWARE\Microsoft\VisualStudio\11.0\VC\Runtimes\x86",
            RegistryView.Registry32,
            sys86,
            "msvcr110.dll",
            uninstallEntries,
            "2012",
            "x86"));

        // VC++ 2010
        results.Add(CheckVcLegacy(
            "Visual C++ 2010",
            "x64",
            @"SOFTWARE\Microsoft\VisualStudio\10.0\VC\VCRedist\x64",
            RegistryView.Registry64,
            sys64,
            "msvcr100.dll",
            uninstallEntries,
            "2010",
            "x64"));
        results.Add(CheckVcLegacy(
            "Visual C++ 2010",
            "x86",
            @"SOFTWARE\Microsoft\VisualStudio\10.0\VC\VCRedist\x86",
            RegistryView.Registry32,
            sys86,
            "msvcr100.dll",
            uninstallEntries,
            "2010",
            "x86"));

        // VC++ 2008 & 2005 (WinSxS + Uninstall keys)
        results.Add(CheckVcUninstallOnly("Visual C++ 2008", "x64", uninstallEntries, "2008", "x64"));
        results.Add(CheckVcUninstallOnly("Visual C++ 2008", "x86", uninstallEntries, "2008", "x86"));
        results.Add(CheckVcUninstallOnly("Visual C++ 2005", "x64", uninstallEntries, "2005", "x64"));
        results.Add(CheckVcUninstallOnly("Visual C++ 2005", "x86", uninstallEntries, "2005", "x86"));

        // DirectX End-User Runtime (June 2010 legacy: d3dx9_43.dll + xinput1_3.dll)
        bool dx64 = File.Exists(Path.Combine(sys64, "d3dx9_43.dll")) &&
                    File.Exists(Path.Combine(sys64, "xinput1_3.dll"));
        bool dx86 = File.Exists(Path.Combine(sys86, "d3dx9_43.dll")) &&
                    File.Exists(Path.Combine(sys86, "xinput1_3.dll"));
        results.Add(new InstalledRuntime
        {
            Name = "DirectX Legacy (June 2010)",
            ArchitectureText = "x64 + x86",
            Installed = dx64 && dx86,
            IsPrimary = true,
            Detail = dx64 && dx86
                ? "d3dx9_43.dll and xinput1_3.dll present in System32 & SysWOW64"
                : dx64 || dx86
                    ? (dx64 ? "x64 only (SysWOW64 x86 legacy DLLs missing)" : "x86 only (System32 x64 legacy DLLs missing)")
                    : "Legacy D3DX / XInput1_3 DLLs not found"
        });

        // Vulkan
        bool vk64 = File.Exists(Path.Combine(sys64, "vulkan-1.dll"));
        bool vk86 = File.Exists(Path.Combine(sys86, "vulkan-1.dll"));
        results.Add(new InstalledRuntime
        {
            Name = "Vulkan Runtime",
            ArchitectureText = vk64 && vk86 ? "x64 + x86" : (vk64 ? "x64" : (vk86 ? "x86" : "x64 / x86")),
            Installed = vk64 || vk86,
            IsPrimary = false,
            Detail = vk64 || vk86
                ? "vulkan-1.dll present in Windows system directory"
                : "vulkan-1.dll not found"
        });

        // OpenAL
        bool oal = File.Exists(Path.Combine(sys64, "OpenAL32.dll")) ||
                   File.Exists(Path.Combine(sys86, "OpenAL32.dll"));
        results.Add(new InstalledRuntime
        {
            Name = "OpenAL Runtime",
            ArchitectureText = "x86 / x64",
            Installed = oal,
            IsPrimary = false,
            Detail = oal ? "OpenAL32.dll installed" : "OpenAL32.dll not in system folders"
        });

        // PhysX
        UninstallEntry? physx = uninstallEntries.FirstOrDefault(e =>
            e.DisplayName.Contains("PhysX", StringComparison.OrdinalIgnoreCase));
        bool physxSys = File.Exists(Path.Combine(sys86, "PhysXLoader.dll")) ||
                        File.Exists(Path.Combine(sys64, "PhysXLoader.dll"));
        results.Add(new InstalledRuntime
        {
            Name = "NVIDIA PhysX",
            ArchitectureText = "System",
            Installed = physx is not null || physxSys,
            IsPrimary = false,
            Detail = physx is not null
                ? physx.DisplayName + (string.IsNullOrWhiteSpace(physx.Version) ? "" : " (" + physx.Version + ")")
                : (physxSys ? "PhysXLoader.dll present" : "Not registered")
        });

        return results;
    }

    private static InstalledRuntime CheckVc14(
        string arch,
        RegistryView view,
        string sysDir,
        string probeDll)
    {
        string keyPath = view == RegistryView.Registry64
            ? @"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64"
            : @"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x86";

        (bool regInstalled, string? version) = ReadVcRuntimeKey(RegistryView.Registry64, keyPath);
        if (!regInstalled && view == RegistryView.Registry32)
        {
            (regInstalled, version) = ReadVcRuntimeKey(RegistryView.Registry32, @"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x86");
        }

        bool dllPresent = File.Exists(Path.Combine(sysDir, probeDll));
        bool installed = regInstalled || dllPresent;

        return new InstalledRuntime
        {
            Name = "Visual C++ 2015–2022",
            ArchitectureText = arch,
            Installed = installed,
            IsPrimary = true,
            Detail = !string.IsNullOrWhiteSpace(version)
                ? "v" + version
                : (dllPresent ? probeDll + " present in system directory" : "Not installed")
        };
    }

    private static InstalledRuntime CheckVcLegacy(
        string name,
        string arch,
        string keyPath,
        RegistryView view,
        string sysDir,
        string probeDll,
        List<UninstallEntry> uninstallEntries,
        string yearToken,
        string archToken)
    {
        (bool regInstalled, string? version) = ReadVcRuntimeKey(RegistryView.Registry64, keyPath);
        if (!regInstalled && view == RegistryView.Registry32)
        {
            (regInstalled, version) = ReadVcRuntimeKey(RegistryView.Registry32, keyPath);
        }

        bool dllPresent = File.Exists(Path.Combine(sysDir, probeDll));
        UninstallEntry? uninst = FindVcUninstall(uninstallEntries, yearToken, archToken);
        bool installed = regInstalled || dllPresent || uninst is not null;

        string detail = !string.IsNullOrWhiteSpace(version)
            ? "v" + version
            : uninst is not null
                ? uninst.Version ?? uninst.DisplayName
                : dllPresent
                    ? probeDll + " present"
                    : "Not installed";

        return new InstalledRuntime
        {
            Name = name,
            ArchitectureText = arch,
            Installed = installed,
            IsPrimary = false,
            Detail = detail
        };
    }

    private static InstalledRuntime CheckVcUninstallOnly(
        string name,
        string arch,
        List<UninstallEntry> uninstallEntries,
        string yearToken,
        string archToken)
    {
        UninstallEntry? match = FindVcUninstall(uninstallEntries, yearToken, archToken);
        bool winSxsPresent = HasWinSxSVc(yearToken, archToken);
        bool installed = match is not null || winSxsPresent;

        return new InstalledRuntime
        {
            Name = name,
            ArchitectureText = arch,
            Installed = installed,
            IsPrimary = false,
            Detail = match is not null
                ? (string.IsNullOrWhiteSpace(match.Version) ? match.DisplayName : "v" + match.Version)
                : (winSxsPresent ? "Present in WinSxS" : "Not installed")
        };
    }

    private static bool HasWinSxSVc(string yearToken, string archToken)
    {
        try
        {
            string winSxS = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                "WinSxS");
            if (!Directory.Exists(winSxS))
            {
                return false;
            }

            string archPrefix = archToken == "x64" ? "amd64_microsoft.vc" : "x86_microsoft.vc";
            string crtMarker = yearToken == "2005" ? "80.crt_" : "90.crt_";
            return Directory.EnumerateDirectories(winSxS, archPrefix + crtMarker + "*").Any();
        }
        catch
        {
            return false;
        }
    }

    private static (bool Installed, string? Version) ReadVcRuntimeKey(RegistryView view, string subKey)
    {
        try
        {
            using RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using RegistryKey? key = baseKey.OpenSubKey(subKey);
            if (key is null)
            {
                return (false, null);
            }

            object? installedObj = key.GetValue("Installed");
            bool installed = installedObj is int i && i == 1;
            string? version = key.GetValue("Version") as string;
            if (!string.IsNullOrWhiteSpace(version))
            {
                version = version.TrimStart('v', 'V');
            }

            return (installed, version);
        }
        catch
        {
            return (false, null);
        }
    }

    private static UninstallEntry? FindVcUninstall(List<UninstallEntry> entries, string yearToken, string archToken)
    {
        return entries.FirstOrDefault(e =>
            e.DisplayName.Contains("Visual C++", StringComparison.OrdinalIgnoreCase) &&
            e.DisplayName.Contains(yearToken, StringComparison.OrdinalIgnoreCase) &&
            e.DisplayName.Contains("Redistributable", StringComparison.OrdinalIgnoreCase) &&
            (e.DisplayName.Contains(archToken, StringComparison.OrdinalIgnoreCase) ||
             (archToken == "x86" &&
              !e.DisplayName.Contains("x64", StringComparison.OrdinalIgnoreCase) &&
              !e.DisplayName.Contains("arm64", StringComparison.OrdinalIgnoreCase))));
    }

    private static List<UninstallEntry> ReadUninstallEntries()
    {
        var list = new List<UninstallEntry>();
        const string path = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

        ReadUninstallHive(RegistryView.Registry64, path, list);
        ReadUninstallHive(RegistryView.Registry32, path, list);
        return list;
    }

    private static void ReadUninstallHive(RegistryView view, string path, List<UninstallEntry> output)
    {
        try
        {
            using RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using RegistryKey? uninstall = baseKey.OpenSubKey(path);
            if (uninstall is null)
            {
                return;
            }

            foreach (string subName in uninstall.GetSubKeyNames())
            {
                try
                {
                    using RegistryKey? item = uninstall.OpenSubKey(subName);
                    string? name = item?.GetValue("DisplayName") as string;
                    if (string.IsNullOrWhiteSpace(name))
                    {
                        continue;
                    }

                    string? version = item?.GetValue("DisplayVersion") as string;
                    output.Add(new UninstallEntry(name, version));
                }
                catch
                {
                    // Skip unreadable subkeys.
                }
            }
        }
        catch
        {
            // Ignore unreadable hive.
        }
    }

    private sealed record UninstallEntry(string DisplayName, string? Version);
}

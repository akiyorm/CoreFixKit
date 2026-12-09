using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace WhyCantIDelete.Services.CoreFix;

/// <summary>Result of hashing and Authenticode-verifying one downloaded installer.</summary>
public sealed class InstallerIntegrityResult
{
    public bool FileExists { get; init; }

    public long SizeBytes { get; init; }

    /// <summary>Upper-case SHA-256, or empty when the file could not be read.</summary>
    public string Sha256 { get; init; } = string.Empty;

    public bool IsSigned { get; init; }

    public bool SignatureValid { get; init; }

    /// <summary>True when trust came from a signed .cat catalog rather than an embedded signature.</summary>
    public bool IsCatalogSigned { get; init; }

    public string? SignerSubject { get; init; }

    public string SignerCommonName { get; init; } = string.Empty;

    public bool IsMicrosoftSigned { get; init; }

    /// <summary>Raw WinVerifyTrust HRESULT for the embedded signature (0 when valid).</summary>
    public int TrustStatus { get; init; }

    public string StatusText { get; init; } = string.Empty;

    public bool IsAcceptable => FileExists && IsSigned && SignatureValid;

    public string SummaryText
    {
        get
        {
            if (!FileExists)
            {
                return "The installer file does not exist.";
            }

            string hash = string.IsNullOrWhiteSpace(Sha256)
                ? "SHA-256 unavailable"
                : "SHA-256 " + Sha256;

            string signer = string.IsNullOrWhiteSpace(SignerCommonName)
                ? StatusText
                : "Signed by " + SignerCommonName + " — " + StatusText;

            return hash + "  ·  " + signer;
        }
    }
}

/// <summary>
/// Verifies a downloaded redistributable before it is executed: a full SHA-256 digest plus a real
/// Authenticode check against the local machine's trust store. An embedded signature is verified
/// with WinVerifyTrust; when a Windows binary carries no embedded signature (the normal case for
/// OS files and some vendor packages) the matching signed catalog is located by file hash and the
/// catalog's own signature is verified. This replaces the old "larger than 10 KB and HTTPS"
/// heuristic, which could not detect a tampered or unsigned binary.
/// </summary>
public static class InstallerIntegrity
{
    private static readonly Guid WinTrustActionGenericVerifyV2 =
        new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_NONE = 0;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_STATEACTION_VERIFY = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;

    private const int TrustSuccess = 0;
    private const int TrustNoSignature = unchecked((int)0x800B0100);
    private const int TrustSubjectFormUnsigned = unchecked((int)0x800B0003);
    private const int TrustBadDigest = unchecked((int)0x80096010);
    private const int TrustExplicitDistrust = unchecked((int)0x800B0111);
    private const int CertExpired = unchecked((int)0x800B0101);
    private const int CertUntrustedRoot = unchecked((int)0x800B0109);
    private const int CertRevoked = unchecked((int)0x800B010C);

    /// <summary>Hashes the file and verifies its embedded or catalog Authenticode signature.</summary>
    public static InstallerIntegrityResult Verify(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            return new InstallerIntegrityResult
            {
                FileExists = false,
                StatusText = "The installer file does not exist."
            };
        }

        long size = 0;
        string hash = string.Empty;

        try
        {
            size = new FileInfo(path).Length;

            using FileStream stream = File.OpenRead(path);
            hash = Convert.ToHexString(SHA256.HashData(stream));
        }
        catch (Exception ex)
        {
            return new InstallerIntegrityResult
            {
                FileExists = true,
                StatusText = "The installer could not be hashed: " + ex.Message
            };
        }

        (string? embeddedSubject, string embeddedCommonName) = ReadEmbeddedSigner(path);
        int status = WinVerifyFile(path);
        bool embeddedValid = status == TrustSuccess;

        bool catalogFound = false;
        bool catalogValid = false;
        string? catalogSubject = null;
        string catalogCommonName = string.Empty;
        string? catalogStatus = null;

        if (!embeddedValid &&
            (status == TrustNoSignature || status == TrustSubjectFormUnsigned))
        {
            catalogFound = TryVerifyCatalog(
                path,
                out catalogValid,
                out catalogSubject,
                out catalogCommonName,
                out catalogStatus);
        }

        bool valid = embeddedValid || (catalogFound && catalogValid);
        string? subject = embeddedSubject ?? catalogSubject;
        string commonName = string.IsNullOrWhiteSpace(embeddedCommonName) ? catalogCommonName : embeddedCommonName;

        string statusText = embeddedValid
            ? "Valid Authenticode signature"
            : catalogFound && catalogValid
                ? "Valid catalog signature"
                : catalogFound
                    ? (catalogStatus ?? "Catalog signature could not be verified")
                    : DescribeTrustStatus(status);

        return new InstallerIntegrityResult
        {
            FileExists = true,
            SizeBytes = size,
            Sha256 = hash,
            IsSigned = valid || embeddedSubject is not null || catalogFound,
            SignatureValid = valid,
            IsCatalogSigned = catalogFound && catalogValid,
            SignerSubject = subject,
            SignerCommonName = commonName,
            IsMicrosoftSigned = !string.IsNullOrWhiteSpace(subject) &&
                                subject.Contains("Microsoft", StringComparison.OrdinalIgnoreCase),
            TrustStatus = status,
            StatusText = statusText
        };
    }

    /// <summary>Policy used before an installer is executed: a valid, trusted signature is mandatory.</summary>
    public static bool IsAcceptable(InstallerIntegrityResult result) => result.IsAcceptable;

    private static (string? Subject, string CommonName) ReadEmbeddedSigner(string path)
    {
        try
        {
            X509Certificate certificate = X509Certificate.CreateFromSignedFile(path);
            using var certificate2 = new X509Certificate2(certificate);
            return (certificate2.Subject, certificate2.GetNameInfo(X509NameType.SimpleName, forIssuer: false));
        }
        catch (CryptographicException)
        {
            return (null, string.Empty);
        }
        catch (Exception)
        {
            return (null, string.Empty);
        }
    }

    /// <summary>
    /// Locates a catalog whose hash list contains this exact file and verifies that catalog's own
    /// Authenticode signature. A hash match inside a trusted catalog is the documented way Windows
    /// trusts system binaries that carry no embedded signature.
    /// </summary>
    private static bool TryVerifyCatalog(
        string path,
        out bool valid,
        out string? signerSubject,
        out string signerCommonName,
        out string? statusText)
    {
        valid = false;
        signerSubject = null;
        signerCommonName = string.Empty;
        statusText = null;

        IntPtr catalogAdmin = IntPtr.Zero;

        try
        {
            using FileStream stream = new(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);

            IntPtr fileHandle = stream.SafeFileHandle.DangerousGetHandle();
            bool sha256Context = false;
            catalogAdmin = AcquireCatalogAdmin(ref sha256Context);

            if (catalogAdmin == IntPtr.Zero)
            {
                return false;
            }

            uint hashSize = 64;
            byte[] hash = new byte[64];

            // The legacy hash function always uses SHA-1; matching a SHA-256 catalog requires
            // the context-aware variant, otherwise the hash never matches.
            bool hashed = sha256Context
                ? CryptCATAdminCalcHashFromFileHandle2(catalogAdmin, fileHandle, ref hashSize, hash, 0)
                : CryptCATAdminCalcHashFromFileHandle(fileHandle, ref hashSize, hash, 0);

            if (!hashed || hashSize == 0)
            {
                return false;
            }

            Array.Resize(ref hash, (int)hashSize);

            bool found = false;
            IntPtr previous = IntPtr.Zero;
            IntPtr catalogInfo = CryptCATAdminEnumCatalogFromHash(
                catalogAdmin,
                hash,
                hashSize,
                0,
                ref previous);

            while (catalogInfo != IntPtr.Zero)
            {
                found = true;

                try
                {
                    var info = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>() };

                    if (CryptCATCatalogInfoFromContext(catalogInfo, ref info, 0))
                    {
                        string? catalogPath = info.wszCatalogFile;

                        if (!string.IsNullOrWhiteSpace(catalogPath) && File.Exists(catalogPath) &&
                            WinVerifyFile(catalogPath) == TrustSuccess)
                        {
                            (string? subject, string commonName) = ReadEmbeddedSigner(catalogPath);
                            signerSubject = subject;
                            signerCommonName = commonName;
                            valid = true;
                            return true;
                        }
                    }
                }
                catch
                {
                    // A malformed catalog entry must not block the remaining candidates.
                }
                finally
                {
                    CryptCATAdminReleaseCatalogContext(catalogAdmin, catalogInfo, 0);
                }

                catalogInfo = CryptCATAdminEnumCatalogFromHash(
                    catalogAdmin,
                    hash,
                    hashSize,
                    0,
                    ref previous);
            }

            statusText = found
                ? "A matching catalog was found but its own signature is not trusted"
                : "No matching catalog signature was found";

            return found;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (catalogAdmin != IntPtr.Zero)
            {
                CryptCATAdminReleaseContext(catalogAdmin, 0);
            }
        }
    }

    private static IntPtr AcquireCatalogAdmin(ref bool sha256Context)
    {
        // SHA-256 catalogs first (Windows 8+), then the legacy SHA-1 context.
        IntPtr context = IntPtr.Zero;

        if (CryptCATAdminAcquireContext2(ref context, IntPtr.Zero, "SHA256", IntPtr.Zero, 0))
        {
            sha256Context = true;
            return context;
        }

        context = IntPtr.Zero;
        sha256Context = false;
        return CryptCATAdminAcquireContext(ref context, IntPtr.Zero, 0) ? context : IntPtr.Zero;
    }

    private static int WinVerifyFile(string path)
    {
        IntPtr filePathPointer = IntPtr.Zero;
        IntPtr fileInfoPointer = IntPtr.Zero;
        IntPtr dataPointer = IntPtr.Zero;

        try
        {
            filePathPointer = Marshal.StringToHGlobalUni(path);

            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = filePathPointer,
                hFile = IntPtr.Zero,
                pgKnownSubject = IntPtr.Zero
            };

            fileInfoPointer = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            Marshal.StructureToPtr(fileInfo, fileInfoPointer, fDeleteOld: false);

            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_NONE,
                dwUnionChoice = WTD_CHOICE_FILE,
                pFile = fileInfoPointer,
                dwStateAction = WTD_STATEACTION_VERIFY
            };

            dataPointer = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_DATA>());
            Marshal.StructureToPtr(data, dataPointer, fDeleteOld: false);

            int result = WinVerifyTrust(IntPtr.Zero, WinTrustActionGenericVerifyV2, dataPointer);

            data.dwStateAction = WTD_STATEACTION_CLOSE;
            Marshal.StructureToPtr(data, dataPointer, fDeleteOld: false);
            WinVerifyTrust(IntPtr.Zero, WinTrustActionGenericVerifyV2, dataPointer);

            return result;
        }
        catch
        {
            return unchecked((int)0x80004005);
        }
        finally
        {
            if (dataPointer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(dataPointer);
            }

            if (fileInfoPointer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(fileInfoPointer);
            }

            if (filePathPointer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(filePathPointer);
            }
        }
    }

    private static string DescribeTrustStatus(int status) => status switch
    {
        TrustSuccess => "Valid Authenticode signature",
        TrustNoSignature or TrustSubjectFormUnsigned => "No Authenticode signature",
        TrustBadDigest => "Signature digest mismatch (the file was modified)",
        TrustExplicitDistrust => "The signer is explicitly distrusted on this machine",
        CertExpired => "The signing certificate is expired",
        CertUntrustedRoot => "The signing certificate does not chain to a trusted root",
        CertRevoked => "The signing certificate was revoked",
        _ => "Signature verification failed (0x" + status.ToString("X8") + ")"
    };

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int WinVerifyTrust(
        IntPtr hwnd,
        [MarshalAs(UnmanagedType.LPStruct)] Guid actionId,
        IntPtr data);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminAcquireContext2(
        ref IntPtr phCatAdmin,
        IntPtr pgSubsystem,
        string pwszHashAlgorithm,
        IntPtr pStrongHashPolicy,
        uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminAcquireContext(
        ref IntPtr phCatAdmin,
        IntPtr pgSubsystem,
        uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle(
        IntPtr hFile,
        ref uint pcbHash,
        byte[]? pbHash,
        uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(
        IntPtr hCatAdmin,
        IntPtr hFile,
        ref uint pcbHash,
        byte[]? pbHash,
        uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(
        IntPtr hCatAdmin,
        byte[] pbHash,
        uint cbHash,
        uint dwFlags,
        ref IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATCatalogInfoFromContext(
        IntPtr hCatInfo,
        ref CATALOG_INFO psCatInfo,
        uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseCatalogContext(
        IntPtr hCatAdmin,
        IntPtr hCatInfo,
        uint dwFlags);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;

        public IntPtr pcwszFilePath;

        public IntPtr hFile;

        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;

        public IntPtr pPolicyCallbackData;

        public IntPtr pSIPClientData;

        public uint dwUIChoice;

        public uint fdwRevocationChecks;

        public uint dwUnionChoice;

        public IntPtr pFile;

        public uint dwStateAction;

        public IntPtr hWVTStateData;

        public IntPtr pwszURLReference;

        public uint dwProvFlags;

        public uint dwUIContext;

        public IntPtr pSignatureSettings;
    }

    /// <summary>
    /// <c>CATALOG_INFO</c> from mscat.h: the catalog path is an inline MAX_PATH buffer, not a
    /// pointer. Treating it as a pointer made the first implementation read freed memory.
    /// </summary>
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CATALOG_INFO
    {
        public uint cbStruct;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string wszCatalogFile;
    }
}

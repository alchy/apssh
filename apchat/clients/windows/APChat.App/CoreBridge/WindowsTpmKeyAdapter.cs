using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace APChat.App.CoreBridge;

/// <summary>
/// Hardware-backed ECDSA P-256 device identity key adapter using Windows CNG NCrypt
/// over the Microsoft Platform Crypto Provider (TPM 2.0 KSP) with strict fail-closed policy.
/// Uses SafeNCryptProviderHandle / SafeNCryptKeyHandle and creates a key ONLY on NTE_BAD_KEYSET
/// (never overwrites an existing key on transient TPM errors).
/// Keys are strictly isolated per realm ("apchat" vs "apssh").
/// </summary>
public sealed class WindowsTpmKeyAdapter
{
    private const string PlatformCryptoProvider = "Microsoft Platform Crypto Provider";
    private const string EcdsaP256Algorithm = "ECDSA_P256";
    private const string PublicBlobType = "ECCPUBLICBLOB";
    private const int ErrorSuccess = 0;
    private const int NteBadKeyset = unchecked((int)0x80090016);

    private readonly string _realm;

    public WindowsTpmKeyAdapter(string realm)
    {
        if (realm is not ("apchat" or "apssh"))
        {
            throw new ArgumentException("Realm must be strictly 'apchat' or 'apssh'.", nameof(realm));
        }

        _realm = realm;
    }

    public string KeyContainerName => $"AP.{_realm}.DeviceIdentity.ECDSA_P256";

    /// <summary>
    /// Ensures a hardware ECDSA P-256 key exists inside TPM 2.0 and returns its SHA-256 device_id hex fingerprint.
    /// Fail-closed: throws CryptographicException if TPM 2.0 KSP is unavailable; NEVER falls back to software keys
    /// and NEVER overwrites an existing key on transient TPM errors.
    /// </summary>
    public string EnsureHardwareKeyAndGetFingerprintHex()
    {
        int status = NCryptOpenStorageProvider(out SafeNCryptProviderHandle provider, PlatformCryptoProvider, 0);
        using (provider)
        {
            if (status != ErrorSuccess || provider.IsInvalid)
            {
                throw new CryptographicException(
                    $"Fail-closed: TPM 2.0 Platform Crypto Provider nedostupný (NTSTATUS 0x{status:X8}).");
            }

            status = NCryptOpenKey(provider, out SafeNCryptKeyHandle key, KeyContainerName, 0, 0);
            if (status == NteBadKeyset)
            {
                key.Dispose();
                // Create ONLY when the key does not exist (NTE_BAD_KEYSET), without NCRYPT_OVERWRITE_KEY_FLAG.
                status = NCryptCreatePersistedKey(provider, out key, EcdsaP256Algorithm, KeyContainerName, 0, dwFlags: 0);
                if (status != ErrorSuccess || key.IsInvalid)
                {
                    key.Dispose();
                    throw new CryptographicException(
                        $"Fail-closed: Nepodařilo se vytvořit ECDSA P-256 klíč v TPM 2.0 (NTSTATUS 0x{status:X8}).");
                }

                status = NCryptFinalizeKey(key, 0);
                if (status != ErrorSuccess)
                {
                    key.Dispose();
                    throw new CryptographicException(
                        $"Fail-closed: Nepodařilo se uzamknout ECDSA P-256 klíč v TPM 2.0 (NTSTATUS 0x{status:X8}).");
                }
            }
            else if (status != ErrorSuccess || key.IsInvalid)
            {
                key.Dispose();
                throw new CryptographicException(
                    $"Fail-closed: TPM 2.0 chyba při otevírání existujícího klíče (NTSTATUS 0x{status:X8}); klíč nebyl přepsán.");
            }

            using (key)
            {
                byte[] publicBlob = ExportPublicKeyBlob(key);
                try
                {
                    return ComputeCanonicalDeviceIdFromEccPublicBlob(publicBlob);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(publicBlob);
                }
            }
        }
    }

    /// <summary>
    /// Converts a Windows CNG BCRYPT_ECCKEY_BLOB (8 B header + 64 B X||Y) into a 65 B uncompressed SEC1
    /// public key (0x04 || X(32) || Y(32)) and computes canonical device_id = SHA-256("ap-device/1\0" || sec1_65B),
    /// matching ithaca::ap::secure::deviceIdOf.
    /// </summary>
    public static string ComputeCanonicalDeviceIdFromEccPublicBlob(ReadOnlySpan<byte> bcryptEccPublicBlob)
    {
        const uint BcryptEcdsaPublicP256Magic = 0x31534345; // "ECS1"
        if (bcryptEccPublicBlob.Length != 72)
        {
            throw new CryptographicException(
                $"Fail-closed: Unexpected BCRYPT_ECCKEY_BLOB size ({bcryptEccPublicBlob.Length} B; expected 72 B).");
        }

        uint magic = BinaryPrimitives.ReadUInt32LittleEndian(bcryptEccPublicBlob.Slice(0, 4));
        uint cbKey = BinaryPrimitives.ReadUInt32LittleEndian(bcryptEccPublicBlob.Slice(4, 4));
        if (magic != BcryptEcdsaPublicP256Magic || cbKey != 32)
        {
            throw new CryptographicException(
                $"Fail-closed: Invalid BCRYPT_ECCKEY_BLOB header (magic=0x{magic:X8}, cbKey={cbKey}).");
        }

        byte[] preimage = new byte[12 + 65];
        try
        {
            // "ap-device/1\0" (12 bytes) || 0x04 (1 byte) || X(32) || Y(32)
            Encoding.ASCII.GetBytes("ap-device/1", preimage.AsSpan(0, 11));
            preimage[11] = 0x00;
            preimage[12] = 0x04;
            bcryptEccPublicBlob.Slice(8, 64).CopyTo(preimage.AsSpan(13, 64));

            byte[] digest = SHA256.HashData(preimage);
            return Convert.ToHexString(digest).ToLowerInvariant();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(preimage);
        }
    }

    private static byte[] ExportPublicKeyBlob(SafeNCryptKeyHandle keyHandle)
    {
        int status = NCryptExportKey(keyHandle, IntPtr.Zero, PublicBlobType, IntPtr.Zero, null, 0, out uint needed, 0);
        if (status != ErrorSuccess || needed == 0)
        {
            throw new CryptographicException($"Fail-closed: NCryptExportKey size query failed (0x{status:X8}).");
        }

        byte[] blob = new byte[needed];
        status = NCryptExportKey(keyHandle, IntPtr.Zero, PublicBlobType, IntPtr.Zero, blob, needed, out _, 0);
        if (status != ErrorSuccess)
        {
            CryptographicOperations.ZeroMemory(blob);
            throw new CryptographicException($"Fail-closed: NCryptExportKey failed (0x{status:X8}).");
        }

        return blob;
    }

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int NCryptOpenStorageProvider(
        out SafeNCryptProviderHandle phProvider, string pszProviderName, uint dwFlags);

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int NCryptOpenKey(
        SafeNCryptProviderHandle hProvider, out SafeNCryptKeyHandle phKey, string pszKeyName, uint dwLegacyKeySpec, uint dwFlags);

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int NCryptCreatePersistedKey(
        SafeNCryptProviderHandle hProvider, out SafeNCryptKeyHandle phKey, string pszAlgId, string pszKeyName, uint dwLegacyKeySpec, uint dwFlags);

    [DllImport("ncrypt.dll")]
    private static extern int NCryptFinalizeKey(SafeNCryptKeyHandle hKey, uint dwFlags);

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int NCryptExportKey(
        SafeNCryptKeyHandle hKey, IntPtr hExportKey, string pszBlobType, IntPtr pParameterList,
        byte[]? pbOutput, uint cbOutput, out uint pcbResult, uint dwFlags);
}

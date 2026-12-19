using System.Text.Json.Serialization;

namespace APChat.TotpContract;

/// <summary>
/// Ciste spravovany kontrakt sdileny mezi APChat.App (UI) a APChat.TotpHelper (izolovany AppContainer proces).
/// Neobsahuje ZADNE nativni vazby, takze APChat.App nikdy nelinkuje ani nenacita apchat_totp.dll.
/// </summary>
public interface ITotpEnclavePort : IAsyncDisposable
{
    Task<TotpStatusResponse> GetStatusAsync(CancellationToken cancellationToken = default);
    Task<TotpOperationResult> TouchAsync(CancellationToken cancellationToken = default);
    Task<TotpBackoffStatus> GetBackoffStatusAsync(CancellationToken cancellationToken = default);
    Task<TotpOperationResult> CreatePinAsync(string pin, CancellationToken cancellationToken = default);
    Task<TotpOperationResult> UnlockWithPinAsync(string pin, CancellationToken cancellationToken = default);
    Task<TotpOperationResult> LockAsync(CancellationToken cancellationToken = default);
    Task<TotpEntryMetadata?> AddOtpAuthUriAsync(string otpAuthUri, CancellationToken cancellationToken = default);
    Task<TotpOperationResult> RemoveEntryAsync(string entryIdHex, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<TotpCodeItem>> ListCodesAsync(long? unixTimeSeconds = null, CancellationToken cancellationToken = default);
    Task<byte[]> ExportAptotpAsync(string passphrase, CancellationToken cancellationToken = default);
    Task<TotpImportResult> ImportAptotpAsync(byte[] data, string passphrase, CancellationToken cancellationToken = default);
    Task<TotpMultiQrExportResult> ExportMultiQrAsync(string pin6, CancellationToken cancellationToken = default);
    Task<TotpImportResult> ImportMultiQrAsync(IReadOnlyList<string> frames, string qrKeyHex, string pin6, CancellationToken cancellationToken = default);
    Task<string> GeneratePassphraseAsync(CancellationToken cancellationToken = default);
    Task<string> ExportEntryUriAsync(string entryIdHex, CancellationToken cancellationToken = default);
}

public static class TotpPipeConstants
{
    /// <summary>
    /// Zakladni nazev pipe; za behu doplnen o hash SID aktualniho uzivatele pro izolaci relaci.
    /// </summary>
    public const string PipeNamePrefix = "APChat.TotpEnclave.v2.";
    public const int AutoLockSeconds = 90;
    public const int MaxMessageBytes = 64 * 1024;
}

public sealed record TotpStatusResponse(
    [property: JsonPropertyName("unlocked")] bool IsUnlocked,
    [property: JsonPropertyName("api_version")] uint ApiVersion,
    [property: JsonPropertyName("auto_lock_seconds")] int AutoLockSeconds);

public sealed record TotpBackoffStatus(
    [property: JsonPropertyName("failed_attempts")] int FailedAttempts,
    [property: JsonPropertyName("lockout_until_ms")] long LockoutUntilMs);

public sealed record TotpOperationResult(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("error")] string? Error = null);

public sealed record TotpImportResult(
    [property: JsonPropertyName("added")] int Added,
    [property: JsonPropertyName("skipped_duplicates")] int SkippedDuplicates);

public sealed record TotpMultiQrExportResult(
    [property: JsonPropertyName("transfer_id")] string TransferId,
    [property: JsonPropertyName("qr_key_hex")] string QrKeyHex,
    [property: JsonPropertyName("frames")] IReadOnlyList<string> Frames);

public sealed record TotpEntryMetadata(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("issuer")] string Issuer,
    [property: JsonPropertyName("account")] string Account,
    [property: JsonPropertyName("algorithm")] string Algorithm,
    [property: JsonPropertyName("digits")] int Digits,
    [property: JsonPropertyName("period")] int Period);

public sealed record TotpCodeItem(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("issuer")] string Issuer,
    [property: JsonPropertyName("account")] string Account,
    [property: JsonPropertyName("algorithm")] string Algorithm,
    [property: JsonPropertyName("digits")] int Digits,
    [property: JsonPropertyName("period")] int Period,
    [property: JsonPropertyName("code")] string Code,
    [property: JsonPropertyName("remaining_sec")] int RemainingSeconds);

public sealed record TotpIpcRequest(
    [property: JsonPropertyName("op")] string Operation,
    [property: JsonPropertyName("pin")] string? Pin = null,
    [property: JsonPropertyName("uri")] string? Uri = null,
    [property: JsonPropertyName("entry_id")] string? EntryId = null,
    [property: JsonPropertyName("now_sec")] long? NowSec = null,
    [property: JsonPropertyName("passphrase")] string? Passphrase = null,
    [property: JsonPropertyName("aptotp_b64")] string? AptotpBase64 = null,
    [property: JsonPropertyName("frames")] IReadOnlyList<string>? Frames = null,
    [property: JsonPropertyName("qr_key_hex")] string? QrKeyHex = null);

public sealed record TotpIpcResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("error")] string? Error = null,
    [property: JsonPropertyName("status")] TotpStatusResponse? Status = null,
    [property: JsonPropertyName("backoff")] TotpBackoffStatus? Backoff = null,
    [property: JsonPropertyName("entry")] TotpEntryMetadata? Entry = null,
    [property: JsonPropertyName("codes")] IReadOnlyList<TotpCodeItem>? Codes = null,
    [property: JsonPropertyName("aptotp_b64")] string? AptotpBase64 = null,
    [property: JsonPropertyName("import_result")] TotpImportResult? ImportResult = null,
    [property: JsonPropertyName("multi_qr")] TotpMultiQrExportResult? MultiQr = null,
    [property: JsonPropertyName("passphrase")] string? Passphrase = null,
    [property: JsonPropertyName("uri")] string? Uri = null);

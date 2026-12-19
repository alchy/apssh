using System.Text.Json.Serialization;

namespace APChat.TotpContract;

/// <summary>
/// Pure managed contract shared between APChat.App (UI) and APChat.TotpHelper (isolated AppContainer process).
/// Contains ZERO native bindings so APChat.App never links or loads apchat_totp.dll.
/// </summary>
public interface ITotpEnclavePort : IAsyncDisposable
{
    Task<TotpStatusResponse> GetStatusAsync(CancellationToken cancellationToken = default);
    Task<TotpOperationResult> CreatePinAsync(string pin, CancellationToken cancellationToken = default);
    Task<TotpOperationResult> UnlockWithPinAsync(string pin, CancellationToken cancellationToken = default);
    Task<TotpOperationResult> LockAsync(CancellationToken cancellationToken = default);
    Task<TotpEntryMetadata?> AddOtpAuthUriAsync(string otpAuthUri, CancellationToken cancellationToken = default);
    Task<TotpOperationResult> RemoveEntryAsync(string entryIdHex, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<TotpCodeItem>> ListCodesAsync(long? unixTimeSeconds = null, CancellationToken cancellationToken = default);
}

public static class TotpPipeConstants
{
    /// <summary>
    /// Base pipe name; suffixed with the current user's SID hash at runtime so each user session is isolated.
    /// </summary>
    public const string PipeNamePrefix = "APChat.TotpEnclave.v2.";
    public const int AutoLockSeconds = 90;
    public const int MaxMessageBytes = 64 * 1024;
}

public sealed record TotpStatusResponse(
    [property: JsonPropertyName("unlocked")] bool IsUnlocked,
    [property: JsonPropertyName("api_version")] uint ApiVersion,
    [property: JsonPropertyName("auto_lock_seconds")] int AutoLockSeconds);

public sealed record TotpOperationResult(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("error")] string? Error = null);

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
    [property: JsonPropertyName("now_sec")] long? NowSec = null);

public sealed record TotpIpcResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("error")] string? Error = null,
    [property: JsonPropertyName("status")] TotpStatusResponse? Status = null,
    [property: JsonPropertyName("entry")] TotpEntryMetadata? Entry = null,
    [property: JsonPropertyName("codes")] IReadOnlyList<TotpCodeItem>? Codes = null);

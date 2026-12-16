using System.Collections.Concurrent;
using System.Security.Cryptography;
using IdentityServer.Simulator.Clients;

namespace IdentityServer.Simulator.Authorization;

/// <summary>
/// درخواست ورودی /authorize که هنوز کاربر فرم Login را پر نکرده است.
/// با request_id در hidden field فرم نگه داشته می‌شود.
/// </summary>
public sealed record PendingLoginRequest(
    string RequestId,
    string ClientId,
    string RedirectUri,
    string State,
    string Scope,
    string? CodeChallenge,          // مرحله ۳ پر می‌شود
    string? CodeChallengeMethod,    // مرحله ۳ پر می‌شود
    DateTimeOffset ExpiresAt);

/// <summary>
/// Authorization Code صادرشده. یک‌بارمصرف و کوتاه‌عمر است.
/// </summary>
public sealed record AuthorizationCodeRecord(
    string Code,
    string ClientId,
    string RedirectUri,
    string Sub,
    string Scope,
    string? CodeChallenge,
    string? CodeChallengeMethod,
    DateTimeOffset ExpiresAt);

/// <summary>
/// ذخیره‌ساز درون‌حافظه‌ای IdP.
/// در Production اینجا Redis/DB قرار می‌گیرد تا چند نمونه IdP هم‌زمان کار کنند.
/// </summary>
public sealed class AuthorizationStore
{
    private static readonly TimeSpan PendingLifetime = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan CodeLifetime = TimeSpan.FromSeconds(60);

    private readonly ConcurrentDictionary<string, PendingLoginRequest> _pending = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, AuthorizationCodeRecord> _codes = new(StringComparer.Ordinal);

    public PendingLoginRequest CreatePending(
        SimClient client,
        string redirectUri,
        string state,
        string scope,
        string codeChallenge,
        string codeChallengeMethod)
    {
        var request = new PendingLoginRequest(
            RequestId: NewSecret(16),
            ClientId: client.ClientId,
            RedirectUri: redirectUri,
            State: state,
            Scope: scope,
            CodeChallenge: codeChallenge,
            CodeChallengeMethod: codeChallengeMethod,
            ExpiresAt: DateTimeOffset.UtcNow.Add(PendingLifetime));

        _pending[request.RequestId] = request;
        return request;
    }

    /// <summary>برای فرم Login: مقدار را حذف نمی‌کند تا اگر رمز اشتباه بود، فرم دوباره نمایش داده شود.</summary>
    public PendingLoginRequest? FindPending(string requestId)
    {
        if (!_pending.TryGetValue(requestId, out var request))
            return null;

        if (request.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            _pending.TryRemove(requestId, out _);
            return null;
        }

        return request;
    }

    public void RemovePending(string requestId) => _pending.TryRemove(requestId, out _);

    public string CreateCode(PendingLoginRequest pending, string sub)
    {
        var code = NewSecret(32);

        _codes[code] = new AuthorizationCodeRecord(
            Code: code,
            ClientId: pending.ClientId,
            RedirectUri: pending.RedirectUri,
            Sub: sub,
            Scope: pending.Scope,
            CodeChallenge: pending.CodeChallenge,
            CodeChallengeMethod: pending.CodeChallengeMethod,
            ExpiresAt: DateTimeOffset.UtcNow.Add(CodeLifetime));

        return code;
    }

    /// <summary>
    /// Code را برمی‌دارد (حذف می‌کند) تا استفاده دوم ممکن نباشد — Replay Protection.
    /// </summary>
    public AuthorizationCodeRecord? TakeCode(string code)
    {
        if (!_codes.TryRemove(code, out var record))
            return null;

        return record.ExpiresAt > DateTimeOffset.UtcNow ? record : null;
    }

    public object PendingSnapshot() => _pending.Values
        .OrderBy(x => x.ExpiresAt)
        .Select(x => new { x.RequestId, x.ClientId, x.RedirectUri, x.State, x.Scope, x.ExpiresAt })
        .ToArray();

    public object CodeSnapshot() => _codes.Values
        .OrderBy(x => x.ExpiresAt)
        .Select(x => new
        {
            CodePreview = x.Code[..8] + "...",
            x.ClientId,
            x.Sub,
            CodeChallengePreview = x.CodeChallenge is null ? null : x.CodeChallenge[..12] + "...",
            x.CodeChallengeMethod,
            x.ExpiresAt
        })
        .ToArray();

    private static string NewSecret(int byteCount) => Base64Url.Encode(RandomNumberGenerator.GetBytes(byteCount));
}

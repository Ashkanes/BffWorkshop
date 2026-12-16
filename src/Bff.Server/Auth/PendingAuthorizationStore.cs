using System.Text.Json;
using Microsoft.Extensions.Caching.Distributed;

namespace Bff.Server.Auth;

/// <summary>
/// درخواست Login در جریان (بین /login و /signin-oidc).
/// فقط سمت سرور نگه داشته می‌شود؛ مرورگر تنها state و code_challenge را می‌بیند.
/// توجه: CodeVerifier راز است و هرگز نباید در URL یا پاسخ HTML برگردد.
/// </summary>
public sealed record PendingAuthorization(
    string State,
    string RedirectUri,
    string CodeVerifier,
    string CodeChallenge,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt);

/// <summary>
/// نگهداری موقت درخواست‌های Login در IDistributedCache.
/// در مرحله ۵ کافی است AddDistributedMemoryCache() با Redis عوض شود.
/// </summary>
public sealed class PendingAuthorizationStore(IDistributedCache cache)
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    public async Task<PendingAuthorization> CreateAsync(
        string state,
        string redirectUri,
        string codeVerifier,
        string codeChallenge,
        CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var pending = new PendingAuthorization(
            state, redirectUri, codeVerifier, codeChallenge, now, now.Add(Lifetime));

        await cache.SetStringAsync(
            Key(state),
            JsonSerializer.Serialize(pending),
            new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = Lifetime },
            ct);

        return pending;
    }

    /// <summary>
    /// مقدار را می‌خواند و بلافاصله حذف می‌کند (state یک‌بارمصرف است).
    /// </summary>
    public async Task<PendingAuthorization?> TakeAsync(string state, CancellationToken ct)
    {
        var key = Key(state);
        var json = await cache.GetStringAsync(key, ct);
        if (json is null)
            return null;

        await cache.RemoveAsync(key, ct);
        return JsonSerializer.Deserialize<PendingAuthorization>(json);
    }

    private static string Key(string state) => $"bff:pending:{state}";
}

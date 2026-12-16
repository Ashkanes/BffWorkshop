using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Options;

namespace Bff.Server.Session;

/// <summary>
/// مدیریت Session در IDistributedCache.
/// در Production همین کلاس با Redis کار می‌کند؛ فقط AddDistributedMemoryCache عوض می‌شود.
/// </summary>
public sealed class SessionStore(IDistributedCache cache, IOptions<BffSessionOptions> options)
{
    private TimeSpan IdleTimeout => options.Value.IdleTimeout;
    private TimeSpan AbsoluteTimeout => options.Value.AbsoluteTimeout;

    /// <summary>
    /// ساخت Session جدید با SessionId تازه.
    /// اگر previousSessionId داده شود (کوکی قبلی مرورگر)، آن Session حذف می‌شود
    /// تا Session Fixation ممکن نباشد: بعد از Login همیشه شناسه‌ی جدید صادر می‌شود.
    /// </summary>
    public async Task<SessionData> CreateAsync(
        string userId,
        string accessToken,
        string refreshToken,
        DateTimeOffset tokenExpiresAt,
        string? previousSessionId,
        CancellationToken ct)
    {
        if (!string.IsNullOrEmpty(previousSessionId))
            await DeleteAsync(previousSessionId, ct);

        var now = DateTimeOffset.UtcNow;

        var session = new SessionData
        {
            SessionId = Base64Url.Encode(RandomNumberGenerator.GetBytes(32)),
            UserId = userId,
            AccessToken = accessToken,
            RefreshToken = refreshToken,
            TokenExpiresAt = tokenExpiresAt,
            CreatedAt = now,
            LastActivityAt = now,
            AbsoluteExpiresAt = now.Add(AbsoluteTimeout)
        };

        await SaveAsync(session, ct);
        return session;
    }

    /// <summary>
    /// خواندن Session + اعتبارسنجی انقضا + به‌روزرسانی LastActivityAt (Sliding Expiration).
    /// اگر Session نبود، منقضی شده بود یا Idle timeout گذشته بود، null برمی‌گرداند و آن را حذف می‌کند.
    /// </summary>
    public async Task<SessionData?> GetValidAsync(string sessionId, CancellationToken ct)
    {
        var session = await ReadAsync(sessionId, ct);
        if (session is null)
            return null;

        var now = DateTimeOffset.UtcNow;

        if (now >= session.AbsoluteExpiresAt)
        {
            await DeleteAsync(sessionId, ct);
            return null;
        }

        if (now - session.LastActivityAt > IdleTimeout)
        {
            await DeleteAsync(sessionId, ct);
            return null;
        }

        // کاربر فعال است → LastActivityAt را جلو می‌بریم و TTL کش را با زمان باقی‌مانده‌ی Absolute هم‌تراز می‌کنیم
        session.LastActivityAt = now;
        await SaveAsync(session, ct);

        return session;
    }

    /// <summary>برای مرحله ۸: بعد از Refresh، توکن‌ها را در همان Session به‌روز می‌کند.</summary>
    public Task UpdateAsync(SessionData session, CancellationToken ct) => SaveAsync(session, ct);

    /// <summary>
    /// خواندن Session بدون بررسی انقضا و بدون به‌روزرسانی LastActivityAt.
    /// برای Login مجدد استفاده می‌شود تا Refresh Token Session قبلی در IdP باطل شود.
    /// </summary>
    public Task<SessionData?> FindAsync(string sessionId, CancellationToken ct) => ReadAsync(sessionId, ct);

    public Task DeleteAsync(string sessionId, CancellationToken ct) =>
        cache.RemoveAsync(Key(sessionId), ct);

    private async Task SaveAsync(SessionData session, CancellationToken ct)
    {
        var remaining = session.AbsoluteExpiresAt - DateTimeOffset.UtcNow;
        if (remaining <= TimeSpan.Zero)
            return;

        await cache.SetStringAsync(
            Key(session.SessionId),
            JsonSerializer.Serialize(session),
            new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = remaining },
            ct);
    }

    private async Task<SessionData?> ReadAsync(string sessionId, CancellationToken ct)
    {
        var json = await cache.GetStringAsync(Key(sessionId), ct);
        return json is null ? null : JsonSerializer.Deserialize<SessionData>(json);
    }

    private static string Key(string sessionId) => $"bff:session:{sessionId}";
}

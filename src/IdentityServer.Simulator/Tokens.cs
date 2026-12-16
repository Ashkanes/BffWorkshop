using System.Security.Cryptography;
using System.Text.Json.Serialization;

namespace IdentityServer.Simulator.Tokens;

/// <summary>
/// پاسخ Token Endpoint — نام فیلدها طبق RFC 6749 استاندارد است (snake_case).
/// </summary>
public sealed record TokenResponse(
    [property: JsonPropertyName("access_token")] string AccessToken,
    [property: JsonPropertyName("token_type")] string TokenType,
    [property: JsonPropertyName("expires_in")] int ExpiresIn,
    [property: JsonPropertyName("refresh_token")] string RefreshToken,
    [property: JsonPropertyName("scope")] string Scope);

/// <summary>
/// رکورد داخلی IdP برای هر توکن صادرشده.
/// AccessToken یک JWT امضاشده است؛ RefreshToken یک رشته‌ی تصادفی opaque و یک‌بارمصرف (Rotation).
/// همه‌ی توکن‌های حاصل از یک Login در یک Family هستند تا در صورت Reuse Detection کل Family باطل شود.
/// </summary>
public sealed class TokenRecord
{
    public required string AccessToken { get; init; }
    public required string RefreshToken { get; init; }
    public required string Sub { get; init; }
    public required string Scope { get; init; }
    public required string ClientId { get; init; }
    public required int TokenVersion { get; init; }
    public required string FamilyId { get; init; }
    public DateTimeOffset IssuedAt { get; init; }
    public DateTimeOffset AccessTokenExpiresAt { get; init; }
    public DateTimeOffset RefreshTokenExpiresAt { get; init; }
}

public sealed record TokenRefreshResult(TokenResponse? Response, string? Error, string? Description, string? Sub)
{
    public bool Success => Response is not null;

    public static TokenRefreshResult Fail(string error, string description, string? sub = null) =>
        new(null, error, description, sub);
}

public sealed class TokenStore
{
    public static readonly TimeSpan RefreshTokenLifetime = TimeSpan.FromMinutes(30);

    private readonly object _gate = new();

    private readonly Dictionary<string, TokenRecord> _byAccessToken = new(StringComparer.Ordinal);
    private readonly Dictionary<string, TokenRecord> _byRefreshToken = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<TokenRecord>> _byFamily = new(StringComparer.Ordinal);

    // Refresh Tokenهایی که یک بار مصرف شده‌اند (چرخش یا Logout) → FamilyId (برای Reuse Detection)
    private readonly Dictionary<string, string> _usedRefreshTokens = new(StringComparer.Ordinal);

    /// <summary>صدور اولیه (بعد از تبادل Authorization Code): یک Family جدید می‌سازد.</summary>
    public TokenResponse Issue(
        string sub,
        string scope,
        string clientId,
        int tokenVersion,
        string accessToken,
        TimeSpan accessTokenLifetime)
    {
        lock (_gate)
        {
            var now = DateTimeOffset.UtcNow;
            var record = NewRecord(
                sub, scope, clientId, tokenVersion, accessToken, accessTokenLifetime,
                familyId: "fam_" + NewSecret(16),
                refreshExpiresAt: now.Add(RefreshTokenLifetime));

            Store(record);
            return ToResponse(record, accessTokenLifetime);
        }
    }

    /// <summary>
    /// مبادله‌ی Refresh Token با توکن‌های جدید (Rotation):
    ///  ۱) Refresh Token یک‌بارمصرف است؛ همین حالا از _byRefreshToken حذف و در _usedRefreshTokens ثبت می‌شود.
    ///  ۲) اگر دوباره ارائه شود (Reuse Detection): کل Family باطل می‌شود تا توکن دزدیده‌شده هم بی‌اثر شود.
    ///  ۳) انقضا، client_id و TokenVersion فعلی کاربر بررسی می‌شود.
    ///  ۴) Access Token جدید توسط callback ساخته می‌شود و Refresh Token جدید در همان Family صادر می‌شود.
    /// </summary>
    public TokenRefreshResult Rotate(
        string refreshToken,
        string clientId,
        Func<string, int?> getCurrentTokenVersion,
        Func<TokenRecord, int, string> createAccessToken,
        TimeSpan accessTokenLifetime)
    {
        lock (_gate)
        {
            if (!_byRefreshToken.TryGetValue(refreshToken, out var record))
            {
                if (_usedRefreshTokens.TryGetValue(refreshToken, out var usedFamilyId))
                {
                    var revoked = RevokeFamily(usedFamilyId);
                    return TokenRefreshResult.Fail(
                        "invalid_grant",
                        $"Refresh Token قبلاً استفاده شده است (Reuse Detection)؛ کل Family ({revoked} توکن فعال) باطل شد.");
                }

                return TokenRefreshResult.Fail("invalid_grant", "Refresh Token نامعتبر است.");
            }

            // یک‌بارمصرف: قبل از هر بررسی دیگری مصرف می‌شود تا حتی در صورت خطا قابل استفاده‌ی مجدد نباشد
            _byRefreshToken.Remove(refreshToken);
            _usedRefreshTokens[refreshToken] = record.FamilyId;

            var now = DateTimeOffset.UtcNow;

            if (record.RefreshTokenExpiresAt <= now)
                return TokenRefreshResult.Fail("invalid_grant", "Refresh Token منقضی شده است.", record.Sub);

            if (!string.Equals(record.ClientId, clientId, StringComparison.Ordinal))
                return TokenRefreshResult.Fail("invalid_grant", "این Refresh Token برای این client صادر نشده است.", record.Sub);

            var currentVersion = getCurrentTokenVersion(record.Sub);
            if (currentVersion is null)
                return TokenRefreshResult.Fail("invalid_grant", "کاربر مربوط به این Refresh Token یافت نشد.", record.Sub);

            if (record.TokenVersion != currentVersion.Value)
                return TokenRefreshResult.Fail(
                    "invalid_grant",
                    "نسخه‌ی توکن کاربر تغییر کرده است (token_version)؛ ورود مجدد لازم است.",
                    record.Sub);

            var newAccessToken = createAccessToken(record, currentVersion.Value);
            var newRecord = NewRecord(
                record.Sub, record.Scope, record.ClientId, currentVersion.Value, newAccessToken, accessTokenLifetime,
                familyId: record.FamilyId,
                refreshExpiresAt: now.Add(RefreshTokenLifetime));

            Store(newRecord);
            return new TokenRefreshResult(ToResponse(newRecord, accessTokenLifetime), null, null, newRecord.Sub);
        }
    }

    /// <summary>
    /// ابطال Refresh Token در Logout (RFC 7009). فقط اگر متعلق به همین client باشد.
    /// true یعنی توکن پیدا و باطل شد. استفاده‌ی بعدی از این توکن = Reuse Detection.
    /// </summary>
    public bool RevokeRefreshToken(string refreshToken, string clientId)
    {
        lock (_gate)
        {
            if (!_byRefreshToken.TryGetValue(refreshToken, out var record))
                return false;

            if (!string.Equals(record.ClientId, clientId, StringComparison.Ordinal))
                return false;

            _byRefreshToken.Remove(refreshToken);
            _usedRefreshTokens[refreshToken] = record.FamilyId;
            return true;
        }
    }

    public TokenRecord? FindByAccessToken(string accessToken)
    {
        lock (_gate)
            return _byAccessToken.GetValueOrDefault(accessToken);
    }

    public TokenRecord? FindByRefreshToken(string refreshToken)
    {
        lock (_gate)
            return _byRefreshToken.GetValueOrDefault(refreshToken);
    }

    public object Snapshot()
    {
        lock (_gate)
        {
            return _byAccessToken.Values
                .OrderByDescending(t => t.IssuedAt)
                .Select(t => new
                {
                    accessTokenPreview = t.AccessToken[..24] + "...",
                    refreshTokenPreview = t.RefreshToken[..12] + "...",
                    refreshActive = _byRefreshToken.ContainsKey(t.RefreshToken),
                    familyPreview = t.FamilyId[..Math.Min(12, t.FamilyId.Length)] + "...",
                    t.Sub,
                    t.Scope,
                    t.TokenVersion,
                    t.AccessTokenExpiresAt,
                    t.RefreshTokenExpiresAt
                })
                .ToArray();
        }
    }

    private static TokenRecord NewRecord(
        string sub,
        string scope,
        string clientId,
        int tokenVersion,
        string accessToken,
        TimeSpan accessTokenLifetime,
        string familyId,
        DateTimeOffset refreshExpiresAt)
    {
        var now = DateTimeOffset.UtcNow;

        return new TokenRecord
        {
            AccessToken = accessToken,
            RefreshToken = "rt_" + NewSecret(32),
            Sub = sub,
            Scope = scope,
            ClientId = clientId,
            TokenVersion = tokenVersion,
            FamilyId = familyId,
            IssuedAt = now,
            AccessTokenExpiresAt = now.Add(accessTokenLifetime),
            RefreshTokenExpiresAt = refreshExpiresAt
        };
    }

    private void Store(TokenRecord record)
    {
        _byAccessToken[record.AccessToken] = record;
        _byRefreshToken[record.RefreshToken] = record;

        if (!_byFamily.TryGetValue(record.FamilyId, out var list))
            _byFamily[record.FamilyId] = list = [];

        list.Add(record);
    }

    private int RevokeFamily(string familyId)
    {
        if (!_byFamily.TryGetValue(familyId, out var list))
            return 0;

        var revoked = 0;
        foreach (var record in list)
        {
            _byAccessToken.Remove(record.AccessToken);
            if (_byRefreshToken.Remove(record.RefreshToken))
                revoked++;
        }

        _byFamily.Remove(familyId);
        return revoked;
    }

    private static TokenResponse ToResponse(TokenRecord record, TimeSpan accessTokenLifetime) =>
        new(
            AccessToken: record.AccessToken,
            TokenType: "Bearer",
            ExpiresIn: (int)accessTokenLifetime.TotalSeconds,
            RefreshToken: record.RefreshToken,
            Scope: record.Scope);

    private static string NewSecret(int byteCount) => Base64Url.Encode(RandomNumberGenerator.GetBytes(byteCount));
}

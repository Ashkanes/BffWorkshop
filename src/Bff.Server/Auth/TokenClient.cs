using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.Json.Serialization;
using Bff.Server.Options;
using Microsoft.Extensions.Options;

namespace Bff.Server.Auth;

/// <summary>
/// پاسخ Token Endpoint IdP (فیلدها طبق RFC 6749).
/// </summary>
public sealed record TokenResponse(
    [property: JsonPropertyName("access_token")] string AccessToken,
    [property: JsonPropertyName("token_type")] string TokenType,
    [property: JsonPropertyName("expires_in")] int ExpiresIn,
    [property: JsonPropertyName("refresh_token")] string RefreshToken,
    [property: JsonPropertyName("scope")] string Scope);

public sealed record UserInfo(
    [property: JsonPropertyName("sub")] string Sub,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("scope")] string Scope);

public sealed class TokenExchangeException(string error, string description, int statusCode)
    : Exception($"Token endpoint returned {statusCode}: {error} ({description})")
{
    public string Error { get; } = error;
    public string ErrorDescription { get; } = description;
    public int StatusCode { get; } = statusCode;
}

/// <summary>
/// تنها جایی که BFF با IdP به‌صورت سرور-به-سرور (Back-channel) حرف می‌زند.
/// HttpClient با BaseAddress = Authority از DI تزریق می‌شود.
/// </summary>
public sealed class TokenClient(HttpClient http, IOptions<IdentityProviderOptions> options, ILogger<TokenClient> logger)
{
    /// <summary>تبادل Authorization Code + PKCE با توکن‌ها (مرحله ۴).</summary>
    public Task<TokenResponse> ExchangeCodeAsync(string code, string codeVerifier, CancellationToken ct)
    {
        var idp = options.Value;

        // همان پارامترهایی که RFC 6749 §4.1.3 و RFC 7636 تعریف کرده‌اند
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = idp.RedirectUri,
            ["client_id"] = idp.ClientId,
            ["code_verifier"] = codeVerifier
        };

        return PostTokenFormAsync(form,
            $"grant_type=authorization_code, code={Preview(code)}, verifier=hidden", ct);
    }

    /// <summary>
    /// مرحله ۸: تبادل Refresh Token با Access/Refresh جدید (Rotation).
    /// Refresh Token قدیمی در IdP یک‌بارمصرف است و باطل می‌شود.
    /// </summary>
    public Task<TokenResponse> RefreshAsync(string refreshToken, CancellationToken ct)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken,
            ["client_id"] = options.Value.ClientId
        };

        return PostTokenFormAsync(form,
            $"grant_type=refresh_token, refresh_token={Preview(refreshToken)}", ct);
    }

    /// <summary>مرحله ۸: ابطال Refresh Token در IdP هنگام Logout (RFC 7009).</summary>
    public async Task RevokeRefreshTokenAsync(string refreshToken, CancellationToken ct)
    {
        var idp = options.Value;

        var form = new Dictionary<string, string>
        {
            ["token"] = refreshToken,
            ["token_type_hint"] = "refresh_token",
            ["client_id"] = idp.ClientId
        };

        logger.LogInformation("[BFF] POST {Authority}/revoke (token={TokenPreview}, token_type_hint=refresh_token)",
            idp.Authority, Preview(refreshToken));

        using var response = await http.PostAsync("/revoke", new FormUrlEncodedContent(form), ct);

        if (!response.IsSuccessStatusCode)
            logger.LogWarning("[BFF] /revoke returned HTTP {Status}", (int)response.StatusCode);
    }

    /// <summary>
    /// دریافت اطلاعات کاربر از /userinfo با همان Access Token (Bearer).
    /// BFF برای پر کردن SessionData.UserId به sub نیاز دارد.
    /// </summary>
    public async Task<UserInfo> GetUserInfoAsync(string accessToken, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/userinfo");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

        logger.LogInformation("[BFF] GET {Authority}/userinfo (Bearer access_token)", options.Value.Authority);

        using var response = await http.SendAsync(request, ct);
        var body = await response.Content.ReadAsStringAsync(ct);

        if (!response.IsSuccessStatusCode)
            throw new TokenExchangeException("userinfo_failed", body, (int)response.StatusCode);

        var userInfo = JsonSerializer.Deserialize<UserInfo>(body)
            ?? throw new InvalidOperationException("UserInfo endpoint returned an empty body.");

        logger.LogInformation("[BFF] /userinfo -> sub={Sub} name={Name}", userInfo.Sub, userInfo.Name);
        return userInfo;
    }

    private async Task<TokenResponse> PostTokenFormAsync(Dictionary<string, string> form, string description, CancellationToken ct)
    {
        var idp = options.Value;

        logger.LogInformation("[BFF] POST {Authority}/token ({Description})", idp.Authority, description);

        using var response = await http.PostAsync("/token", new FormUrlEncodedContent(form), ct);
        var body = await response.Content.ReadAsStringAsync(ct);

        if (!response.IsSuccessStatusCode)
        {
            // IdP خطا را به شکل {"error":"...","error_description":"..."} برمی‌گرداند
            var error = "token_exchange_failed";
            var errorDescription = "";

            try
            {
                using var doc = JsonDocument.Parse(body);
                error = doc.RootElement.GetProperty("error").GetString() ?? error;
                errorDescription = doc.RootElement.TryGetProperty("error_description", out var d)
                    ? d.GetString() ?? ""
                    : "";
            }
            catch (JsonException)
            {
                errorDescription = body;
            }

            logger.LogWarning(
                "[BFF] Token endpoint error: status={Status} error={Error} description={Description}",
                (int)response.StatusCode, error, errorDescription);

            throw new TokenExchangeException(error, errorDescription, (int)response.StatusCode);
        }

        var token = JsonSerializer.Deserialize<TokenResponse>(body)
            ?? throw new InvalidOperationException("Token endpoint returned an empty body.");

        // فقط پیش‌نمایش لاگ می‌شود؛ توکن کامل هرگز لاگ نمی‌شود.
        logger.LogInformation(
            "[BFF] Tokens received: access={AccessPreview}... ({AccessLength} chars), refresh={RefreshPreview}... ({RefreshLength} chars), expiresIn={ExpiresIn}s, scope={Scope}",
            token.AccessToken[..Math.Min(12, token.AccessToken.Length)], token.AccessToken.Length,
            token.RefreshToken[..Math.Min(12, token.RefreshToken.Length)], token.RefreshToken.Length,
            token.ExpiresIn, token.Scope);

        return token;
    }

    private static string Preview(string value) =>
        string.IsNullOrEmpty(value) ? "(empty)" : value.Length > 8 ? value[..8] + "..." : value;
}

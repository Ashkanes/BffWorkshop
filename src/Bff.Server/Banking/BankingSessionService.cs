using Bff.Server.Auth;
using Bff.Server.Session;
using Microsoft.Extensions.Options;

namespace Bff.Server.Banking;

public sealed class SessionExpiredException(string error, string description)
    : Exception($"Session expired: {error} ({description})")
{
    public string Error { get; } = error;
    public string ErrorDescription { get; } = description;
}

public sealed class TokenRefreshUnavailableException(Exception inner)
    : Exception("IdP token endpoint is unreachable", inner);

/// <summary>
/// اجرای درخواست‌های Banking.Api با Access Token داخل Session (مرحله ۸).
/// اگر Banking.Api پاسخ 401 invalid_token بدهد (یعنی JWT منقضی شده):
///   ۱) Refresh Token را در Back-channel با IdP مبادله می‌کند (Rotation).
///   ۲) Access/Refresh جدید و TokenExpiresAt را در همان Session (همان SessionId) ذخیره می‌کند.
///   ۳) درخواست به Banking.Api را فقط یک بار با Access Token جدید تکرار می‌کند.
/// اگر Refresh شکست بخورد (invalid_grant)، Session حذف و کوکی پاک می‌شود تا کاربر دوباره Login کند.
/// </summary>
public sealed class BankingSessionService(
    BankingClient banking,
    TokenClient tokenClient,
    SessionStore sessionStore,
    IOptions<BffSessionOptions> sessionOptions,
    ILogger<BankingSessionService> logger)
{
    public Task<AccountResponse> GetAccountAsync(HttpContext ctx, SessionData session, CancellationToken ct) =>
        ExecuteAsync(ctx, session, s => banking.GetAccountAsync(s.AccessToken, ct), ct);

    public Task<TransferResult> TransferAsync(HttpContext ctx, SessionData session, string toAccountNumber, decimal amount, CancellationToken ct) =>
        ExecuteAsync(ctx, session, s => banking.TransferAsync(s.AccessToken, toAccountNumber, amount, ct), ct);

    private async Task<T> ExecuteAsync<T>(HttpContext ctx, SessionData session, Func<SessionData, Task<T>> call, CancellationToken ct)
    {
        try
        {
            return await call(session);
        }
        catch (BankingApiException ex) when (ex.StatusCode == StatusCodes.Status401Unauthorized && ex.Error == "invalid_token")
        {
            logger.LogInformation(
                "[BFF] Access Token rejected by Banking.Api (expired). Trying refresh_token for user={UserId}...",
                session.UserId);

            TokenResponse refreshed;
            try
            {
                refreshed = await tokenClient.RefreshAsync(session.RefreshToken, ct);
            }
            catch (TokenExchangeException refreshEx)
            {
                // Refresh Token باطل/منقضی/استفاده‌شده یا token_version عوض شده → Session دیگر قابل نجات نیست
                logger.LogWarning(
                    "[BFF] Refresh failed: {Error} ({Description}). Session deleted; user must re-login.",
                    refreshEx.Error, refreshEx.ErrorDescription);

                await sessionStore.DeleteAsync(session.SessionId, ct);
                ctx.DeleteSessionCookie(sessionOptions.Value.CookieName);
                throw new SessionExpiredException(refreshEx.Error, refreshEx.ErrorDescription);
            }
            catch (HttpRequestException httpEx)
            {
                logger.LogError(httpEx, "[BFF] Could not reach IdP token endpoint during refresh");
                throw new TokenRefreshUnavailableException(httpEx);
            }

            var oldRefreshPreview = session.RefreshToken[..Math.Min(8, session.RefreshToken.Length)];

            // همان SessionId می‌ماند؛ فقط توکن‌ها و زمان انقضا عوض می‌شوند
            session.AccessToken = refreshed.AccessToken;
            session.RefreshToken = refreshed.RefreshToken;
            session.TokenExpiresAt = DateTimeOffset.UtcNow.AddSeconds(refreshed.ExpiresIn);
            await sessionStore.UpdateAsync(session, ct);

            logger.LogInformation(
                "[BFF] Session refreshed for user={UserId} session={SessionPreview}...: access={AccessPreview}..., refresh rotated ({OldRefresh}... -> {NewRefresh}...), tokenExpiresAt={TokenExpiresAt:o}",
                session.UserId, session.SessionId[..8],
                session.AccessToken[..12], oldRefreshPreview, session.RefreshToken[..8], session.TokenExpiresAt);

            // تکرار همان درخواست، فقط یک بار، با Access Token جدید
            return await call(session);
        }
    }
}

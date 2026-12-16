using Microsoft.Extensions.Options;

namespace Bff.Server.Session;

/// <summary>
/// در هر درخواست: کوکی Session را می‌خواند، Session را از کش می‌خواند و اعتبارش را بررسی می‌کند.
/// نتیجه در HttpContext.Items قرار می‌گیرد تا Endpointها با GetBffSession() به آن دسترسی داشته باشند.
/// این Middleware درخواست را بلاک نمی‌کند؛ Endpointهای محافظت‌شده خودشان 401 برمی‌گردانند.
/// </summary>
public sealed class BffSessionMiddleware(RequestDelegate next)
{
    internal const string ItemKey = "Bff.Server.Session";

    public async Task InvokeAsync(
        HttpContext ctx,
        SessionStore store,
        IOptions<BffSessionOptions> options,
        ILogger<BffSessionMiddleware> logger)
    {
        var cookieName = options.Value.CookieName;

        if (ctx.Request.Cookies.TryGetValue(cookieName, out var sessionId) && !string.IsNullOrEmpty(sessionId))
        {
            var session = await store.GetValidAsync(sessionId, ctx.RequestAborted);

            if (session is not null)
            {
                ctx.Items[ItemKey] = session;
                logger.LogDebug("[BFF] Session valid: user={UserId} session={Preview}...",
                    session.UserId, sessionId[..Math.Min(8, sessionId.Length)]);
            }
            else
            {
                // Session ناشناخته/منقضی → کوکی را از مرورگر پاک کن
                logger.LogInformation("[BFF] Session rejected (unknown, idle-expired or absolute-expired). Cookie cleared.");
                ctx.DeleteSessionCookie(cookieName);
            }
        }

        await next(ctx);
    }
}

public static class SessionHttpExtensions
{
    private const SameSiteMode CookieSameSite = SameSiteMode.Lax;

    /// <summary>Session معتبرِ درخواست جاری؛ یا null اگر کاربر وارد نشده باشد.</summary>
    public static SessionData? GetBffSession(this HttpContext ctx) =>
        ctx.Items.TryGetValue(BffSessionMiddleware.ItemKey, out var value) ? value as SessionData : null;

    /// <summary>
    /// Cookie فقط SessionId را حمل می‌کند (نه توکن).
    /// HttpOnly → JavaScript نمی‌تواند بخواند (ضد XSS).
    /// Secure → فقط روی HTTPS فرستاده می‌شود.
    /// SameSite=Lax → در درخواست‌های Cross-site POST (CSRF) فرستاده نمی‌شود،
    ///   ولی روی Redirect سطح‌بالا از IdP به BFF (GET) فرستاده می‌شود.
    /// Expires ندارد → Session Cookie است و با بستن مرورگر پاک می‌شود؛
    ///   انقضای واقعی را سمت سرور (AbsoluteExpiresAt) کنترل می‌کنیم.
    /// </summary>
    public static void AppendSessionCookie(this HttpContext ctx, string cookieName, SessionData session)
    {
        ctx.Response.Cookies.Append(cookieName, session.SessionId, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = CookieSameSite,
            Path = "/"
        });
    }

    public static void DeleteSessionCookie(this HttpContext ctx, string cookieName)
    {
        ctx.Response.Cookies.Delete(cookieName, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = CookieSameSite,
            Path = "/"
        });
    }
}

using System.Security.Cryptography;
using System.Text.Json;
using Bff.Server;
using Bff.Server.Auth;
using Bff.Server.Banking;
using Bff.Server.Options;
using Bff.Server.Security;
using Bff.Server.Session;
using Microsoft.Extensions.Options;

var builder = WebApplication.CreateBuilder(args);

// تنظیمات از appsettings.json
builder.Services.Configure<IdentityProviderOptions>(builder.Configuration.GetSection("IdentityProvider"));
builder.Services.Configure<BffSessionOptions>(builder.Configuration.GetSection("Session"));
builder.Services.Configure<BankingApiOptions>(builder.Configuration.GetSection("BankingApi"));
builder.Services.Configure<CsrfOptions>(builder.Configuration.GetSection("Csrf"));

// کش توزیع‌شده درون‌حافظه‌ای؛ برای Redis فقط همین یک خط عوض می‌شود.
builder.Services.AddDistributedMemoryCache();
builder.Services.AddSingleton<PendingAuthorizationStore>();
builder.Services.AddSingleton<SessionStore>();

// HttpClient مخصوص TokenClient با BaseAddress = Authority (درخواست سرور-به-سرور)
builder.Services.AddHttpClient<TokenClient>((sp, http) =>
{
    var idp = sp.GetRequiredService<IOptions<IdentityProviderOptions>>().Value;
    http.BaseAddress = new Uri(idp.Authority);
    http.Timeout = TimeSpan.FromSeconds(10);
});

// HttpClient مخصوص Banking.Api (درخواست BFF → API با Bearer Token)
builder.Services.AddHttpClient<BankingClient>((sp, http) =>
{
    var api = sp.GetRequiredService<IOptions<BankingApiOptions>>().Value;
    http.BaseAddress = new Uri(api.BaseUrl);
    http.Timeout = TimeSpan.FromSeconds(10);
});

// مرحله ۸: لایه‌ی اجرای درخواست بانک + Refresh خودکار توکن
builder.Services.AddTransient<BankingSessionService>();

var app = builder.Build();

app.UseDefaultFiles();
app.UseStaticFiles();

// بعد از فایل‌های استاتیک: درخواست‌های CSS/JS/HTML وارد Session lookup نمی‌شوند
app.UseMiddleware<BffSessionMiddleware>();

app.MapGet("/api/health", () => Results.Ok(new
{
    service = "Bff.Server",
    status = "up",
    time = DateTimeOffset.UtcNow
}));

// ─────────────────────────────────────────────────────────────
// ۱) شروع Login: ساخت state + PKCE و Redirect به IdP
// ─────────────────────────────────────────────────────────────
app.MapGet("/login", async (
    IOptions<IdentityProviderOptions> options,
    PendingAuthorizationStore pendingStore,
    CancellationToken ct) =>
{
    var idp = options.Value;

    // state = ۳۲ بایت تصادفی امن
    var state = Base64Url.Encode(RandomNumberGenerator.GetBytes(32));

    // PKCE: verifier راز است و فقط سمت سرور می‌ماند؛ challenge به IdP می‌رود
    var codeVerifier = Pkce.CreateCodeVerifier();
    var codeChallenge = Pkce.ComputeChallengeS256(codeVerifier);

    // فقط سمت سرور نگه داشته می‌شود؛ مرورگر نسخه‌ی state را در URL می‌برد
    var pending = await pendingStore.CreateAsync(state, idp.RedirectUri, codeVerifier, codeChallenge, ct);
    app.Logger.LogInformation(
        "[BFF] /login -> state={State} code_challenge={Challenge} (S256), expiresAt={ExpiresAt:o}",
        state, codeChallenge, pending.ExpiresAt);
    // توجه: codeVerifier را عمداً Log نمی‌کنیم؛ راز است.

    var authorizeUrl = UrlBuilder.WithQuery($"{idp.Authority}/authorize",
        ("client_id", idp.ClientId),
        ("redirect_uri", idp.RedirectUri),
        ("response_type", "code"),
        ("scope", idp.Scopes),
        ("state", state),
        ("code_challenge", codeChallenge),
        ("code_challenge_method", "S256"));

    app.Logger.LogInformation("[BFF] 302 -> {AuthorizeUrl}", authorizeUrl);
    return Results.Redirect(authorizeUrl);
});

// ─────────────────────────────────────────────────────────────
// ۲) Callback: بررسی state → تبادل Code با Token → ساخت Session → Cookie
// ─────────────────────────────────────────────────────────────
app.MapGet("/signin-oidc", async (
    HttpContext ctx,
    PendingAuthorizationStore pendingStore,
    TokenClient tokenClient,
    SessionStore sessionStore,
    IOptions<BffSessionOptions> sessionOptions,
    CancellationToken ct) =>
{
    var query = ctx.Request.Query;
    var code = query["code"].ToString();
    var state = query["state"].ToString();
    var error = query["error"].ToString();

    app.Logger.LogInformation("[BFF] /signin-oidc code={CodePreview} state={State} error={Error}",
        code.Length > 8 ? code[..8] + "..." : code, state, error);

    // IdP می‌تواند به‌جای code خطا برگرداند
    if (!string.IsNullOrEmpty(error))
    {
        app.Logger.LogWarning("[BFF] IdP returned error={Error}", error);
        return Results.Content(Pages.Error(error, query["error_description"]), "text/html; charset=utf-8");
    }

    if (string.IsNullOrWhiteSpace(state))
        return Results.BadRequest("state در Callback وجود ندارد.");

    // state باید دقیقاً همان چیزی باشد که خودمان ساختیم؛ یک‌بارمصرف
    var pending = await pendingStore.TakeAsync(state, ct);
    if (pending is null)
    {
        app.Logger.LogWarning("[BFF] Callback REJECTED: unknown/expired/replayed state={State}", state);
        return Results.BadRequest("state نامعتبر است (ناشناخته، منقضی یا قبلاً استفاده شده).");
    }

    if (string.IsNullOrWhiteSpace(code))
        return Results.BadRequest("code در Callback وجود ندارد.");

    // ── تبادل Code با Token (Back-channel)
    TokenResponse token;
    try
    {
        token = await tokenClient.ExchangeCodeAsync(code, pending.CodeVerifier, ct);
    }
    catch (TokenExchangeException ex)
    {
        return Results.Content(
            Pages.Error("token_exchange_failed", $"{ex.Error}: {ex.ErrorDescription}"),
            "text/html; charset=utf-8",
            statusCode: StatusCodes.Status400BadRequest);
    }
    catch (HttpRequestException ex)
    {
        app.Logger.LogError(ex, "[BFF] Could not reach IdP token endpoint");
        return Results.Content(
            Pages.Error("idp_unreachable", "ارتباط با Token Endpoint برقرار نشد."),
            "text/html; charset=utf-8",
            statusCode: StatusCodes.Status502BadGateway);
    }

    // ── UserId را از /userinfo در IdP می‌گیریم (با همان Access Token)
    UserInfo userInfo;
    try
    {
        userInfo = await tokenClient.GetUserInfoAsync(token.AccessToken, ct);
    }
    catch (TokenExchangeException ex)
    {
        return Results.Content(
            Pages.Error("userinfo_failed", $"{ex.Error}: {ex.ErrorDescription}"),
            "text/html; charset=utf-8",
            statusCode: StatusCodes.Status400BadRequest);
    }

    // ── ساخت Session جدید در IDistributedCache.
    // اگر مرورگر از قبل کوکی Session داشت، آن Session حذف و SessionId جدید صادر می‌شود
    // (دفاع در برابر Session Fixation).
    var cookieName = sessionOptions.Value.CookieName;
    var previousSessionId = ctx.Request.Cookies[cookieName];

    // مرحله ۸: اگر کاربر از قبل Session دارد، Refresh Token آن Session هم در IdP باطل شود
    // تا بعد از Login مجدد، توکن قدیمی در IdP فعال نماند (بهترین تلاش؛ خطای شبکه مانع Login نشود).
    if (!string.IsNullOrEmpty(previousSessionId))
    {
        var previous = await sessionStore.FindAsync(previousSessionId, ct);
        if (previous is not null)
        {
            try
            {
                await tokenClient.RevokeRefreshTokenAsync(previous.RefreshToken, ct);
                app.Logger.LogInformation("[BFF] Previous session refresh token revoked at IdP before re-login (session={Preview}...)", previousSessionId[..Math.Min(8, previousSessionId.Length)]);
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
            {
                app.Logger.LogWarning(ex, "[BFF] Could not revoke previous session refresh token at IdP; continuing login");
            }
        }
    }

    var session = await sessionStore.CreateAsync(
        userId: userInfo.Sub,
        accessToken: token.AccessToken,
        refreshToken: token.RefreshToken,
        tokenExpiresAt: DateTimeOffset.UtcNow.AddSeconds(token.ExpiresIn),
        previousSessionId: previousSessionId,
        ct: ct);

    // مرورگر فقط SessionId را می‌گیرد (HttpOnly, Secure, SameSite=Lax)
    ctx.AppendSessionCookie(cookieName, session);

    app.Logger.LogInformation(
        "[BFF] Session created: user={UserId} session={SessionPreview}... previousRotated={Rotated} idle={Idle} absoluteExpiresAt={AbsoluteExpiresAt:o} tokenExpiresAt={TokenExpiresAt:o}",
        session.UserId, session.SessionId[..8], !string.IsNullOrEmpty(previousSessionId),
        sessionOptions.Value.IdleTimeout, session.AbsoluteExpiresAt, session.TokenExpiresAt);

    return Results.Redirect("/");
});

// ─────────────────────────────────────────────────────────────
// ۳) Endpoint محافظت‌شده: Session از Middleware می‌آید
// ─────────────────────────────────────────────────────────────
app.MapGet("/api/me", (HttpContext ctx) =>
{
    var session = ctx.GetBffSession();
    if (session is null)
        return Results.Json(new { authenticated = false }, statusCode: StatusCodes.Status401Unauthorized);

    return Results.Ok(new
    {
        authenticated = true,
        userId = session.UserId,
        createdAt = session.CreatedAt,
        lastActivityAt = session.LastActivityAt,
        absoluteExpiresAt = session.AbsoluteExpiresAt,
        tokenExpiresAt = session.TokenExpiresAt,
        sessionIdPreview = session.SessionId[..8] + "..."
    });
});

// ─────────────────────────────────────────────────────────────
// ۴) BFF → Banking.Api: Session را اعتبارسنجی می‌کند و با Bearer Token درخواست می‌زند
//    اگر Access Token منقضی شده باشد، BankingSessionService یک بار Refresh می‌کند و تکرار می‌کند.
// ─────────────────────────────────────────────────────────────
app.MapGet("/api/account", async (HttpContext ctx, BankingSessionService bankingSession, CancellationToken ct) =>
{
    var session = ctx.GetBffSession();
    if (session is null)
        return Results.Json(new { error = "not_authenticated" }, statusCode: StatusCodes.Status401Unauthorized);

    app.Logger.LogInformation("[BFF] /api/account for user={UserId} (session valid)", session.UserId);

    try
    {
        // Access Token فقط از Session سمت سرور می‌آید و در هدر Authorization می‌رود
        var account = await bankingSession.GetAccountAsync(ctx, session, ct);

        // BFF فقط داده‌ی لازم برای UI را برمی‌گرداند (بدون توکن)
        return Results.Ok(new
        {
            owner = account.Owner,
            accountNumber = account.AccountNumber,
            currency = account.Currency,
            balance = account.Balance
        });
    }
    catch (SessionExpiredException ex)
    {
        // Refresh هم ناموفق بود → Session حذف و کوکی پاک شد؛ نیاز به Login مجدد
        return Results.Json(
            new { error = "session_expired", message = ex.ErrorDescription },
            statusCode: StatusCodes.Status401Unauthorized);
    }
    catch (TokenRefreshUnavailableException)
    {
        return Results.Json(new { error = "idp_unreachable" }, statusCode: StatusCodes.Status502BadGateway);
    }
    catch (BankingApiException ex) when (ex.StatusCode == StatusCodes.Status401Unauthorized)
    {
        // token_version_mismatch یعنی توکن از نظر Permission Service باطل شده و Refresh هم کمکی نمی‌کند (نیاز به Login مجدد).
        if (ex.Error == "token_version_mismatch")
            return Results.Json(new { error = "token_version_mismatch", message = ex.ErrorDescription },
                statusCode: StatusCodes.Status401Unauthorized);

        return Results.Json(
            new { error = "token_rejected", message = "Access Token توسط Banking.Api رد شد (منقضی یا نامعتبر)." },
            statusCode: StatusCodes.Status401Unauthorized);
    }
    catch (BankingApiException ex) when (ex.StatusCode == StatusCodes.Status403Forbidden)
    {
        return Results.Json(new { error = ex.Error, message = ex.ErrorDescription },
            statusCode: StatusCodes.Status403Forbidden);
    }
    catch (BankingApiException ex)
    {
        return Results.Json(
            new { error = ex.Error, message = ex.ErrorDescription },
            statusCode: StatusCodes.Status502BadGateway);
    }
    catch (HttpRequestException ex)
    {
        app.Logger.LogError(ex, "[BFF] Could not reach Banking.Api");
        return Results.Json(new { error = "banking_api_unreachable" }, statusCode: StatusCodes.Status502BadGateway);
    }
});

// ─────────────────────────────────────────────────────────────
// ۵) BFF → Banking.Api: انتقال وجه (POST) — Session + CSRF check
// ─────────────────────────────────────────────────────────────
app.MapPost("/api/transfer", async (
    HttpContext ctx,
    BankingSessionService bankingSession,
    IOptions<CsrfOptions> csrfOptions,
    CancellationToken ct) =>
{
    var session = ctx.GetBffSession();
    if (session is null)
        return Results.Json(new { error = "not_authenticated" }, statusCode: StatusCodes.Status401Unauthorized);

    // CSRF: قبل از خواندن/ارسال هر چیزی به Banking.Api
    var csrfError = CsrfProtection.Validate(ctx, csrfOptions.Value);
    if (csrfError is not null)
    {
        app.Logger.LogWarning("[BFF] POST /api/transfer blocked by CSRF check: {Reason}", csrfError);
        return Results.Json(new { error = csrfError }, statusCode: StatusCodes.Status403Forbidden);
    }

    TransferRequest? request;
    try
    {
        request = await ctx.Request.ReadFromJsonAsync<TransferRequest>(ct);
    }
    catch (JsonException)
    {
        return Results.Json(new { error = "invalid_json" }, statusCode: StatusCodes.Status400BadRequest);
    }

    if (request is null || string.IsNullOrWhiteSpace(request.ToAccountNumber) || request.Amount <= 0)
        return Results.Json(
            new { error = "invalid_request", message = "toAccountNumber و amount بزرگ‌تر از صفر لازم است." },
            statusCode: StatusCodes.Status400BadRequest);

    app.Logger.LogInformation("[BFF] POST /api/transfer user={UserId} amount={Amount} (session valid, CSRF ok)",
        session.UserId, request.Amount);

    try
    {
        var result = await bankingSession.TransferAsync(ctx, session, request.ToAccountNumber, request.Amount, ct);

        return Results.Ok(new
        {
            fromAccountNumber = result.FromAccountNumber,
            toAccountNumber = result.ToAccountNumber,
            amount = result.Amount,
            currency = result.Currency,
            newBalance = result.NewBalance
        });
    }
    catch (SessionExpiredException ex)
    {
        return Results.Json(
            new { error = "session_expired", message = ex.ErrorDescription },
            statusCode: StatusCodes.Status401Unauthorized);
    }
    catch (TokenRefreshUnavailableException)
    {
        return Results.Json(new { error = "idp_unreachable" }, statusCode: StatusCodes.Status502BadGateway);
    }
    catch (BankingApiException ex) when (
        ex.StatusCode is StatusCodes.Status400BadRequest
                      or StatusCodes.Status401Unauthorized
                      or StatusCodes.Status403Forbidden
                      or StatusCodes.Status404NotFound)
    {
        app.Logger.LogWarning("[BFF] /api/transfer rejected by Banking.Api: status={Status} error={Error}", ex.StatusCode, ex.Error);
        return Results.Json(new { error = ex.Error, message = ex.ErrorDescription }, statusCode: ex.StatusCode);
    }
    catch (BankingApiException ex)
    {
        return Results.Json(new { error = ex.Error, message = ex.ErrorDescription }, statusCode: StatusCodes.Status502BadGateway);
    }
    catch (HttpRequestException ex)
    {
        app.Logger.LogError(ex, "[BFF] Could not reach Banking.Api");
        return Results.Json(new { error = "banking_api_unreachable" }, statusCode: StatusCodes.Status502BadGateway);
    }
});

// ─────────────────────────────────────────────────────────────
// ۶) Logout: ابطال Refresh Token در IdP + حذف Session از کش + پاک‌کردن کوکی
// ─────────────────────────────────────────────────────────────
app.MapGet("/logout", async (
    HttpContext ctx,
    TokenClient tokenClient,
    SessionStore sessionStore,
    IOptions<BffSessionOptions> sessionOptions,
    CancellationToken ct) =>
{
    var cookieName = sessionOptions.Value.CookieName;
    var session = ctx.GetBffSession();

    if (session is not null)
    {
        try
        {
            // Back-channel: ابطال Refresh Token در IdP (RFC 7009)
            await tokenClient.RevokeRefreshTokenAsync(session.RefreshToken, ct);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            // حتی اگر IdP در دسترس نبود، Session محلی حتماً باید حذف شود
            app.Logger.LogWarning(ex, "[BFF] /logout: could not reach IdP /revoke; deleting local session anyway");
        }

        await sessionStore.DeleteAsync(session.SessionId, ct);

        app.Logger.LogInformation("[BFF] /logout: session deleted for user={UserId} session={SessionPreview}...; refresh token revoked, cookie cleared",
            session.UserId, session.SessionId[..8]);
    }
    else
    {
        app.Logger.LogInformation("[BFF] /logout: no valid session; clearing cookie anyway");
    }

    ctx.DeleteSessionCookie(cookieName);
    return Results.Redirect("/");
});

// ابزار دیباگ: محتوای Session (توکن‌ها ماسک‌شده) — فقط Development
if (app.Environment.IsDevelopment())
{
    app.MapGet("/api/debug/session", (HttpContext ctx) =>
    {
        var session = ctx.GetBffSession();
        if (session is null)
            return Results.Json(new { message = "no valid session" }, statusCode: StatusCodes.Status401Unauthorized);

        return Results.Ok(new
        {
            sessionIdPreview = session.SessionId[..8] + "...",
            userId = session.UserId,
            accessToken = MaskToken(session.AccessToken),
            refreshToken = MaskToken(session.RefreshToken),
            tokenExpiresAt = session.TokenExpiresAt,
            createdAt = session.CreatedAt,
            lastActivityAt = session.LastActivityAt,
            absoluteExpiresAt = session.AbsoluteExpiresAt
        });
    });
}

app.Lifetime.ApplicationStarted.Register(() =>
    app.Logger.LogInformation("Bff.Server ready at: {Urls}", string.Join(", ", app.Urls)));

app.Run();

static string MaskToken(string token) => token[..Math.Min(12, token.Length)] + "... (masked)";

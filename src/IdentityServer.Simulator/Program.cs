using System.Security.Cryptography;
using System.Text;
using IdentityServer.Simulator;
using IdentityServer.Simulator.Authorization;
using IdentityServer.Simulator.Clients;
using IdentityServer.Simulator.Permissions;
using IdentityServer.Simulator.Tokens;
using IdentityServer.Simulator.Users;
using Microsoft.Extensions.Options;

var builder = WebApplication.CreateBuilder(args);

// چون state و توکن‌ها در حافظه نگه داشته می‌شوند، Singleton کافی است.
builder.Services.AddSingleton<UserStore>();
builder.Services.AddSingleton<ClientRegistry>();
builder.Services.AddSingleton<AuthorizationStore>();
builder.Services.AddSingleton<TokenStore>();

// مرحله ۶: صدور JWT با کلید خصوصی RSA
builder.Services.Configure<JwtOptions>(builder.Configuration.GetSection("Jwt"));
builder.Services.AddSingleton<JwtTokenIssuer>();

// مرحله ۷: Permission Service و کلید سرویس‌های داخلی
builder.Services.Configure<InternalApiOptions>(builder.Configuration.GetSection("InternalApi"));
builder.Services.AddSingleton<PermissionService>();

var app = builder.Build();

app.MapGet("/", () => Results.Content(Pages.Home(), "text/html; charset=utf-8"));

app.MapGet("/api/health", () => Results.Ok(new
{
    service = "IdentityServer.Simulator",
    status = "up",
    time = DateTimeOffset.UtcNow
}));

// ─────────────────────────────────────────────────────────────
// ۱) Authorization Endpoint
//    پارامترها: client_id, redirect_uri, response_type=code, scope, state,
//               code_challenge, code_challenge_method=S256   (PKCE اجباری)
// ─────────────────────────────────────────────────────────────
app.MapGet("/authorize", (HttpContext ctx, ClientRegistry clients, AuthorizationStore store) =>
{
    var q = ctx.Request.Query;
    string? clientId = q["client_id"];
    string? redirectUri = q["redirect_uri"];
    string? responseType = q["response_type"];
    string? state = q["state"];
    var scope = q["scope"].ToString();
    var codeChallenge = q["code_challenge"].ToString();
    var codeChallengeMethod = q["code_challenge_method"].ToString();

    app.Logger.LogInformation(
        "[IdP] /authorize client_id={ClientId} redirect_uri={RedirectUri} response_type={ResponseType} scope={Scope} state={State} challenge={Challenge} method={Method}",
        clientId, redirectUri, responseType, scope, state, Preview(codeChallenge), codeChallengeMethod);

    // ── اعتبارسنجی‌هایی که در صورت خطا «نباید» Redirect کنیم (چون مقصد قابل اعتماد نیست)
    if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(redirectUri))
        return Results.BadRequest("client_id و redirect_uri الزامی هستند.");

    var client = clients.Find(clientId);
    if (client is null)
        return Results.BadRequest($"client_id ناشناخته است: {clientId}");

    if (!string.Equals(client.RedirectUri, redirectUri, StringComparison.Ordinal))
        return Results.BadRequest(
            $"redirect_uri با مقدار ثبت‌شده برابر نیست. expected={client.RedirectUri}");

    if (string.IsNullOrWhiteSpace(state))
        return Results.BadRequest("state الزامی است (محافظت از CSRF).");

    // ── از اینجا redirect_uri معتبر است، پس خطاها را طبق RFC با ?error= برمی‌گردانیم
    if (responseType != "code")
        return Results.Redirect(BuildErrorRedirect(redirectUri, state,
            "unsupported_response_type", "فقط response_type=code پشتیبانی می‌شود."));

    var requestedScopes = scope.Split(' ', StringSplitOptions.RemoveEmptyEntries);
    var invalidScopes = requestedScopes.Except(client.Scopes).ToArray();
    if (invalidScopes.Length > 0)
        return Results.Redirect(BuildErrorRedirect(redirectUri, state,
            "invalid_scope", "scope نامعتبر: " + string.Join(", ", invalidScopes)));

    // ── PKCE (RFC 7636): در این IdP اجباری است
    if (string.IsNullOrWhiteSpace(codeChallenge))
        return Results.Redirect(BuildErrorRedirect(redirectUri, state,
            "invalid_request", "code_challenge الزامی است (PKCE)."));

    if (!string.Equals(codeChallengeMethod, "S256", StringComparison.Ordinal))
        return Results.Redirect(BuildErrorRedirect(redirectUri, state,
            "invalid_request", "فقط code_challenge_method=S256 پشتیبانی می‌شود (plain پذیرفته نیست)."));

    if (!Pkce.IsValidS256Challenge(codeChallenge))
        return Results.Redirect(BuildErrorRedirect(redirectUri, state,
            "invalid_request", "فرمت code_challenge نامعتبر است (باید ۴۳ کاراکتر Base64URL باشد)."));

    // درخواست را موقت نگه می‌داریم تا بعد از ارسال فرم Login به آن برگردیم
    var pending = store.CreatePending(client, redirectUri, state, scope, codeChallenge, codeChallengeMethod);
    app.Logger.LogInformation("[IdP] pending login created: request_id={RequestId}", pending.RequestId);

    return Results.Content(Pages.Login(pending, error: null), "text/html; charset=utf-8");
});

// ─────────────────────────────────────────────────────────────
// ۲) فرم Login: بررسی کاربر و صدور Authorization Code
// ─────────────────────────────────────────────────────────────
app.MapPost("/authorize/login", async (HttpContext ctx, UserStore users, AuthorizationStore store) =>
{
    var form = await ctx.Request.ReadFormAsync();
    var requestId = form["request_id"].ToString();
    var username = form["username"].ToString();
    var password = form["password"].ToString();

    var pending = store.FindPending(requestId);
    if (pending is null)
        return Results.BadRequest("درخواست ورود نامعتبر یا منقضی شده است. از BFF دوباره Login کنید.");

    var user = users.Validate(username, password);
    if (user is null)
    {
        app.Logger.LogWarning("[IdP] login FAILED username={Username}", username);
        // request_id را حذف نمی‌کنیم تا کاربر بتواند دوباره تلاش کند
        return Results.Content(Pages.Login(pending, "نام کاربری یا رمز عبور اشتباه است."),
            "text/html; charset=utf-8");
    }

    // فرم با موفقیت پر شد؛ این درخواست دیگر لازم نیست
    store.RemovePending(requestId);

    // Code همراه با code_challenge (کپی از pending) ذخیره می‌شود
    var code = store.CreateCode(pending, user.Sub);
    app.Logger.LogInformation(
        "[IdP] login OK sub={Sub}; authorization code issued: {CodePreview}... (TTL 60s, PKCE S256 bound)",
        user.Sub, code[..8]);

    // بازگشت به redirect_uri ثبت‌شده با code و همان state
    var location = UrlBuilder.WithQuery(pending.RedirectUri,
        ("code", code),
        ("state", pending.State));

    app.Logger.LogInformation("[IdP] 302 -> {Location}", location);
    return Results.Redirect(location);
});

// ─────────────────────────────────────────────────────────────
// ۳) Token Endpoint
//    grant_type=authorization_code:
//      code=...               (یک‌بارمصرف)
//      redirect_uri=...       (باید با مقدار زمان صدور code یکی باشد)
//      client_id=bff-client
//      code_verifier=...      (راز PKCE که فقط BFF دارد)
//    grant_type=refresh_token:  (مرحله ۸)
//      refresh_token=...      (یک‌بارمصرف → Rotation)
//      client_id=bff-client
// ─────────────────────────────────────────────────────────────
app.MapPost("/token", async (
    HttpContext ctx,
    ClientRegistry clients,
    AuthorizationStore store,
    TokenStore tokens,
    UserStore users,
    JwtTokenIssuer jwtIssuer,
    IOptions<JwtOptions> jwtOptions) =>
{
    // پاسخ توکن هرگز نباید کش شود (RFC 6749 §5.1)
    ctx.Response.Headers.CacheControl = "no-store";
    ctx.Response.Headers.Pragma = "no-cache";

    if (!ctx.Request.HasFormContentType)
        return TokenError("invalid_request", "Content-Type باید application/x-www-form-urlencoded باشد.");

    var form = await ctx.Request.ReadFormAsync();
    var grantType = form["grant_type"].ToString();
    var code = form["code"].ToString();
    var redirectUri = form["redirect_uri"].ToString();
    var clientId = form["client_id"].ToString();
    var codeVerifier = form["code_verifier"].ToString();
    var refreshToken = form["refresh_token"].ToString();

    app.Logger.LogInformation(
        "[IdP] /token grant_type={GrantType} client_id={ClientId} code={CodePreview} verifier={VerifierPreview} refresh={RefreshPreview}",
        grantType, clientId, Preview(code), Preview(codeVerifier), Preview(refreshToken));

    if (grantType != "authorization_code" && grantType != "refresh_token")
        return TokenError("unsupported_grant_type", "فقط grant_type=authorization_code و refresh_token پشتیبانی می‌شوند.");

    var client = clients.Find(clientId);
    if (client is null)
        return TokenError("invalid_client", "client_id ناشناخته است.");

    var lifetime = TimeSpan.FromSeconds(jwtOptions.Value.AccessTokenLifetimeSeconds);

    // ── مرحله ۸: تبادل Refresh Token (Rotation + Reuse Detection)
    if (grantType == "refresh_token")
    {
        if (string.IsNullOrEmpty(refreshToken))
            return TokenError("invalid_request", "refresh_token ارسال نشده است.");

        var result = tokens.Rotate(
            refreshToken,
            clientId,
            sub => users.FindBySub(sub)?.TokenVersion,
            (record, currentVersion) => jwtIssuer.CreateAccessToken(record.Sub, record.Scope, currentVersion, DateTimeOffset.UtcNow, lifetime),
            lifetime);

        if (!result.Success)
        {
            app.Logger.LogWarning("[IdP] refresh REJECTED: error={Error} description={Description}", result.Error, result.Description);
            return TokenError(result.Error!, result.Description!);
        }

        app.Logger.LogInformation(
            "[IdP] refresh OK (rotation): sub={Sub} new access={AtPreview}... (JWT RS256), new refresh={RtPreview}... (old refresh burned)",
            result.Sub, result.Response!.AccessToken[..24], result.Response.RefreshToken[..12]);

        return Results.Json(result.Response);
    }

    // ── تبادل Authorization Code
    // TakeCode = خواندن + حذف؛ پس هر code فقط یک بار قابل استفاده است.
    // حتی اگر بررسی‌های بعدی شکست بخورند، code سوخته است (طبق RFC).
    var record = store.TakeCode(code);
    if (record is null)
    {
        app.Logger.LogWarning("[IdP] /token REJECTED: code invalid/expired/replayed");
        return TokenError("invalid_grant", "code نامعتبر، منقضی یا قبلاً استفاده شده است.");
    }

    if (!string.Equals(record.ClientId, clientId, StringComparison.Ordinal))
        return TokenError("invalid_grant", "این code برای این client صادر نشده است.");

    if (!string.Equals(record.RedirectUri, redirectUri, StringComparison.Ordinal))
        return TokenError("invalid_grant", "redirect_uri با مقدار زمان صدور code مطابقت ندارد.");

    // ── PKCE verification: SHA256(code_verifier) باید برابر code_challenge باشد
    if (string.IsNullOrEmpty(record.CodeChallenge) || record.CodeChallengeMethod != "S256")
        return TokenError("invalid_grant", "این code بدون PKCE صادر شده است.");

    if (string.IsNullOrEmpty(codeVerifier))
        return TokenError("invalid_grant", "code_verifier ارسال نشده است.");

    if (!Pkce.VerifyS256(codeVerifier, record.CodeChallenge))
    {
        app.Logger.LogWarning("[IdP] PKCE verification FAILED for sub={Sub}", record.Sub);
        return TokenError("invalid_grant", "code_verifier با code_challenge مطابقت ندارد.");
    }

    app.Logger.LogInformation("[IdP] PKCE verification OK (S256) for sub={Sub}", record.Sub);

    // مرحله ۷: TokenVersion فعلی کاربر داخل JWT می‌رود تا Permission Service بتواند توکن‌های قدیمی را تشخیص دهد
    var user = users.FindBySub(record.Sub);
    if (user is null)
        return TokenError("invalid_grant", "کاربر مربوط به این code یافت نشد.");

    // مرحله ۶: Access Token حالا یک JWT امضاشده با RS256 است
    var accessToken = jwtIssuer.CreateAccessToken(record.Sub, record.Scope, user.TokenVersion, DateTimeOffset.UtcNow, lifetime);
    var response = tokens.Issue(record.Sub, record.Scope, clientId, user.TokenVersion, accessToken, lifetime);

    app.Logger.LogInformation(
        "[IdP] tokens issued for sub={Sub}: access={AtPreview}... (JWT RS256, token_version={TokenVersion}, exp in {Seconds}s) refresh={RtPreview}... (family={FamilyPreview}...)",
        record.Sub, response.AccessToken[..24], user.TokenVersion, (int)lifetime.TotalSeconds, response.RefreshToken[..12],
        tokens.FindByRefreshToken(response.RefreshToken)!.FamilyId[..12]);

    return Results.Json(response);
});

// ─────────────────────────────────────────────────────────────
// ۳.۵) Revocation Endpoint (RFC 7009): ابطال Refresh Token در Logout
// ─────────────────────────────────────────────────────────────
app.MapPost("/revoke", async (HttpContext ctx, ClientRegistry clients, TokenStore tokens) =>
{
    ctx.Response.Headers.CacheControl = "no-store";

    if (!ctx.Request.HasFormContentType)
        return TokenError("invalid_request", "Content-Type باید application/x-www-form-urlencoded باشد.");

    var form = await ctx.Request.ReadFormAsync();
    var token = form["token"].ToString();
    var clientId = form["client_id"].ToString();

    var client = clients.Find(clientId);
    if (client is null)
        return Results.Json(new { error = "invalid_client", error_description = "client_id ناشناخته است." },
            statusCode: StatusCodes.Status401Unauthorized);

    if (string.IsNullOrEmpty(token))
        return TokenError("invalid_request", "token ارسال نشده است.");

    var revoked = tokens.RevokeRefreshToken(token, clientId);

    app.Logger.LogInformation("[IdP] /revoke client_id={ClientId} token={TokenPreview}... -> revoked={Revoked}",
        clientId, Preview(token), revoked);

    // RFC 7009: حتی اگر توکن ناشناخته یا قبلاً باطل شده باشد، پاسخ 200 است تا اطلاعاتی لو نرود
    return Results.Ok();
});

// ─────────────────────────────────────────────────────────────
// ۴) UserInfo Endpoint: با Access Token (Bearer) اطلاعات کاربر را برمی‌گرداند
// ─────────────────────────────────────────────────────────────
app.MapGet("/userinfo", (HttpContext ctx, TokenStore tokens, UserStore users) =>
{
    var authorization = ctx.Request.Headers.Authorization.ToString();
    if (!authorization.StartsWith("Bearer ", StringComparison.Ordinal))
        return Results.Json(new { error = "invalid_token", error_description = "هدر Authorization: Bearer لازم است." },
            statusCode: StatusCodes.Status401Unauthorized);

    var accessToken = authorization["Bearer ".Length..];
    var record = tokens.FindByAccessToken(accessToken);

    if (record is null || record.AccessTokenExpiresAt <= DateTimeOffset.UtcNow)
    {
        app.Logger.LogWarning("[IdP] /userinfo REJECTED: token unknown or expired");
        return Results.Json(new { error = "invalid_token", error_description = "توکن نامعتبر یا منقضی است." },
            statusCode: StatusCodes.Status401Unauthorized);
    }

    var user = users.FindBySub(record.Sub);
    if (user is null)
        return Results.Json(new { error = "invalid_token" }, statusCode: StatusCodes.Status401Unauthorized);

    app.Logger.LogInformation("[IdP] /userinfo sub={Sub}", user.Sub);
    return Results.Ok(new { sub = user.Sub, name = user.DisplayName, scope = record.Scope });
});

// ─────────────────────────────────────────────────────────────
// ۵) Internal Permission Service (فقط سرویس‌های داخلی مثل Banking.Api)
//    هدر X-Service-Key لازم است؛ body: { sub, permission, tokenVersion }
// ─────────────────────────────────────────────────────────────
app.MapPost("/internal/permissions/check", async (
    HttpContext ctx,
    PermissionService permissions,
    IOptions<InternalApiOptions> internalOptions) =>
{
    var expectedKey = Encoding.UTF8.GetBytes(internalOptions.Value.ServiceKey);
    var providedKey = Encoding.UTF8.GetBytes(ctx.Request.Headers["X-Service-Key"].ToString());

    if (expectedKey.Length == 0 || !CryptographicOperations.FixedTimeEquals(expectedKey, providedKey))
    {
        app.Logger.LogWarning("[IdP] /internal/permissions/check REJECTED: missing/invalid X-Service-Key");
        return Results.Json(new { error = "unauthorized", error_description = "X-Service-Key نامعتبر است." },
            statusCode: StatusCodes.Status401Unauthorized);
    }

    PermissionCheckRequest? request;
    try
    {
        request = await ctx.Request.ReadFromJsonAsync<PermissionCheckRequest>();
    }
    catch (System.Text.Json.JsonException)
    {
        return Results.Json(new { error = "invalid_request" }, statusCode: StatusCodes.Status400BadRequest);
    }

    if (request is null || string.IsNullOrWhiteSpace(request.Sub) || string.IsNullOrWhiteSpace(request.Permission))
        return Results.Json(new { error = "invalid_request" }, statusCode: StatusCodes.Status400BadRequest);

    var decision = permissions.Check(request.Sub, request.Permission, request.TokenVersion);

    if (decision.Allowed)
        app.Logger.LogInformation(
            "[IdP] permission check ALLOWED: sub={Sub} permission={Permission} tokenVersion={TokenVersion}",
            request.Sub, request.Permission, request.TokenVersion);
    else
        app.Logger.LogWarning(
            "[IdP] permission check DENIED: sub={Sub} permission={Permission} tokenVersion={TokenVersion} reason={Reason}",
            request.Sub, request.Permission, request.TokenVersion, decision.Reason);

    return Results.Ok(decision);
});

// ─────────────────────────────────────────────────────────────
// ابزارهای دیباگ: محتوای داخلی IdP
// ─────────────────────────────────────────────────────────────
app.MapGet("/debug/state", (AuthorizationStore store) => Results.Ok(new
{
    pending = store.PendingSnapshot(),
    codes = store.CodeSnapshot()
}));

app.MapGet("/debug/tokens", (TokenStore tokens) => Results.Ok(tokens.Snapshot()));

if (app.Environment.IsDevelopment())
{
    app.MapGet("/debug/users", (UserStore users) => Results.Ok(users.Snapshot()));

    // شبیه‌سازی «رمز کاربر عوض شد / همه‌ی نشست‌ها باید باطل شوند»
    app.MapPost("/debug/users/{sub}/token-version/bump", (string sub, UserStore users) =>
    {
        var updated = users.BumpTokenVersion(sub);
        if (updated is null)
            return Results.NotFound(new { error = "unknown_user" });

        app.Logger.LogWarning("[IdP] TokenVersion bumped: sub={Sub} -> token_version={TokenVersion} (all older tokens are now stale)", updated.Sub, updated.TokenVersion);
        return Results.Ok(new { sub = updated.Sub, tokenVersion = updated.TokenVersion });
    });

    // شبیه‌سازی تغییر Permissionهای کاربر (برای دموی Permission Service)
    app.MapPost("/debug/users/{sub}/permissions", async (string sub, HttpContext ctx, UserStore users) =>
    {
        PermissionUpdateRequest? request;
        try
        {
            request = await ctx.Request.ReadFromJsonAsync<PermissionUpdateRequest>();
        }
        catch (System.Text.Json.JsonException)
        {
            return Results.Json(new { error = "invalid_request" }, statusCode: StatusCodes.Status400BadRequest);
        }

        if (request?.Permissions is null)
            return Results.Json(new { error = "invalid_request" }, statusCode: StatusCodes.Status400BadRequest);

        var updated = users.SetPermissions(sub, request.Permissions);
        if (updated is null)
            return Results.NotFound(new { error = "unknown_user" });

        app.Logger.LogWarning("[IdP] Permissions changed: sub={Sub} permissions=[{Permissions}]", updated.Sub, string.Join(", ", updated.Permissions));
        return Results.Ok(new { sub = updated.Sub, permissions = updated.Permissions, tokenVersion = updated.TokenVersion });
    });
}

app.Lifetime.ApplicationStarted.Register(() =>
    app.Logger.LogInformation("IdentityServer.Simulator ready at: {Urls}", string.Join(", ", app.Urls)));

app.Run();

// ─────────────────────────────────────────────────────────────
static string BuildErrorRedirect(string redirectUri, string state, string error, string description) =>
    UrlBuilder.WithQuery(redirectUri,
        ("error", error),
        ("error_description", description),
        ("state", state));

static IResult TokenError(string error, string description) =>
    Results.Json(new { error, error_description = description }, statusCode: StatusCodes.Status400BadRequest);

static string Preview(string value) =>
    string.IsNullOrEmpty(value) ? "(empty)" : value.Length > 10 ? value[..10] + "..." : value;

public sealed record PermissionUpdateRequest(
    [property: System.Text.Json.Serialization.JsonPropertyName("permissions")] string[] Permissions);

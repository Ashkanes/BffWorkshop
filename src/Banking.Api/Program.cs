using System.Text.Json;
using Banking.Api;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;

var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<JwtOptions>(builder.Configuration.GetSection("Jwt"));
builder.Services.Configure<PermissionServiceOptions>(builder.Configuration.GetSection("PermissionService"));
builder.Services.AddSingleton<TokenValidator>();
builder.Services.AddSingleton<AccountStore>();

// مرحله ۷: HttpClient مخصوص Permission Service در IdP
builder.Services.AddHttpClient<PermissionService>((sp, http) =>
{
    var ps = sp.GetRequiredService<IOptions<PermissionServiceOptions>>().Value;
    http.BaseAddress = new Uri(ps.BaseUrl);
    http.Timeout = TimeSpan.FromSeconds(10);
});

var app = builder.Build();

// ─────────────────────────────────────────────────────────────
// احراز هویت Bearer برای همه مسیرهای /api/* به‌جز /api/health
// این Middleware دست‌ساز است — هیچ Middleware آماده‌ی OIDC/JwtBearer استفاده نمی‌شود.
// ─────────────────────────────────────────────────────────────
app.Use(async (ctx, next) =>
{
    if (!ctx.Request.Path.StartsWithSegments("/api") || ctx.Request.Path.StartsWithSegments("/api/health"))
    {
        await next(ctx);
        return;
    }

    var header = ctx.Request.Headers.Authorization.ToString();
    if (!header.StartsWith("Bearer ", StringComparison.Ordinal))
    {
        app.Logger.LogWarning("[Banking.Api] 401 {Path}: missing Bearer token", ctx.Request.Path);
        ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
        ctx.Response.Headers.WWWAuthenticate = "Bearer";
        await ctx.Response.WriteAsJsonAsync(new { error = "missing_token", error_description = "هدر Authorization: Bearer لازم است." });
        return;
    }

    var token = header["Bearer ".Length..].Trim();

    var validator = ctx.RequestServices.GetRequiredService<TokenValidator>();
    var result = await validator.ValidateAsync(token, ctx.RequestAborted);

    if (!result.IsValid)
    {
        app.Logger.LogWarning("[Banking.Api] 401 {Path}: {Reason}", ctx.Request.Path, result.Error);
        ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
        ctx.Response.Headers.WWWAuthenticate = "Bearer error=\"invalid_token\"";
        await ctx.Response.WriteAsJsonAsync(new { error = "invalid_token", error_description = result.Error });
        return;
    }

    var jwt = result.Token!;
    ctx.Items["Api.Token"] = jwt;

    app.Logger.LogInformation(
        "[Banking.Api] token VALID for {Path}: sub={Sub} scope={Scope} token_version={TokenVersion}",
        ctx.Request.Path, Claim(jwt, "sub"), Claim(jwt, "scope"), Claim(jwt, "token_version"));

    await next(ctx);
});

app.MapGet("/", () => "Banking.Api is up (stage 7).");

app.MapGet("/api/health", () => Results.Ok(new
{
    service = "Banking.Api",
    status = "up",
    time = DateTimeOffset.UtcNow
}));

// ─────────────────────────────────────────────────────────────
// دریافت اطلاعات حساب — نیازمند JWT معتبر + Permission «ReadAccount»
// ─────────────────────────────────────────────────────────────
app.MapGet("/api/account", async (
    HttpContext ctx,
    AccountStore accounts,
    PermissionService permissions,
    CancellationToken ct) =>
{
    var jwt = (JsonWebToken)ctx.Items["Api.Token"]!;
    var sub = Claim(jwt, "sub");
    if (sub is null)
        return Results.Json(new { error = "invalid_token", error_description = "claim مربوط به sub وجود ندارد." },
            statusCode: StatusCodes.Status401Unauthorized);

    if (!TryGetTokenVersion(jwt, out var tokenVersion))
        return Results.Json(new { error = "invalid_token", error_description = "claim مربوط به token_version وجود ندارد." },
            statusCode: StatusCodes.Status401Unauthorized);

    var denied = await CheckPermissionAsync(ctx, permissions, app.Logger, sub, tokenVersion, "ReadAccount", ct);
    if (denied is not null)
        return denied;

    var account = accounts.FindBySub(sub);
    if (account is null)
        return Results.Json(new { error = "account_not_found" }, statusCode: StatusCodes.Status404NotFound);

    app.Logger.LogInformation("[Banking.Api] /api/account served for sub={Sub}", sub);

    return Results.Ok(new
    {
        owner = account.Owner,
        accountNumber = account.AccountNumber,
        currency = account.Currency,
        balance = account.Balance,
        sub
    });
});

// ─────────────────────────────────────────────────────────────
// انتقال وجه — نیازمند JWT معتبر + Permission «TransferMoney»
// CSRF اینجا مطرح نیست چون این API فقط با Bearer Token از BFF صدا زده می‌شود، نه با کوکی.
// ─────────────────────────────────────────────────────────────
app.MapPost("/api/transfer", async (
    HttpContext ctx,
    AccountStore accounts,
    PermissionService permissions,
    CancellationToken ct) =>
{
    var jwt = (JsonWebToken)ctx.Items["Api.Token"]!;
    var sub = Claim(jwt, "sub");
    if (sub is null)
        return Results.Json(new { error = "invalid_token", error_description = "claim مربوط به sub وجود ندارد." },
            statusCode: StatusCodes.Status401Unauthorized);

    if (!TryGetTokenVersion(jwt, out var tokenVersion))
        return Results.Json(new { error = "invalid_token", error_description = "claim مربوط به token_version وجود ندارد." },
            statusCode: StatusCodes.Status401Unauthorized);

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
            new { error = "invalid_request", error_description = "toAccountNumber و amount بزرگ‌تر از صفر لازم است." },
            statusCode: StatusCodes.Status400BadRequest);

    var denied = await CheckPermissionAsync(ctx, permissions, app.Logger, sub, tokenVersion, "TransferMoney", ct);
    if (denied is not null)
        return denied;

    var outcome = accounts.Transfer(sub, request.ToAccountNumber, request.Amount);
    if (!outcome.Success)
    {
        app.Logger.LogWarning("[Banking.Api] /api/transfer FAILED for sub={Sub}: {Error}", sub, outcome.Error);

        return outcome.Error switch
        {
            "destination_not_found" => Results.Json(
                new { error = "destination_not_found", error_description = "حساب مقصد یافت نشد." },
                statusCode: StatusCodes.Status404NotFound),
            "same_account" => Results.Json(
                new { error = "same_account", error_description = "انتقال به همان حساب مجاز نیست." },
                statusCode: StatusCodes.Status400BadRequest),
            "insufficient_funds" => Results.Json(
                new { error = "insufficient_funds", error_description = "موجودی کافی نیست." },
                statusCode: StatusCodes.Status400BadRequest),
            _ => Results.Json(
                new { error = outcome.Error ?? "transfer_failed", error_description = "انتقال انجام نشد." },
                statusCode: StatusCodes.Status400BadRequest)
        };
    }

    app.Logger.LogInformation(
        "[Banking.Api] /api/transfer OK: sub={Sub} amount={Amount} {From}->{To} newBalance={NewBalance}",
        sub, request.Amount, outcome.FromAccount!.AccountNumber, outcome.ToAccount!.AccountNumber, outcome.FromAccount.Balance);

    return Results.Ok(new
    {
        fromAccountNumber = outcome.FromAccount.AccountNumber,
        toAccountNumber = outcome.ToAccount.AccountNumber,
        amount = request.Amount,
        currency = outcome.FromAccount.Currency,
        newBalance = outcome.FromAccount.Balance
    });
});

app.Lifetime.ApplicationStarted.Register(() =>
    app.Logger.LogInformation("Banking.Api ready at: {Urls}", string.Join(", ", app.Urls)));

app.Run();

static string? Claim(JsonWebToken jwt, string type) =>
    jwt.Claims.FirstOrDefault(c => c.Type == type)?.Value;

static bool TryGetTokenVersion(JsonWebToken jwt, out int tokenVersion) =>
    int.TryParse(Claim(jwt, "token_version"), out tokenVersion);

// ─────────────────────────────────────────────────────────────
// مرحله ۷: Permission Guard مشترک برای Endpointها
// Permission Service (در IdP) هم Permission فعلی و هم token_version را چک می‌کند.
// ─────────────────────────────────────────────────────────────
static async Task<IResult?> CheckPermissionAsync(
    HttpContext ctx,
    PermissionService permissions,
    ILogger logger,
    string sub,
    int tokenVersion,
    string permission,
    CancellationToken ct)
{
    try
    {
        var decision = await permissions.CheckAsync(sub, tokenVersion, permission, ct);

        if (decision.Allowed)
            return null;

        if (decision.Reason == "token_version_mismatch")
        {
            logger.LogWarning("[Banking.Api] DENIED {Permission} for sub={Sub}: token_version_mismatch (tokenVersion={TokenVersion})",
                permission, sub, tokenVersion);
            ctx.Response.Headers.WWWAuthenticate = "Bearer error=\"invalid_token\", error_description=\"token_version_mismatch\"";
            return Results.Json(
                new { error = "token_version_mismatch", error_description = "نسخه‌ی توکن با نسخه‌ی فعلی کاربر هم‌خوان نیست؛ دوباره وارد شوید." },
                statusCode: StatusCodes.Status401Unauthorized);
        }

        if (decision.Reason == "missing_permission")
        {
            logger.LogWarning("[Banking.Api] DENIED {Permission} for sub={Sub}: missing_permission", permission, sub);
            return Results.Json(
                new { error = "forbidden", error_description = $"دسترسی {permission} لازم است." },
                statusCode: StatusCodes.Status403Forbidden);
        }

        logger.LogWarning("[Banking.Api] DENIED {Permission} for sub={Sub}: {Reason}", permission, sub, decision.Reason);
        return Results.Json(
            new { error = "invalid_token", error_description = $"permission check failed: {decision.Reason}" },
            statusCode: StatusCodes.Status401Unauthorized);
    }
    catch (Exception ex) when (ex is HttpRequestException or PermissionServiceException or TaskCanceledException)
    {
        logger.LogError(ex, "[Banking.Api] Permission Service unavailable");
        return Results.Json(new { error = "permission_service_unavailable" },
            statusCode: StatusCodes.Status502BadGateway);
    }
}

public sealed record TransferRequest(
    [property: System.Text.Json.Serialization.JsonPropertyName("toAccountNumber")] string? ToAccountNumber,
    [property: System.Text.Json.Serialization.JsonPropertyName("amount")] decimal Amount);

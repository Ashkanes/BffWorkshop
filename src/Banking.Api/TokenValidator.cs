using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Banking.Api;

public sealed class JwtOptions
{
    public string Issuer { get; set; } = "";
    public string Audience { get; set; } = "";
    public string KeyId { get; set; } = "";
    public string PublicKeyBase64 { get; set; } = "";
}

public sealed record TokenValidationOutcome(bool IsValid, string? Error, JsonWebToken? Token);

/// <summary>
/// اعتبارسنجی JWT با کتابخانه استاندارد Microsoft.IdentityModel.
/// فقط کلید عمومی اینجا هست؛ امضا با کلید خصوصی IdP انجام شده است.
/// </summary>
public sealed class TokenValidator : IDisposable
{
    private readonly JsonWebTokenHandler _handler = new();
    private readonly TokenValidationParameters _parameters;
    private readonly RSA _rsa;

    public TokenValidator(IOptions<JwtOptions> options)
    {
        var o = options.Value;

        _rsa = RSA.Create();
        _rsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(o.PublicKeyBase64), out _);

        _parameters = new TokenValidationParameters
        {
            // ۱) امضا: توکن باید با کلید عمومی متناظر کلید خصوصی IdP امضا شده باشد
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new RsaSecurityKey(_rsa) { KeyId = o.KeyId },

            // ۲) صادرکننده: فقط IdP خودمان
            ValidateIssuer = true,
            ValidIssuer = o.Issuer,

            // ۳) مخاطب: توکن باید برای Banking.Api صادر شده باشد (نه برای سرویس دیگر)
            ValidateAudience = true,
            ValidAudience = o.Audience,

            // ۴) انقضا و nbf
            ValidateLifetime = true,
            RequireExpirationTime = true,
            ClockSkew = TimeSpan.FromSeconds(5),   // پیش‌فرض ۵ دقیقه است؛ برای آموزش کمش کردیم

            // ۵) فقط الگوریتم مورد انتظار؛ جلوی alg=none و HS256 confusion را می‌گیرد
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256]
        };
    }

    public async Task<TokenValidationOutcome> ValidateAsync(string token, CancellationToken ct)
    {
        var result = await _handler.ValidateTokenAsync(token, _parameters);

        if (!result.IsValid)
            return new TokenValidationOutcome(false, result.Exception?.Message ?? "invalid token", null);

        return new TokenValidationOutcome(true, null, (JsonWebToken)result.SecurityToken);
    }

    public void Dispose() => _rsa.Dispose();
}

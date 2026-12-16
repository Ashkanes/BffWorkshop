using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace IdentityServer.Simulator.Tokens;

public sealed class JwtOptions
{
    public string Issuer { get; set; } = "";
    public string Audience { get; set; } = "";
    public string KeyId { get; set; } = "idp-key-1";
    public int AccessTokenLifetimeSeconds { get; set; } = 120;

    /// <summary>
    /// PKCS#8 private key به‌صورت Base64 — فقط برای آموزش!
    /// در Production کلید خصوصی باید در Key Vault / HSM باشد و هرگز در appsettings نباشد.
    /// </summary>
    public string PrivateKeyBase64 { get; set; } = "";
}

/// <summary>
/// صدور Access Token به‌صورت JWT امضاشده با RS256.
/// کلید خصوصی فقط در IdP است؛ Banking.Api فقط کلید عمومی را دارد.
/// </summary>
public sealed class JwtTokenIssuer : IDisposable
{
    private readonly JwtOptions _options;
    private readonly RSA _rsa;
    private readonly RsaSecurityKey _signingKey;
    private readonly JsonWebTokenHandler _handler = new();

    public JwtTokenIssuer(IOptions<JwtOptions> options)
    {
        _options = options.Value;
        _rsa = RSA.Create();
        _rsa.ImportPkcs8PrivateKey(Convert.FromBase64String(_options.PrivateKeyBase64), out _);
        _signingKey = new RsaSecurityKey(_rsa) { KeyId = _options.KeyId };
    }

    public string CreateAccessToken(string sub, string scope, int tokenVersion, DateTimeOffset now, TimeSpan lifetime)
    {
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = _options.Issuer,
            Audience = _options.Audience,
            IssuedAt = now.UtcDateTime,
            NotBefore = now.UtcDateTime,
            Expires = now.Add(lifetime).UtcDateTime,
            Claims = new Dictionary<string, object>
            {
                ["sub"] = sub,
                ["scope"] = scope,
                ["token_version"] = tokenVersion,
                // jti (JWT ID) یکتا: هر صدور/Refresh توکن متمایز است (برای لاگ، Audit و Denylist)
                ["jti"] = Guid.NewGuid().ToString("N")
            },
            SigningCredentials = new SigningCredentials(_signingKey, SecurityAlgorithms.RsaSha256)
        };

        return _handler.CreateToken(descriptor);
    }

    public void Dispose() => _rsa.Dispose();
}

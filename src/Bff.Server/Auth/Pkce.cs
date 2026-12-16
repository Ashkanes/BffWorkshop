using System.Security.Cryptography;
using System.Text;

namespace Bff.Server.Auth;

/// <summary>
/// پیاده‌سازی PKCE طبق RFC 7636.
/// از رمزنگاری استاندارد کتابخانه .NET استفاده می‌کنیم (RandomNumberGenerator + SHA256).
/// </summary>
public static class Pkce
{
    /// <summary>
    /// code_verifier: رشته‌ای ۴۳ تا ۱۲۸ کاراکتری از [A-Z a-z 0-9 - . _ ~].
    /// ۳۲ بایت تصادفی → Base64URL بدون padding → ۴۳ کاراکتر (همه در محدوده مجاز).
    /// </summary>
    public static string CreateCodeVerifier() =>
        Base64Url.Encode(RandomNumberGenerator.GetBytes(32));

    /// <summary>
    /// code_challenge = BASE64URL( SHA256( ASCII(code_verifier) ) )
    /// </summary>
    public static string ComputeChallengeS256(string codeVerifier)
    {
        var hash = SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier));
        return Base64Url.Encode(hash);
    }
}

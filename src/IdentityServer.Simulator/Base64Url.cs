namespace IdentityServer.Simulator;

/// <summary>
/// کدگذاری Base64URL طبق RFC 4648 (بدون padding، با - و _).
/// این رمزنگاری نیست؛ فقط یک تبدیل استاندارد است که در PKCE و توکن‌ها لازم می‌شود.
/// </summary>
public static class Base64Url
{
    public static string Encode(byte[] bytes) =>
        Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
}

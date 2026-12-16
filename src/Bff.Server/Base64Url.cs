namespace Bff.Server;

/// <summary>
/// کدگذاری Base64URL طبق RFC 4648. در مرحله ۳ برای Code Challenge هم استفاده می‌شود.
/// </summary>
public static class Base64Url
{
    public static string Encode(byte[] bytes) =>
        Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
}

namespace Bff.Server.Security;

public sealed class CsrfOptions
{
    public string AllowedOrigin { get; set; } = "";
    public string RequiredHeaderName { get; set; } = "X-Requested-With";
    public string RequiredHeaderValue { get; set; } = "";
}

/// <summary>
/// دفاع CSRF برای Endpointهای تغییردهنده (POST/PUT/DELETE) در BFF:
///   ۱) SameSite=Lax کوکی Session (لایه‌ی اول؛ در مرحله ۵)
///   ۲) هدر Origin باید دقیقاً Origin خود BFF باشد (مرورگر در درخواست‌های cross-site مقدار مهاجم را می‌فرستد)
///   ۳) هدر سفارشی X-Requested-With: BffClient (فرم ساده‌ی cross-site نمی‌تواند هدر سفارشی بفرستد؛
///      fetch با هدر سفارشی هم CORS preflight می‌دهد که BFF جوابش را نمی‌دهد)
/// اگر هر سه برقرار نباشد، درخواست قبل از رسیدن به Banking.Api رد می‌شود.
/// </summary>
public static class CsrfProtection
{
    public static string? Validate(HttpContext ctx, CsrfOptions options)
    {
        var origin = ctx.Request.Headers.Origin.ToString();
        if (string.IsNullOrEmpty(origin))
            return "csrf_origin_missing";

        if (!string.Equals(origin, options.AllowedOrigin, StringComparison.OrdinalIgnoreCase))
            return "csrf_origin_mismatch";

        var value = ctx.Request.Headers[options.RequiredHeaderName].ToString();
        if (!string.Equals(value, options.RequiredHeaderValue, StringComparison.Ordinal))
            return "csrf_header_missing";

        return null;
    }
}

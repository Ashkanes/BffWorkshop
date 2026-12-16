namespace Bff.Server;

/// <summary>
/// ساخت Query String با Percent-Encoding استاندارد (RFC 3986).
/// نکته: QueryHelpers.AddQueryString در ASP.NET Core مقادیر را encode نمی‌کند،
/// بنابراین اگر مقدار شامل &amp; یا # باشد URL می‌شکند. اینجا خودمان encode می‌کنیم.
/// </summary>
public static class UrlBuilder
{
    public static string WithQuery(string baseUrl, params (string Key, string? Value)[] values)
    {
        var parts = values
            .Where(v => v.Value is not null)
            .Select(v => $"{Uri.EscapeDataString(v.Key)}={Uri.EscapeDataString(v.Value!)}");

        var separator = baseUrl.Contains('?') ? "&" : "?";
        return baseUrl + separator + string.Join("&", parts);
    }
}

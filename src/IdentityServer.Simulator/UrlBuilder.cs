namespace IdentityServer.Simulator;

/// <summary>
/// ساخت Query String با Percent-Encoding استاندارد (RFC 3986).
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

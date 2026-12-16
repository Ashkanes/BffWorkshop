namespace Bff.Server.Options;

/// <summary>
/// تنظیمات اتصال BFF به IdP — از appsettings.json خوانده می‌شود
/// تا مقادیر hard-code نشوند.
/// </summary>
public sealed class IdentityProviderOptions
{
    public string Authority { get; set; } = "";
    public string ClientId { get; set; } = "";
    public string RedirectUri { get; set; } = "";
    public string Scopes { get; set; } = "openid profile";
}

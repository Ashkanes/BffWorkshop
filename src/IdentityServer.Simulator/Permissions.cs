using System.Text.Json.Serialization;
using IdentityServer.Simulator.Users;

namespace IdentityServer.Simulator.Permissions;

/// <summary>
/// کلید سرویس‌های داخلی (Banking.Api → IdP). فقط برای آموزش؛ در Production mTLS یا Client Credentials.
/// </summary>
public sealed class InternalApiOptions
{
    public string ServiceKey { get; set; } = "";
}

public sealed record PermissionCheckRequest(
    [property: JsonPropertyName("sub")] string Sub,
    [property: JsonPropertyName("permission")] string Permission,
    [property: JsonPropertyName("tokenVersion")] int TokenVersion);

public sealed record PermissionCheckResponse(
    [property: JsonPropertyName("allowed")] bool Allowed,
    [property: JsonPropertyName("reason")] string Reason);

/// <summary>
/// Permission Service: منبع حقیقت برای «چه کسی چه کاری می‌تواند بکند».
/// دو چیز را با هم چک می‌کند:
///   ۱) Permission فعلی کاربر (لیست Permissions در UserStore)
///   ۲) token_version داخل JWT با TokenVersion فعلی کاربر برابر باشد
/// اگر کاربر دسترسی‌اش عوض شود یا رمزش تغییر کند، TokenVersion بالا می‌رود و توکن‌های قدیمی باطل می‌شوند.
/// </summary>
public sealed class PermissionService(UserStore users)
{
    public PermissionCheckResponse Check(string sub, string permission, int tokenVersion)
    {
        var user = users.FindBySub(sub);
        if (user is null)
            return new PermissionCheckResponse(false, "unknown_user");

        if (user.TokenVersion != tokenVersion)
            return new PermissionCheckResponse(false, "token_version_mismatch");

        if (!user.Permissions.Contains(permission, StringComparer.Ordinal))
            return new PermissionCheckResponse(false, "missing_permission");

        return new PermissionCheckResponse(true, "ok");
    }
}

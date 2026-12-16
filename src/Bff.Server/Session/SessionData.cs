namespace Bff.Server.Session;

/// <summary>
/// مدل Session که فقط سمت سرور (IDistributedCache) نگه داشته می‌شود.
/// هیچ‌کدام از این فیلدها به مرورگر نمی‌روند؛ مرورگر فقط SessionId را در Cookie دارد.
/// </summary>
public sealed class SessionData
{
    public required string SessionId { get; set; }
    public required string UserId { get; set; }

    public required string AccessToken { get; set; }
    public required string RefreshToken { get; set; }
    public DateTimeOffset TokenExpiresAt { get; set; }

    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset LastActivityAt { get; set; }
    public DateTimeOffset AbsoluteExpiresAt { get; set; }
}

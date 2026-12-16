namespace Bff.Server.Session;

/// <summary>
/// تنظیمات Session (نام کلاس BffSessionOptions است تا با Microsoft.AspNetCore.Builder.SessionOptions اشتباه نشود).
/// </summary>
public sealed class BffSessionOptions
{
    /// <summary>
    /// پیشوند __Host- مرورگر را مجبور می‌کند Cookie را فقط روی HTTPS، Path=/ و بدون Domain بپذیرد.
    /// </summary>
    public string CookieName { get; set; } = "__Host-bff_session";

    /// <summary>اگر کاربر به این مدت فعالیت نکند، Session منقضی می‌شود.</summary>
    public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>سقف عمر Session، حتی اگر کاربر فعال باشد.</summary>
    public TimeSpan AbsoluteTimeout { get; set; } = TimeSpan.FromMinutes(60);
}

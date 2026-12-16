namespace IdentityServer.Simulator.Users;

/// <summary>
/// کاربر شبیه‌سازی‌شده. Password به‌صورت plain-text است — فقط برای آموزش!
/// در Production باید PasswordHash (مثلاً PBKDF2/Argon2) ذخیره شود.
/// </summary>
public sealed record SimUser(
    string Sub,            // شناسه پایدار کاربر (subject)
    string Username,
    string Password,
    string DisplayName,
    string[] Permissions,  // در مرحله ۷ برای Permission Service استفاده می‌شود
    int TokenVersion);     // در مرحله ۷ داخل JWT می‌رود و با تغییر دسترسی/رمز بالا می‌رود

public sealed class UserStore
{
    private readonly object _gate = new();

    private readonly Dictionary<string, SimUser> _byUsername =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["alice"] = new(
                Sub: "u-alice",
                Username: "alice",
                Password: "Passw0rd!",
                DisplayName: "Alice Ahmadi",
                Permissions: ["ReadAccount", "TransferMoney"],
                TokenVersion: 1),

            ["bob"] = new(
                Sub: "u-bob",
                Username: "bob",
                Password: "Passw0rd!",
                DisplayName: "Bob Bahrami",
                Permissions: ["ReadAccount"],
                TokenVersion: 1)
        };

    /// <summary>
    /// اعتبارسنجی ساده. مقایسه‌ی رمز عمداً Ordinal است تا رفتار ثابت و قابل دیباگ باشد.
    /// </summary>
    public SimUser? Validate(string username, string password)
    {
        lock (_gate)
        {
            if (!_byUsername.TryGetValue(username, out var user))
                return null;

            return string.Equals(user.Password, password, StringComparison.Ordinal) ? user : null;
        }
    }

    public SimUser? FindBySub(string sub)
    {
        lock (_gate)
            return _byUsername.Values.FirstOrDefault(u => u.Sub == sub);
    }

    /// <summary>
    /// افزایش TokenVersion کاربر (مثلاً بعد از تغییر دسترسی یا رمز).
    /// همه‌ی Access Tokenهای قدیمی این کاربر دیگر با نسخه‌ی فعلی هم‌خوان نیستند و رد می‌شوند.
    /// </summary>
    public SimUser? BumpTokenVersion(string sub)
    {
        lock (_gate)
        {
            var entry = FindEntry(sub);
            if (entry is null)
                return null;

            var updated = entry.Value.User with { TokenVersion = entry.Value.User.TokenVersion + 1 };
            _byUsername[entry.Value.Username] = updated;
            return updated;
        }
    }

    /// <summary>جایگزینی لیست Permissionهای کاربر (برای دموی Permission Service).</summary>
    public SimUser? SetPermissions(string sub, string[] permissions)
    {
        lock (_gate)
        {
            var entry = FindEntry(sub);
            if (entry is null)
                return null;

            var updated = entry.Value.User with { Permissions = permissions };
            _byUsername[entry.Value.Username] = updated;
            return updated;
        }
    }

    public object Snapshot()
    {
        lock (_gate)
        {
            return _byUsername.Values
                .OrderBy(u => u.Sub, StringComparer.Ordinal)
                .Select(u => new
                {
                    sub = u.Sub,
                    username = u.Username,
                    permissions = u.Permissions,
                    tokenVersion = u.TokenVersion
                })
                .ToArray();
        }
    }

    private (string Username, SimUser User)? FindEntry(string sub)
    {
        foreach (var kv in _byUsername)
            if (kv.Value.Sub == sub)
                return (kv.Key, kv.Value);

        return null;
    }
}

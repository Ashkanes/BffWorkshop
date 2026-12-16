using IdentityServer.Simulator.Authorization;

namespace IdentityServer.Simulator;

internal static class Pages
{
    public static string Home() => """
        <!doctype html>
        <html lang="fa" dir="rtl"><head><meta charset="utf-8"><title>IdentityServer.Simulator</title></head>
        <body style="font-family:Tahoma,sans-serif;padding:32px">
          <h1>IdentityServer.Simulator</h1>
          <p>این سرویس نقش Identity Provider را بازی می‌کند.</p>
          <ul>
            <li><code>GET /authorize</code> — شروع جریان Authorization Code + PKCE (S256)</li>
            <li><code>POST /authorize/login</code> — ارسال فرم ورود و صدور Code</li>
            <li><code>POST /token</code> — تبادل Code + بررسی PKCE و صدور توکن؛ <code>grant_type=refresh_token</code> با Rotation</li>
            <li><code>POST /revoke</code> — ابطال Refresh Token (Logout)</li>
            <li><code>GET /userinfo</code> — اطلاعات کاربر با Bearer Access Token</li>
            <li><code>POST /internal/permissions/check</code> — Permission Service برای سرویس‌های داخلی (X-Service-Key)</li>
            <li><code>GET /debug/state</code> — درخواست‌های در جریان و کدهای صادرشده</li>
            <li><code>GET /debug/tokens</code> — توکن‌های صادرشده (پیش‌نمایش)</li>
            <li><code>GET /debug/users</code> — کاربران، Permissionها و TokenVersion</li>
          </ul>
          <p>کاربران تست: <code>alice / Passw0rd!</code> و <code>bob / Passw0rd!</code></p>
        </body></html>
        """;

    public static string Login(PendingLoginRequest pending, string? error)
    {
        var errorHtml = error is null
            ? ""
            : $"""<p style="color:#b91c1c;font-size:13px;margin:8px 0">{error}</p>""";

        var statePreview = pending.State.Length > 12
            ? pending.State[..12] + "..."
            : pending.State;

        var challengePreview = pending.CodeChallenge is { Length: > 12 }
            ? pending.CodeChallenge[..12] + "..."
            : pending.CodeChallenge ?? "(none)";

        return $"""
        <!doctype html>
        <html lang="fa" dir="rtl"><head><meta charset="utf-8"><title>ورود — IdP</title></head>
        <body style="font-family:Tahoma,sans-serif;background:#f3f5f8;padding:40px">
          <form method="post" action="/authorize/login"
                style="max-width:380px;margin:0 auto;background:#fff;padding:24px;border-radius:12px;box-shadow:0 2px 12px rgba(0,0,0,.08)">
            <h1 style="font-size:18px;margin-top:0">ورود به IdP Simulator</h1>
            <p style="font-size:13px;color:#6b7280;margin:4px 0">client_id: <code>{pending.ClientId}</code></p>
            <p style="font-size:12px;color:#9ca3af;margin:4px 0">state: <code>{statePreview}</code></p>
            <p style="font-size:12px;color:#9ca3af;margin:4px 0">code_challenge: <code>{challengePreview}</code> ({pending.CodeChallengeMethod})</p>
            {errorHtml}
            <input type="hidden" name="request_id" value="{pending.RequestId}">
            <label style="display:block;margin-top:14px">نام کاربری
              <input name="username" value="alice" style="width:100%;padding:6px;margin-top:4px">
            </label>
            <label style="display:block;margin-top:12px">رمز عبور
              <input name="password" type="password" value="Passw0rd!" style="width:100%;padding:6px;margin-top:4px">
            </label>
            <button type="submit" style="margin-top:18px;width:100%;padding:8px">ورود</button>
          </form>
        </body></html>
        """;
    }
}

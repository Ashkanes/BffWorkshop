using System.Net;

namespace Bff.Server;

internal static class Pages
{
    public static string Error(string error, string? description) => $"""
        <!doctype html>
        <html lang="fa" dir="rtl"><head><meta charset="utf-8"><title>خطا — BFF</title></head>
        <body style="font-family:Tahoma,sans-serif;background:#f3f5f8;padding:40px">
          <div style="max-width:640px;margin:0 auto;background:#fff;padding:24px;border-radius:12px">
            <h1 style="font-size:18px;margin-top:0;color:#b91c1c">Login ناموفق</h1>
            <p style="font-size:13px">error: <code>{WebUtility.HtmlEncode(error)}</code></p>
            <p style="font-size:13px">description: <code>{WebUtility.HtmlEncode(description ?? "")}</code></p>
            <p><a href="/login">تلاش دوباره</a></p>
          </div>
        </body></html>
        """;
}

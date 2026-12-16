# BFF Workshop (تا مرحله ۸)

پروژه آموزشی پیاده‌سازی BFF از صفر با ASP.NET Core 8.

> هشدار: تمام کدها، کلیدها و رمزها صرفاً آموزشی‌اند و برای Production مناسب نیستند.

## ساختار

```
BffWorkshop/
├─ global.json                       (قفل روی .NET SDK 8)
├─ BffWorkshop.sln
└─ src/
   ├─ Bff.Server/                    Backend For Frontend  → https://localhost:7001
   │  └─ wwwroot/index.html          Client (HTML/JS ساده)
   ├─ IdentityServer.Simulator/      شبیه‌ساز IdP          → https://localhost:7002
   └─ Banking.Api/                   API بانکی آزمایشی     → https://localhost:7003
```

## اجرا

سه ترمینال جدا باز کنید:

```powershell
dotnet run --project src/Bff.Server
dotnet run --project src/IdentityServer.Simulator
dotnet run --project src/Banking.Api
```

سپس:

- Client: https://localhost:7001
- IdP: https://localhost:7002
- `https://localhost:7003/api/health` — سلامت Banking.Api (بدون توکن)

## وضعیت مرحله‌ها

- [x] مرحله ۱ — ساخت Solution و پروژه‌ها، اجرای ساده
- [x] مرحله ۲ — Login ساده در IdP و Authorization Code
- [x] مرحله ۳ — PKCE (S256) و بررسی در Token Endpoint
- [x] مرحله ۴ — BFF Callback و تبادل Code با Token (HttpClient)
- [x] مرحله ۵ — Session در IDistributedCache و Cookie (HttpOnly/Secure/SameSite)
- [x] مرحله ۶ — فراخوانی Banking.Api و اعتبارسنجی JWT
- [x] مرحله ۷ — Permission Service، Token Version و انتقال وجه با محافظت CSRF
- [x] مرحله ۸ — Refresh Token Rotation، تازه‌سازی خودکار توکن در BFF و Logout کامل

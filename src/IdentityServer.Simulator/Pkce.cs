using System.Security.Cryptography;
using System.Text;

namespace IdentityServer.Simulator;

/// <summary>
/// سمت IdP: بررسی code_challenge و code_verifier طبق RFC 7636 (فقط S256).
/// </summary>
public static class Pkce
{
    // BASE64URL(SHA256(...)) همیشه ۳۲ بایت → ۴۳ کاراکتر بدون padding است.
    private const int S256ChallengeLength = 43;

    public static bool IsValidS256Challenge(string? challenge) =>
        challenge is { Length: S256ChallengeLength } &&
        challenge.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    /// <summary>
    /// verifier را هش می‌کند و با challenge مقایسه می‌کند.
    /// مقایسه با FixedTimeEquals انجام می‌شود تا Timing Attack ممکن نباشد.
    /// </summary>
    public static bool VerifyS256(string codeVerifier, string codeChallenge)
    {
        // RFC 7636: طول verifier بین ۴۳ و ۱۲۸ کاراکتر است
        if (codeVerifier.Length is < 43 or > 128)
            return false;

        var computed = Base64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier)));

        return CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(computed),
            Encoding.ASCII.GetBytes(codeChallenge));
    }
}

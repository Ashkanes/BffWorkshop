namespace IdentityServer.Simulator.Clients;

/// <summary>
/// کلاینتی که اجازه دارد با این IdP حرف بزند.
/// RedirectUri باید دقیقاً (byte-for-byte) با مقدار ثبت‌شده برابر باشد.
/// </summary>
public sealed record SimClient(
    string ClientId,
    string RedirectUri,
    string[] Scopes);

public sealed class ClientRegistry
{
    private readonly Dictionary<string, SimClient> _clients = new(StringComparer.Ordinal)
    {
        ["bff-client"] = new SimClient(
            ClientId: "bff-client",
            RedirectUri: "https://localhost:7001/signin-oidc",
            Scopes: ["openid", "profile", "banking.read", "banking.transfer"])
    };

    public SimClient? Find(string clientId) => _clients.GetValueOrDefault(clientId);
}

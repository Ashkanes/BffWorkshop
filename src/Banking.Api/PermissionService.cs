using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Options;

namespace Banking.Api;

public sealed class PermissionServiceOptions
{
    public string BaseUrl { get; set; } = "";
    public string ServiceKey { get; set; } = "";
}

public sealed record PermissionCheckRequest(
    [property: JsonPropertyName("sub")] string Sub,
    [property: JsonPropertyName("permission")] string Permission,
    [property: JsonPropertyName("tokenVersion")] int TokenVersion);

public sealed record PermissionCheckResponse(
    [property: JsonPropertyName("allowed")] bool Allowed,
    [property: JsonPropertyName("reason")] string Reason);

public sealed record PermissionDecision(bool Allowed, string Reason);

public sealed class PermissionServiceException(string message) : Exception(message);

/// <summary>
/// کلاینت Permission Service مستقر در IdP (درخواست سرور-به-سرور با X-Service-Key).
/// Banking.Api تصمیم دسترسی را خودش نمی‌گیرد؛ از منبع حقیقت (Permission Service) می‌پرسد.
/// </summary>
public sealed class PermissionService(HttpClient http, IOptions<PermissionServiceOptions> options, ILogger<PermissionService> logger)
{
    public async Task<PermissionDecision> CheckAsync(string sub, int tokenVersion, string permission, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/internal/permissions/check");
        request.Headers.Add("X-Service-Key", options.Value.ServiceKey);
        request.Content = JsonContent.Create(new PermissionCheckRequest(sub, permission, tokenVersion));

        using var response = await http.SendAsync(request, ct);
        var body = await response.Content.ReadAsStringAsync(ct);

        if (!response.IsSuccessStatusCode)
        {
            logger.LogWarning("[Banking.Api] Permission Service returned HTTP {Status}", (int)response.StatusCode);
            throw new PermissionServiceException($"permission service returned HTTP {(int)response.StatusCode}");
        }

        var result = JsonSerializer.Deserialize<PermissionCheckResponse>(body)
            ?? throw new PermissionServiceException("permission service returned an empty body");

        logger.LogInformation(
            "[Banking.Api] Permission check: sub={Sub} permission={Permission} tokenVersion={TokenVersion} -> allowed={Allowed} reason={Reason}",
            sub, permission, tokenVersion, result.Allowed, result.Reason);

        return new PermissionDecision(result.Allowed, result.Reason);
    }
}

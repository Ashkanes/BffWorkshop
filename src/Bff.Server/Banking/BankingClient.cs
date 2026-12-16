using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Bff.Server.Banking;

public sealed class BankingApiOptions
{
    public string BaseUrl { get; set; } = "";
}

public sealed record AccountResponse(
    [property: JsonPropertyName("owner")] string Owner,
    [property: JsonPropertyName("accountNumber")] string AccountNumber,
    [property: JsonPropertyName("currency")] string Currency,
    [property: JsonPropertyName("balance")] decimal Balance,
    [property: JsonPropertyName("sub")] string Sub);

public sealed record TransferRequest(
    [property: JsonPropertyName("toAccountNumber")] string ToAccountNumber,
    [property: JsonPropertyName("amount")] decimal Amount);

public sealed record TransferResult(
    [property: JsonPropertyName("fromAccountNumber")] string FromAccountNumber,
    [property: JsonPropertyName("toAccountNumber")] string ToAccountNumber,
    [property: JsonPropertyName("amount")] decimal Amount,
    [property: JsonPropertyName("currency")] string Currency,
    [property: JsonPropertyName("newBalance")] decimal NewBalance);

public sealed class BankingApiException(string error, string description, int statusCode)
    : Exception($"Banking.Api returned {statusCode}: {error} ({description})")
{
    public string Error { get; } = error;
    public string ErrorDescription { get; } = description;
    public int StatusCode { get; } = statusCode;
}

/// <summary>
/// ارتباط BFF با Banking.Api.
/// Access Token فقط از Session سمت سرور گرفته می‌شود و در هدر Authorization قرار می‌گیرد؛
/// مرورگر هیچ‌وقت این هدر را نمی‌بیند.
/// </summary>
public sealed class BankingClient(HttpClient http, ILogger<BankingClient> logger)
{
    public async Task<AccountResponse> GetAccountAsync(string accessToken, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/account");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

        logger.LogInformation("[BFF] GET {BaseAddress}api/account (Authorization: Bearer <access_token from session>)",
            http.BaseAddress);

        using var response = await http.SendAsync(request, ct);
        var body = await ReadBodyOrThrowAsync(response, ct);

        var account = JsonSerializer.Deserialize<AccountResponse>(body)
            ?? throw new InvalidOperationException("Banking.Api returned an empty body.");

        logger.LogInformation("[BFF] Banking.Api /api/account OK: owner={Owner} balance={Balance}", account.Owner, account.Balance);
        return account;
    }

    public async Task<TransferResult> TransferAsync(string accessToken, string toAccountNumber, decimal amount, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/transfer");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        request.Content = JsonContent.Create(new TransferRequest(toAccountNumber, amount));

        var last4 = toAccountNumber.Length <= 4 ? toAccountNumber : toAccountNumber[^4..];
        logger.LogInformation(
            "[BFF] POST {BaseAddress}api/transfer amount={Amount} to=...{Last4} (Authorization: Bearer <access_token from session>)",
            http.BaseAddress, amount, last4);

        using var response = await http.SendAsync(request, ct);
        var body = await ReadBodyOrThrowAsync(response, ct);

        var result = JsonSerializer.Deserialize<TransferResult>(body)
            ?? throw new InvalidOperationException("Banking.Api returned an empty body.");

        logger.LogInformation("[BFF] Banking.Api /api/transfer OK: amount={Amount} {Currency} newBalance={NewBalance}",
            result.Amount, result.Currency, result.NewBalance);
        return result;
    }

    private async Task<string> ReadBodyOrThrowAsync(HttpResponseMessage response, CancellationToken ct)
    {
        var body = await response.Content.ReadAsStringAsync(ct);
        if (response.IsSuccessStatusCode)
            return body;

        var error = "banking_api_error";
        var description = body;

        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("error", out var e)) error = e.GetString() ?? error;
            if (doc.RootElement.TryGetProperty("error_description", out var d)) description = d.GetString() ?? "";
        }
        catch (JsonException) { }

        logger.LogWarning("[BFF] Banking.Api error: status={Status} error={Error}", (int)response.StatusCode, error);
        throw new BankingApiException(error, description, (int)response.StatusCode);
    }
}

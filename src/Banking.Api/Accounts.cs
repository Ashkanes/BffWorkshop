namespace Banking.Api;

public sealed record Account(string Owner, string AccountNumber, string Currency, decimal Balance);

public sealed record TransferOutcome(bool Success, string? Error, Account? FromAccount, Account? ToAccount);

/// <summary>داده‌های آزمایشی بانک — در Production جای این کلاس دیتابیس است.</summary>
public sealed class AccountStore
{
    private readonly object _gate = new();

    private readonly Dictionary<string, Account> _bySub = new(StringComparer.Ordinal)
    {
        ["u-alice"] = new("Alice Ahmadi", "IR12-0001-0002-0003", "IRR", 25_000_000m),
        ["u-bob"] = new("Bob Bahrami", "IR12-0009-0008-0007", "IRR", 7_500_000m)
    };

    public Account? FindBySub(string sub)
    {
        lock (_gate)
            return _bySub.GetValueOrDefault(sub);
    }

    /// <summary>انتقال اتمیک در حافظه؛ در Production این عملیات در دیتابیس با تراکنش انجام می‌شود.</summary>
    public TransferOutcome Transfer(string fromSub, string toAccountNumber, decimal amount)
    {
        lock (_gate)
        {
            if (!_bySub.TryGetValue(fromSub, out var sourceAccount))
                return new TransferOutcome(false, "account_not_found", null, null);

            if (amount <= 0)
                return new TransferOutcome(false, "invalid_amount", null, null);

            if (string.Equals(sourceAccount.AccountNumber, toAccountNumber, StringComparison.Ordinal))
                return new TransferOutcome(false, "same_account", null, null);

            var toEntry = _bySub.FirstOrDefault(kv =>
                string.Equals(kv.Value.AccountNumber, toAccountNumber, StringComparison.Ordinal));

            if (toEntry.Value is null)
                return new TransferOutcome(false, "destination_not_found", null, null);

            if (sourceAccount.Balance < amount)
                return new TransferOutcome(false, "insufficient_funds", null, null);

            var updatedFrom = sourceAccount with { Balance = sourceAccount.Balance - amount };
            var updatedTo = toEntry.Value with { Balance = toEntry.Value.Balance + amount };

            _bySub[fromSub] = updatedFrom;
            _bySub[toEntry.Key] = updatedTo;

            return new TransferOutcome(true, null, updatedFrom, updatedTo);
        }
    }
}

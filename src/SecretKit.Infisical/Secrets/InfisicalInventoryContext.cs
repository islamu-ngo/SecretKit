namespace SecretKit.Infisical.Internal.Secrets;

internal sealed class InfisicalInventoryContext(InfisicalInventorySelection selection, InfisicalOperationBudget budget)
{
    internal InfisicalInventorySelection Selection { get; } = selection;
    internal InfisicalOperationBudget Budget { get; } = budget;
    internal int RemainingBytes { get; private set; } = selection.MaximumResponseBytes;
    internal int RemainingRequests { get; private set; } = selection.MaximumRequests;
    internal bool ByteLimitExceeded { get; private set; }
    internal List<InfisicalInventoryEntry> Entries { get; } = [];
    internal List<InfisicalInventoryImportGroup> Groups { get; } = [];
    internal HashSet<InfisicalInventoryIncompleteReason> Reasons { get; } = [];
    internal HashSet<string> ResourceIds { get; } = new(StringComparer.Ordinal);

    internal bool TryBeginRequest()
    {
        Budget.Check();
        if (RemainingRequests == 0)
        {
            Reasons.Add(InfisicalInventoryIncompleteReason.RequestLimit);
            return false;
        }
        RemainingRequests--;
        return true;
    }

    internal bool ConsumeBytes(int count)
    {
        if (count > RemainingBytes)
        {
            MarkByteLimit();
            return false;
        }
        RemainingBytes -= count;
        return true;
    }

    internal void MarkByteLimit()
    {
        ByteLimitExceeded = true;
        Reasons.Add(InfisicalInventoryIncompleteReason.ByteLimit);
        RemainingBytes = 0;
    }
}

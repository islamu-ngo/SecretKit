using SecretKit.Core;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical.Internal.Secrets;

internal sealed class BulkSecretOperation(InfisicalConnection connection, InfisicalBulkOperation operation,
    InfisicalBulkUpdateMode mode = InfisicalBulkUpdateMode.FailOnNotFound)
{
    private readonly HttpMethod _method = operation switch
    {
        InfisicalBulkOperation.Create => HttpMethod.Post,
        InfisicalBulkOperation.Update => HttpMethod.Patch,
        InfisicalBulkOperation.Delete => HttpMethod.Delete,
        _ => throw new ArgumentOutOfRangeException(nameof(operation))
    };

    internal async ValueTask<SecretOutcome<InfisicalBulkObservation>> ExecuteAsync(SecretReference target,
        IReadOnlyList<InfisicalBulkSecret> inputs, InfisicalNativeAuthority authority, InfisicalBulkReceipt receipt,
        CancellationToken cancellationToken)
    {
        connection.Admission.Check(cancellationToken);
        return await InfisicalOperationBudget.RunWithBudgetAsync(connection.Timing.Timeout, connection.Timing.Clock,
            InfisicalOperation.Native, budget => DispatchAsync(target, inputs, authority, receipt, budget),
            () => receipt?.Envelope.Evidence ?? DispatchEvidence.NotDispatched,
            shutdown: connection.Admission.Shutdown, caller: cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<SecretOutcome<InfisicalBulkObservation>> DispatchAsync(SecretReference target,
        IReadOnlyList<InfisicalBulkSecret> inputs, InfisicalNativeAuthority authority, InfisicalBulkReceipt receipt,
        OperationBudget budget)
    {
        ArgumentNullException.ThrowIfNull(inputs);
        budget.Check();
        if (!Enum.IsDefined(mode) || receipt is null || target?.Address is not InfisicalBulkAddress address ||
            !connection.Dispatch.NativeTargetValid(target, authority, receipt.Envelope))
            return SecretOutcome<InfisicalBulkObservation>.Failure(new SecretError(SecretErrorCode.Invalid));

        if (InfisicalBulkReceipt.Snapshot(inputs) is not { Length: > 0 } owned || HasDuplicates(owned))
            return SecretOutcome<InfisicalBulkObservation>.Failure(new SecretError(SecretErrorCode.Invalid));

        var materials = new SecretMaterial?[owned.Length];
        try
        {
            if (CopyInputs(address, owned, materials, budget) is { } error)
                return SecretOutcome<InfisicalBulkObservation>.Failure(new SecretError(error));
            if (!receipt.Claim(connection, target, owned, operation, mode))
                return SecretOutcome<InfisicalBulkObservation>.Failure(new SecretError(SecretErrorCode.Invalid));
            return await ReadBulkAcknowledgementAsync(target, _method,
                BulkSecretPayload.Serialize(address, owned, materials, _method, mode),
                authority, receipt, budget,
                read => ObserveBulkAcknowledgement(read, address, owned, receipt)).ConfigureAwait(false);
        }
        finally
        {
            BulkSecretPayload.DisposeMaterials(materials);
        }
    }

    private static bool HasDuplicates(InfisicalBulkSecret[] inputs) =>
        inputs.Select(input => (input.Key.ToUpperInvariant(), input.Type)).Distinct().Count() != inputs.Length ||
        inputs.Select(input => ((input.NewName ?? input.Key).ToUpperInvariant(), input.Type)).Distinct().Count() != inputs.Length;

    private SecretErrorCode? CopyInputs(InfisicalBulkAddress address, InfisicalBulkSecret[] inputs,
        SecretMaterial?[] materials, OperationBudget budget)
    {
        long remaining = connection.Transport.RequestLimit;
        for (int index = 0; index < inputs.Length; index++)
        {
            budget.Check();
            InfisicalBulkSecret input = inputs[index];
            remaining -= FieldLength(input);
            if (remaining < 0) return SecretErrorCode.RequestTooLarge;
            // Responses cannot identify row paths, so correlation must stay within the selected folder.
            if (input.SecretPath is not null && input.SecretPath != address.Folder)
                return SecretErrorCode.UnsupportedContract;
            if (!Admits(input)) return SecretErrorCode.Invalid;
            if (input.Material is null) continue;
            remaining -= input.Material.GetUtf8ByteCount();
            if (remaining < 0) return SecretErrorCode.RequestTooLarge;
            materials[index] = input.Material.Copy();
        }
        return null;
    }

    private static long FieldLength(InfisicalBulkSecret input) =>
        input.Key.Length + Length(input.NewName) + Length(input.Comment) +
        Length(input.SecretPath) + Length(input.ReminderNote) +
        (input.Metadata?.Sum(item => (long)item.Key.Length + Length(item.Value)) ?? 0) +
        (input.TagIds?.Sum(id => (long)id.Length) ?? 0) +
        (input.CreationMetadata?.Sum(pair => (long)pair.Key.Length + pair.Value.Length) ?? 0);

    private static int Length(string? text) => text?.Length ?? 0;

    private bool Admits(InfisicalBulkSecret input) => operation switch
    {
        InfisicalBulkOperation.Create => input.Material is not null && input.Type == InfisicalSecretType.Shared &&
            !HasUpdateFields(input),
        InfisicalBulkOperation.Update => input.CreationMetadata is null && input.Type == InfisicalSecretType.Shared,
        InfisicalBulkOperation.Delete => IsSelectorOnly(input),
        _ => false
    };

    private static bool HasUpdateFields(InfisicalBulkSecret input) =>
        input.NewName is not null || input.SecretPath is not null || input.ReminderNote is not null ||
        input.ReminderRepeatDays is not null || input.ClearReminder != InfisicalReminderClearFields.None;

    private static bool IsSelectorOnly(InfisicalBulkSecret input) =>
        !HasUpdateFields(input) && input.Material is null && input.Comment is null && input.Metadata is null &&
        input.TagIds is null && input.SkipMultilineEncoding is null && input.CreationMetadata is null;

    private SecretOutcome<InfisicalBulkObservation> ObserveBulkAcknowledgement(BulkRead read,
        InfisicalBulkAddress address, InfisicalBulkSecret[] owned, InfisicalBulkReceipt receipt)
    {
        BulkAcknowledgement root = read.Acknowledgement;
        if (root.HasApproval)
            return ObserveApproval(root, address, owned.Length, receipt);
        if (root.Secrets is not { } items)
            return SecretOutcome<InfisicalBulkObservation>.Failure(new SecretError(SecretErrorCode.UncertainResponse));

        var seen = new HashSet<int>();
        // Preserve each admitted row before checking publication cancellation. Later rows can still fail.
        for (int row = 0; row < items.Length; row++)
        {
            if (read.FirstDuplicateRow == row || items[row]?.Value is not { } item ||
                !RecordRow(item, address, owned, receipt, seen))
                return SecretOutcome<InfisicalBulkObservation>.Failure(new SecretError(SecretErrorCode.UncertainResponse));
        }
        var result = new InfisicalBulkObservation(receipt.Items, null);
        if (result.AllApplied) connection.Receipts.Record(receipt.Envelope, DispatchEvidence.Applied);
        return SecretOutcome<InfisicalBulkObservation>.Success(result);
    }

    private SecretOutcome<InfisicalBulkObservation> ObserveApproval(BulkAcknowledgement root,
        InfisicalBulkAddress address, int count, InfisicalBulkReceipt receipt)
    {
        if (root.Approval is not { } approval || root.HasSecrets ||
            !Guid.TryParse(approval.Id, out _) || address.FolderId is null ||
            approval.FolderId != address.FolderId || !Guid.TryParse(approval.PolicyId, out _) ||
            approval.HasMergedField && approval.HasMerged is not false)
            return SecretOutcome<InfisicalBulkObservation>.Failure(new SecretError(SecretErrorCode.UncertainResponse));
        connection.Receipts.Record(receipt.Envelope, DispatchEvidence.Pending);
        for (int index = 0; index < count; index++)
            receipt.RecordItem(index, DispatchEvidence.Pending, null);
        return SecretOutcome<InfisicalBulkObservation>.Success(new(receipt.Items, approval.Id));
    }

    private static bool RecordRow(StaticAppliedEvidence item, InfisicalBulkAddress address,
        InfisicalBulkSecret[] owned, InfisicalBulkReceipt receipt, HashSet<int> seen)
    {
        int index = Array.FindIndex(owned, input => Matches(input, item));
        if (index < 0 || !seen.Add(index) ||
            item.Workspace != address.ProjectId || item.Environment != address.Environment ||
            item.HasSecretPath && item.SecretPath != address.Folder ||
            item.Version.PositiveInt32 is not { } version)
            return false;
        receipt.RecordItem(index, DispatchEvidence.Applied, version.ToString(System.Globalization.CultureInfo.InvariantCulture));
        return true;
    }

    private static bool Matches(InfisicalBulkSecret input, StaticAppliedEvidence item) =>
        (input.NewName ?? input.Key) == item.SecretKey &&
        (input.Type == InfisicalSecretType.Shared ? "shared" : "personal") == item.Type;

    private sealed record BulkRead(BulkAcknowledgement Acknowledgement, int? FirstDuplicateRow);

    private ValueTask<SecretOutcome<InfisicalBulkObservation>> ReadBulkAcknowledgementAsync(SecretReference target,
        HttpMethod method, Func<int, SecretOutcome<byte[]>> serialize, InfisicalNativeAuthority authority,
        InfisicalBulkReceipt receipt, OperationBudget budget,
        Func<BulkRead, SecretOutcome<InfisicalBulkObservation>> observe) =>
        connection.Dispatch.NativeResponseAsync(target, new() { Method = method }, serialize, authority, receipt.Envelope,
            (request, dispatchBudget) => connection.Dispatch.ReadResponseAsync<BulkRead, InfisicalBulkObservation>(request, dispatchBudget,
                async (response, limit, token) =>
                {
                    var rows = new JsonRowEvidence("secrets");
                    BulkAcknowledgement? acknowledgement;
                    if (method == HttpMethod.Post)
                        acknowledgement = await WireMaterialScope.ReadAcknowledgementAsync(response, limit,
                            BulkWireContext.Default.CreateManySecretsV4Result, token, rows: rows).ConfigureAwait(false);
                    else if (method == HttpMethod.Patch)
                        acknowledgement = await WireMaterialScope.ReadAcknowledgementAsync(response, limit,
                            BulkWireContext.Default.UpdateManySecretsV4Result, token, rows: rows).ConfigureAwait(false);
                    else
                        acknowledgement = await WireMaterialScope.ReadAcknowledgementAsync(response, limit,
                            BulkWireContext.Default.DeleteManySecretsV4Result, token, rows: rows).ConfigureAwait(false);
                    return acknowledgement is null ? null : new(acknowledgement, rows.FirstDuplicateRow);
                }, observe, receipt.Envelope, target, authority.Tokens, receipt, typedResponse: true), budget);
}

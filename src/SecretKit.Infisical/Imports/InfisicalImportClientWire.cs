using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Internal;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical;

public sealed partial class InfisicalImportClient
{
    private ValueTask<SecretOutcome<TResult>> ReadImportAsync<TWire, TResult>(
        SecretReference target, InfisicalNativeOperation operation, Func<int, SecretOutcome<byte[]>>? payload,
        InfisicalNativeAuthority? authority, MutationReceipt? receipt, JsonTypeInfo<TWire> metadata,
        Func<TWire, TResult> project, CancellationToken cancellationToken)
        where TWire : class, IWireResponse where TResult : class =>
        InfisicalOperationBudget.RunWithBudgetAsync(_timing.Timeout, _timing.Clock, InfisicalOperation.Native,
            operationBudget => _dispatch.NativeResponseAsync(target, operation, payload, authority, receipt,
            (request, budget) => _dispatch.ReadResponseAsync<TResult>(request, budget, async (response, limit, token) =>
            {
                TWire? wire = await WireMaterialScope.ReadAsync(response, limit, metadata, token).ConfigureAwait(false);
                if (wire is null) return null;
                TResult result = project(wire);
                // Configuration acknowledgement is not destination application or intended delivery.
                if (receipt is not null) _receipts.Record(receipt, DispatchEvidence.Applied);
                budget.Check();
                return result;
            }, receipt, target, authority?.Tokens, typedResponse: true), operationBudget),
            () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
            shutdown: _admission.Shutdown, caller: cancellationToken);
}

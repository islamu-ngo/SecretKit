using System.Runtime.CompilerServices;
using System.Threading.Channels;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Security.KeyVault.Secrets;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Internal;

internal sealed class AzureMutationCoordinator : HttpPipelineSynchronousPolicy
{
    private readonly MutationReceiptIssuer _issuer;
    private readonly AzureSecretCoordinates coordinates;
    private readonly ConditionalWeakTable<MutationReceipt, SecretReference> _spent = new();
    // Borrow the single SDK write client for one operation, including settlement.
    // This queues waiters, not work: there is no worker or disposable wait handle.
    private readonly Channel<SecretClient> _available = Channel.CreateBounded<SecretClient>(1);
    private AzureMutationContext? _next;

    internal AzureMutationCoordinator(Uri vault, TokenCredential credential, SecretClientOptions options,
        MutationReceiptIssuer issuer, int maximum, AzureSecretCoordinates coordinates)
    {
        _issuer = issuer;
        this.coordinates = coordinates;
        options.AddPolicy(this, HttpPipelinePosition.PerCall);
        options.AddPolicy(new AzureEmptyTagsPolicy(maximum), HttpPipelinePosition.PerCall);
        _available.Writer.TryWrite(new SecretClient(vault, credential, options));
    }

    internal bool TryAdmit(MutationReceipt receipt, SecretReference target) =>
        _issuer.Owns(receipt) && receipt.IsFor(target) && receipt.Evidence == DispatchEvidence.NotDispatched &&
        _spent.TryAdd(receipt, target);

    internal async ValueTask<Turn> EnterAsync(AzureMutationContext context, CancellationToken cancellationToken)
    {
        var client = await _available.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
        _next = context;
        return new Turn(this, client);
    }

    public override void OnSendingRequest(HttpMessage message)
    {
        // Only the private write client has this policy. Transfer once; the SDK's
        // body-free challenge and authenticated send use the same bound message.
        var context = Interlocked.Exchange(ref _next, null) ??
            throw new InvalidOperationException("Missing mutation binding.");
        message.SetProperty(typeof(AzureMutationContext), context);
    }

    internal sealed class Turn(AzureMutationCoordinator owner, SecretClient client) : IDisposable
    {
        internal SecretClient Client { get; } = client;
        private AzureMutationCoordinator? _owner = owner;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _owner, null) is not { } lane) return;
            lane._next = null;
            if (!lane._available.Writer.TryWrite(Client))
                throw new InvalidOperationException("Mutation client was already returned.");
        }
    }

    internal async ValueTask<SecretOutcome<T>> MutateNativeAsync<T>(SecretReference target, MutationReceipt receipt,
        bool exactVersion, AzureSetSecretPrecondition precondition, RequestMethod method,
        Func<AzureSecretAddress, string> path, Func<SecretClient, AzureSecretAddress, Task<T>> execute,
        CancellationToken cancellationToken, bool pending = false, bool clearTags = false) where T : notnull
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(receipt);
        if (!coordinates.NativeTarget(target, out var address) || !this.TryAdmit(receipt, target))
        {
            return SecretOutcome<T>.Failure(new SecretError(SecretErrorCode.Invalid));
        }
        cancellationToken.ThrowIfCancellationRequested();
        if (!Enum.IsDefined(precondition))
        {
            return SecretOutcome<T>.Failure(new SecretError(SecretErrorCode.Invalid));
        }
        if (exactVersion != (address.Version is not null) || precondition != AzureSetSecretPrecondition.None)
        {
            return SecretOutcome<T>.Failure(new SecretError(SecretErrorCode.Unsupported));
        }
        using var context = new AzureMutationContext(receipt, target, path(address), method, clearTags);
        try
        {
            using var turn = await this.EnterAsync(context, cancellationToken).ConfigureAwait(false);
            var result = await execute(turn.Client, address).ConfigureAwait(false);
            _issuer.Record(receipt, pending ? DispatchEvidence.Pending : DispatchEvidence.Applied);
            cancellationToken.ThrowIfCancellationRequested();
            return SecretOutcome<T>.Success(result);
        }
        catch (OperationCanceledException error) when (AzureFailureClassification.CanTranslate(error))
        {
            throw new OperationCanceledException(cancellationToken);
        }
        catch (Exception exception) when (AzureFailureClassification.CanTranslate(exception))
        {
            cancellationToken.ThrowIfCancellationRequested();

            return SecretOutcome<T>.Failure(AzureOperationFailure.MutationFailure(receipt, context, exception));
        }
    }
}

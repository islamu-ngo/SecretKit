using System.Net;
using Azure;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.ResourceManager;
using SecretKit.Core;
using SecretKit.Internal;

namespace SecretKit.AzureKeyVault.Management.Internal;

// One issuer and ARM pipeline per root. Every route, deadline and receipt claim remains local to a call.
internal sealed class AdministrationContext
{
    internal static readonly ArmEnvironment Cloud = ArmEnvironment.AzurePublicCloud;
    private readonly ArmClient _client;
    private readonly HttpPipelineTransport _transport;
    private readonly int _maximumBytes;
    internal TimeSpan Timeout { get; }
    internal TimeProvider Time { get; }
    private readonly SecretAuthority _authority = new();

    internal AdministrationContext(TokenCredential administrativeCredential, HttpPipelineTransport transport,
        int maximumResponseBytes, TimeSpan? timeout, TimeProvider? timeProvider)
    {
        ArgumentNullException.ThrowIfNull(administrativeCredential);
        ArgumentNullException.ThrowIfNull(transport);
        if (!TransferLimits.IsValidByteBudget(maximumResponseBytes))
        {
            throw new ArgumentOutOfRangeException(nameof(maximumResponseBytes));
        }

        _transport = transport;
        _maximumBytes = maximumResponseBytes;
        Timeout = timeout ?? TimeSpan.FromSeconds(30);
        if (Timeout <= TimeSpan.Zero || Timeout > TimeSpan.FromMinutes(2))
        {
            throw new ArgumentOutOfRangeException(nameof(timeout));
        }

        Time = timeProvider ?? TimeProvider.System;
        _client = CreateClient(administrativeCredential, transport);
    }

    internal ManagementReceipt CreateReceipt(ManagementScope scope, ManagementMutation operation) =>
        new(_authority, scope, operation);

    private ControlledTransport Route(ArmCallTarget target, RequestMethod method, int[] statuses,
        ManagementReceipt? receipt = null) =>
        new(_transport, Cloud.Endpoint, target.Path, method, target.Contract.ApiVersion, statuses, _maximumBytes, receipt);

    private static ArmClient CreateClient(TokenCredential credential, HttpPipelineTransport transport)
    {
        var options = new ArmClientOptions
        {
            Environment = Cloud,
            Transport = new AzureCallPipeline(transport)
        };
        options.Diagnostics.IsLoggingEnabled = false;
        options.Diagnostics.IsLoggingContentEnabled = false;
        options.Diagnostics.IsDistributedTracingEnabled = false;
        options.Retry.MaxRetries = 0;
        options.AddPolicy(new AzureCallPipeline.CapturePolicy(), HttpPipelinePosition.PerCall);
        return new ArmClient(credential, null, options);
    }

    internal async ValueTask<SecretOutcome<T>> Read<T>(ArmCallTarget target, Func<ArmClient, CancellationToken, Task<T>> read,
        CancellationToken cancellationToken, int[]? statuses = null,
        RequestMethod? method = null, AzureDiagnosticOperation diagnostic = AzureDiagnosticOperation.AdministrativeRead) where T : notnull
    {
        using var observation = new AzureManagementDiagnostics.Observation(diagnostic, Time, cancellationToken);
        return await ManagementDeadline.RunAsync<T>(Timeout, Time, async deadline =>
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token1: cancellationToken, token2: deadline.Token);
            cancellationToken.ThrowIfCancellationRequested();
            var transport = Route(target, method ?? RequestMethod.Get, statuses ?? [200]);
            T? value = default;
            try
            {
                using (AzureCallPipeline.Bind(transport))
                    value = await read(_client, linked.Token).ConfigureAwait(false);
                cancellationToken.ThrowIfCancellationRequested();
                if (transport.LastStatus == HttpStatusCode.NoContent)
                {
                    return observation.Record(SecretOutcome<T>.Failure(new SecretError(SecretErrorCode.Absent)));
                }

                return observation.Record(SecretOutcome<T>.Success(value));
            }
            catch (OperationCanceledException error) when (SecretKit.AzureKeyVault.Internal.AzureFailureClassification.CanTranslate(error))
            {
                observation.Cancel(deadline.IsCancellationRequested);
                if (value is NotificationFullUrl fullUrl) fullUrl.Dispose();
                cancellationToken.ThrowIfCancellationRequested();
                return observation.Record(SecretOutcome<T>.Failure(new SecretError(deadline.IsCancellationRequested
                    ? SecretErrorCode.DeadlineExceeded : SecretErrorCode.Unavailable)));
            }
            catch (Exception exception) when (SecretKit.AzureKeyVault.Internal.AzureFailureClassification.CanTranslate(exception))
            {
                if (deadline.IsCancellationRequested) observation.Cancel(true);
                cancellationToken.ThrowIfCancellationRequested();
                if (transport.LastStatus == HttpStatusCode.NoContent)
                {
                    return observation.Record(SecretOutcome<T>.Failure(new SecretError(SecretErrorCode.Absent)));
                }

                return observation.Record(SecretOutcome<T>.Failure(ControlledTransport.Error(exception)));
            }
        }, cancellationToken).ConfigureAwait(false);
    }

    internal async ValueTask<SecretOutcome<T>> Mutate<T>(ManagementScope scope, ManagementMutation operation,
        ManagementReceipt receipt, ArmCallTarget target, RequestMethod method, int[] statuses,
        Func<ArmClient, ControlledTransport, CancellationToken, Task<T>> dispatch,
        CancellationToken cancellationToken) where T : notnull
    {
        using var observation = new AzureManagementDiagnostics.Observation(AzureDiagnosticOperation.AdministrativeMutation, Time, cancellationToken, receipt);
        ArgumentNullException.ThrowIfNull(receipt);
        if (!receipt.TryClaim(_authority, scope, operation))
            return observation.Record(SecretOutcome<T>.Failure(new SecretError(SecretErrorCode.Invalid)));

        cancellationToken.ThrowIfCancellationRequested();
        return await ManagementDeadline.RunAsync<T>(Timeout, Time, async deadline =>
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token1: cancellationToken, token2: deadline.Token);
            ControlledTransport? transport = null;
            IDisposable? unpublished = null;
            try
            {
                transport = Route(target, method, statuses, receipt);
                T value;
                using (AzureCallPipeline.Bind(transport))
                    value = await dispatch(_client, transport, linked.Token).ConfigureAwait(false);
                unpublished = value as IDisposable;
                if (!receipt.TryRecordResult(value))
                    return observation.Record(SecretOutcome<T>.Failure(new SecretError(SecretErrorCode.Unknown)));

                cancellationToken.ThrowIfCancellationRequested();
                var result = observation.Record(SecretOutcome<T>.Success(value));
                unpublished = null;
                return result;
            }
            catch (OperationCanceledException error) when (SecretKit.AzureKeyVault.Internal.AzureFailureClassification.CanTranslate(error))
            {
                observation.Cancel(deadline.IsCancellationRequested);
                cancellationToken.ThrowIfCancellationRequested();
                return observation.Record(SecretOutcome<T>.Failure(receipt.CancellationError(deadline.IsCancellationRequested)));
            }
            catch (Exception exception) when (SecretKit.AzureKeyVault.Internal.AzureFailureClassification.CanTranslate(exception))
            {
                if (deadline.IsCancellationRequested) observation.Cancel(true);
                cancellationToken.ThrowIfCancellationRequested();
                return observation.Record(SecretOutcome<T>.Failure(MutationError(receipt, transport, exception)));
            }
            finally
            {
                unpublished?.Dispose();
            }
        }, cancellationToken).ConfigureAwait(false);
    }

    private static SecretError MutationError(ManagementReceipt receipt, ControlledTransport? transport, Exception exception)
    {
        if (receipt.Evidence == DispatchEvidence.PossiblyDispatched) return new SecretError(SecretErrorCode.Unknown);
        return transport?.DefinitiveMutationStatus is { } observed
            ? new SecretError(SecretKit.AzureKeyVault.Internal.AzureFailureClassification.Code(observed))
            : ControlledTransport.Error(exception);
    }

    internal async ValueTask<ManagementInventory<T>> Collect<TResource, T>(ArmCallTarget target, CollectionLimits limits,
        Func<ArmClient, CancellationToken, AsyncPageable<TResource>> getPages, Func<TResource, T> project,
        CancellationToken cancellationToken, RequestMethod? method = null)
        where TResource : notnull where T : notnull
    {
        using var observation = new AzureManagementDiagnostics.Observation(AzureDiagnosticOperation.AdministrativeInventory, Time, cancellationToken);
        ArgumentNullException.ThrowIfNull(limits);
        return await ManagementDeadline.InventoryAsync<T>(limits.Timeout, Time, async deadline =>
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token1: cancellationToken, token2: deadline.Token);
            var items = new List<T>();
            var transport = Route(target, method ?? RequestMethod.Get, [200]);
            try
            {
                var result = await ManagementPageReader.CollectAsync(transport, limits, getPages(_client, linked.Token),
                    project, items, linked.Token).ConfigureAwait(false);
                return observation.Record(result);
            }
            catch (OperationCanceledException error) when (SecretKit.AzureKeyVault.Internal.AzureFailureClassification.CanTranslate(error))
            {
                observation.Cancel(deadline.IsCancellationRequested);
                ManagementPageReader.ThrowIfCanceled(items, cancellationToken);
                return observation.Record(new ManagementInventory<T>(items, complete: false, new SecretError(deadline.IsCancellationRequested
                    ? SecretErrorCode.DeadlineExceeded : SecretErrorCode.TransportFailure)));
            }
            catch (Exception exception) when (SecretKit.AzureKeyVault.Internal.AzureFailureClassification.CanTranslate(exception))
            {
                if (deadline.IsCancellationRequested) observation.Cancel(true);
                ManagementPageReader.ThrowIfCanceled(items, cancellationToken);
                return observation.Record(new ManagementInventory<T>(items, complete: false, ControlledTransport.Error(exception)));
            }
        }, cancellationToken).ConfigureAwait(false);
    }

    internal static bool Same(ResourceIdentifier? actual, string expected) =>
        actual is not null && actual.ToString().Equals(expected, StringComparison.OrdinalIgnoreCase);

    internal static NativeProvisioningState Provisioning(string? value) => value?.ToLowerInvariant() switch
    {
        "succeeded" => NativeProvisioningState.Succeeded,
        "failed" => NativeProvisioningState.Failed,
        "canceled" or "cancelled" => NativeProvisioningState.Canceled,
        "creating" or "updating" or "deleting" or "accepted" or "running" or "inprogress" =>
            NativeProvisioningState.Pending,
        _ => NativeProvisioningState.Unknown
    };
}

using System.Buffers;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical;

/// <summary>Inspects value-free secret and organization metadata.</summary>
public sealed partial class InfisicalInventoryClient : ISecretInventory
{
    /// <summary>The borrowed connection responsible for transport and shutdown.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public InfisicalConnection Connection { get; }

    /// <summary>Borrows a connection without acquiring credentials or starting work.</summary>
    public InfisicalInventoryClient(InfisicalConnection connection) =>
        Connection = connection ?? throw new ArgumentNullException(nameof(connection));

    /// <summary>The connection's local authority for references; it grants no permissions.</summary>
    public SecretAuthority Authority => Connection.Authority;

    /// <summary>Observes bounded direct-folder metadata without acquiring values or recursively resolving imports.</summary>
    /// <remarks>References belong to this exact authority. Completeness is local response coverage, not an atomic snapshot.</remarks>
    public async ValueTask<SecretOutcome<SecretInventory>> InspectAsync(
        SecretInventoryScope scope, CancellationToken cancellationToken = default)
    {
        Connection.ThrowIfDisposed(cancellationToken);
        return await InfisicalOperationBudget.RunAsync(Connection.OperationTimeout, Connection.Time, cancellationToken,
            InfisicalOperation.Inventory, ExecuteAsync, shutdown: Connection.Shutdown).ConfigureAwait(false);

        async ValueTask<SecretOutcome<SecretInventory>> ExecuteAsync(CancellationToken operationToken)
        {
            ArgumentNullException.ThrowIfNull(scope);
            operationToken.ThrowIfCancellationRequested();
            if (!scope.BelongsTo(Authority) || scope is not InfisicalInventoryScope folder)
            {
                return SecretOutcome<SecretInventory>.Failure(SecretStatus.Invalid, reason: SecretFailureReason.AuthorityMismatch);
            }

            using var linked = new InfisicalOperationBudget(Connection.OperationTimeout, Connection.Time, operationToken, Connection.Shutdown);
            var selection = new InfisicalInventorySelection(Authority, folder.ProjectId, folder.Environment,
                folder.Folder, maximumItems: folder.MaximumItems, maximumResponseBytes: Connection.ResponseLimit);
            var inventory = new InfisicalInventoryContext(selection, linked);
            IDisposable operationLease = Connection.Drain.Enter();
            try
            {
                DateTimeOffset startedAt = Connection.Time.GetUtcNow();
                SecretOutcome<ListSecretsV4Result> outcome = await ReadInventoryPageAsync(folder.Folder, inventory)
                    .ConfigureAwait(false);
                if (!outcome.IsSuccess)
                {
                    return outcome.ConvertFailure<SecretInventory>();
                }

                SecretStatus parsed = ParseInventoryPage(outcome.Value, folder.Folder, inventory, qualifyRevisions: false);
                if (parsed != SecretStatus.Success)
                    return SecretOutcome<SecretInventory>.Failure(parsed, reason: SecretFailureReason.InvalidResponse);

                linked.Check();
                return SecretOutcome<SecretInventory>.Success(new SecretInventory(inventory.Entries.Select(entry =>
                    new SecretObservation(entry.Reference!, entry.Version, entry.ObservedAt, SecretValidity.Unknown)),
                    startedAt, Connection.Time.GetUtcNow(), inventory.Reasons.Count == 0));
            }
            catch (OperationCanceledException)
            {
                return SecretOutcome<SecretInventory>.Failure(SecretStatus.Unavailable, reason: linked.CancellationReason());
            }
            finally
            {
                operationLease.Dispose();
            }
        }
    }
}

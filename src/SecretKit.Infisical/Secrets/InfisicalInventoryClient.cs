using System.Buffers;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Internal;
using SecretKit.Infisical.Internal.Organization;
using SecretKit.Infisical.Internal.Secrets;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical;

/// <summary>Inspects value-free secret and organization metadata.</summary>
public sealed partial class InfisicalInventoryClient : ISecretInventory
{
    private readonly InfisicalOperationTiming _timing;
    private readonly InfisicalOperationAdmission _admission;
    private readonly Uri _origin;
    private readonly InfisicalDispatch _dispatch;
    private readonly int _responseLimit;
    private readonly OrganizationOperations _organization;

    /// <summary>The borrowed connection responsible for transport and shutdown.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public InfisicalConnection Connection { get; }

    /// <summary>Borrows a connection without acquiring credentials or starting work.</summary>
    public InfisicalInventoryClient(InfisicalConnection connection)
    {
        ArgumentNullException.ThrowIfNull(connection);
        Connection = connection;
        Authority = connection.Authority;
        _timing = connection.Timing;
        _admission = connection.Admission;
        _origin = connection.Transport.Origin;
        _dispatch = connection.Dispatch;
        _responseLimit = connection.Transport.ResponseLimit;
        _organization = new(connection.Admission, connection.Timing, connection.Dispatch);
    }

    /// <summary>The connection's local authority for references; it grants no permissions.</summary>
    public SecretAuthority Authority { get; }

    /// <summary>Observes bounded direct-folder metadata without acquiring values or recursively resolving imports.</summary>
    /// <remarks>References belong to this exact authority. Completeness is local response coverage, not an atomic snapshot.</remarks>
    public async ValueTask<SecretOutcome<SecretInventory>> InspectAsync(
        SecretInventoryScope scope, CancellationToken cancellationToken = default)
    {
        _admission.Check(cancellationToken);
        return await InfisicalOperationBudget.RunWithBudgetAsync(_timing.Timeout, _timing.Clock,
            InfisicalOperation.Inventory, ExecuteAsync, shutdown: _admission.Shutdown, caller: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<SecretInventory>> ExecuteAsync(OperationBudget parent)
        {
            ArgumentNullException.ThrowIfNull(scope);
            parent.Token.ThrowIfCancellationRequested();
            if (!scope.BelongsTo(Authority) || scope is not InfisicalInventoryScope folder)
            {
                return SecretOutcome<SecretInventory>.Failure(new SecretError(SecretErrorCode.AuthorityMismatch));
            }

            using var linked = InfisicalOperationBudget.CreateChild(parent, _timing.Timeout, _timing.Clock, _admission.Shutdown);
            var selection = new InfisicalInventorySelection(Authority, folder.ProjectId, folder.Environment,
                folder.Folder, maximumItems: folder.MaximumItems, maximumResponseBytes: _responseLimit);
            var inventory = new InfisicalInventoryContext(selection, linked);
            IDisposable operationLease = _admission.Enter();
            try
            {
                DateTimeOffset startedAt = _timing.Clock.GetUtcNow();
                SecretOutcome<ListSecretsV4Result> outcome = await ReadInventoryPageAsync(folder.Folder, inventory)
                    .ConfigureAwait(false);
                if (!outcome.IsSuccess)
                {
                    return outcome.ConvertFailure<SecretInventory>();
                }

                SecretErrorCode? parsed = ParseInventoryPage(outcome.Value, folder.Folder, inventory, qualifyRevisions: false);
                if (parsed is { } parseError)
                    return SecretOutcome<SecretInventory>.Failure(new SecretError(parseError));

                linked.Check();
                return SecretOutcome<SecretInventory>.Success(new SecretInventory(inventory.Entries.Select(entry =>
                    new SecretObservation(entry.Reference!, entry.Version, entry.ObservedAt, SecretValidity.Unknown)),
                    startedAt, _timing.Clock.GetUtcNow(), inventory.Reasons.Count == 0));
            }
            catch (OperationCanceledException)
            {
                return SecretOutcome<SecretInventory>.Failure(new SecretError(linked.CancellationCode()));
            }
            finally
            {
                operationLease.Dispose();
            }
        }
    }
}

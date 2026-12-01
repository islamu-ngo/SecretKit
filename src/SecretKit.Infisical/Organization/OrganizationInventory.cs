using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

using static SecretKit.Infisical.OrganizationProjection;

namespace SecretKit.Infisical;

public sealed partial class InfisicalInventoryClient
{
    /// <summary>Inspects an environment using this client's selected identity; unvalidated correspondence yields Unknown.</summary>
    public ValueTask<SecretOutcome<InfisicalEnvironment>> GetEnvironmentAsync(SecretReference target,
        CancellationToken cancellationToken = default) =>
        OrganizationOperations.EnvironmentOperationAsync(Connection, target, HttpMethod.Get, null, null, null, false, false, cancellationToken);

    /// <summary>Inspects the selected native tag without acquiring secret material.</summary>
    public ValueTask<SecretOutcome<InfisicalTag>> GetTagAsync(SecretReference target,
        CancellationToken cancellationToken = default) =>
        OrganizationOperations.TagOperationAsync(Connection, target, HttpMethod.Get, null, null, null, cancellationToken);

    /// <summary>Lists bounded project tag metadata using an address without an individual selector.</summary>
    public async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalTag>>> ListTagsAsync(SecretReference target,
        int maximumItems = 1000, CancellationToken cancellationToken = default)
    {
        Connection.ThrowIfDisposed(cancellationToken);
        return await InfisicalOperationBudget.RunAsync(Connection.OperationTimeout, Connection.Time, cancellationToken,
            InfisicalOperation.Native, ExecuteAsync, shutdown: Connection.Shutdown).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalTag>>> ExecuteAsync(CancellationToken operationToken)
        {
            InfisicalDispatch.ValidateItemLimit(maximumItems);
            if (target.Address is not InfisicalTagAddress { Selector: null } address)
            {
                return SecretOutcome<InfisicalNativeList<InfisicalTag>>.Failure(SecretStatus.Invalid);
            }
            return await ReadOrganizationAsync(Connection, target, new(HttpMethod.Get), null, null, null,
                OrganizationWireContext.Default.ListSecretTagsResult, (value, token) => ProjectOrganizationList(value.Tags,
                    maximumItems, item => ProjectTag(address, item.ProjectId, item.Id, item.Slug, item.Color), token),
                operationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Lists bounded folders with explicitly selected recursion and modification filtering.</summary>
    /// <remarks>Completeness indicates local response coverage, not an atomic provider snapshot.</remarks>
    public async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalFolder>>> ListFoldersAsync(SecretReference target,
        int maximumItems = 1000, bool recursive = false, DateTimeOffset? lastSecretModified = null,
        CancellationToken cancellationToken = default)
    {
        Connection.ThrowIfDisposed(cancellationToken);
        return await InfisicalOperationBudget.RunAsync(Connection.OperationTimeout, Connection.Time, cancellationToken,
            InfisicalOperation.Native, ExecuteAsync, shutdown: Connection.Shutdown).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalFolder>>> ExecuteAsync(CancellationToken operationToken)
        {
            InfisicalDispatch.ValidateItemLimit(maximumItems);
            if (target.Address is not InfisicalFolderAddress address)
            {
                return SecretOutcome<InfisicalNativeList<InfisicalFolder>>.Failure(SecretStatus.Invalid);
            }
            var operation = new InfisicalNativeOperation(HttpMethod.Get, InfisicalNativeOperationKind.ListFolders,
                Recursive: recursive, LastSecretModified: lastSecretModified);
            return await ReadOrganizationAsync(Connection, target, operation, null, null, null,
                OrganizationWireContext.Default.ListSecretFoldersResult, (value, token) => ProjectOrganizationList(value.Folders,
                    maximumItems, item => ProjectListedFolder(address, item), token), operationToken).ConfigureAwait(false);
        }
    }

    private async ValueTask<SecretOutcome<IReadOnlyList<InfisicalFolder>>> ListInventoryFoldersAsync(
        string path, InfisicalInventoryContext context)
    {
        var selection = context.Selection;
        var address = new InfisicalFolderAddress(selection.ProjectId, selection.Environment,
            selection.EnvironmentId!, path);
        var operation = new InfisicalNativeOperation(HttpMethod.Get, InfisicalNativeOperationKind.ListFolders,
            Recursive: false);
        using HttpRequestMessage request = NativeWireBindings.BuildNativeRequest(Connection.Origin, address, operation, null, context.Budget.Token);
        var outcome = await Connection.Dispatch.ReadResponseAsync(request, context.Budget,
            (response, limit, token) => limit == 0
                ? ValueTask.FromResult<ListSecretFoldersResult?>(null)
                : WireMaterialScope.ReadAsync(response, limit, OrganizationWireContext.Default.ListSecretFoldersResult,
                    count =>
                    {
                        if (!context.ConsumeBytes(count)) return false;
                        context.Budget.Check();
                        return true;
                    }, token),
            inventory: context, typedResponse: true).ConfigureAwait(false);
        if (!outcome.IsSuccess) return outcome.ConvertFailure<IReadOnlyList<InfisicalFolder>>();
        var folders = new List<InfisicalFolder>();
        foreach (var item in outcome.Value.Folders)
        {
            context.Budget.Check();
            if (item is null)
                return SecretOutcome<IReadOnlyList<InfisicalFolder>>.Failure(SecretStatus.Unknown,
                    reason: SecretFailureReason.InvalidResponse);
            if (item.EnvId != address.EnvironmentId)
                return SecretOutcome<IReadOnlyList<InfisicalFolder>>.Failure(SecretStatus.Invalid,
                    reason: SecretFailureReason.InvalidResponse);
            if (!Guid.TryParse(item.Id, out _))
                return SecretOutcome<IReadOnlyList<InfisicalFolder>>.Failure(SecretStatus.Unknown,
                    reason: SecretFailureReason.InvalidResponse);
            folders.Add(new(item.Id, item.EnvId, item.Name, item.ParentId, item.RelativePath, item.Description));
            if (folders.Count > selection.MaximumFolders)
            {
                context.Reasons.Add(InfisicalInventoryIncompleteReason.FolderLimit);
                break;
            }
        }
        return SecretOutcome<IReadOnlyList<InfisicalFolder>>.Success(folders.AsReadOnly());
    }

    /// <summary>Inspects an ID-selected folder and validates its native environment correspondence.</summary>
    public ValueTask<SecretOutcome<InfisicalFolder>> GetFolderAsync(SecretReference target,
        CancellationToken cancellationToken = default) =>
        OrganizationOperations.FolderOperationAsync(Connection, target, HttpMethod.Get, null, null, null, cancellationToken);
}

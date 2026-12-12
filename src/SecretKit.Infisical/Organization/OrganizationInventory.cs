using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Internal;
using SecretKit.Infisical.Internal.Organization;
using SecretKit.Infisical.Internal.Secrets;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;
using static SecretKit.Infisical.Internal.Organization.OrganizationProjection;

namespace SecretKit.Infisical;

public sealed partial class InfisicalInventoryClient
{
    /// <summary>Inspects an environment using this client's selected identity; unvalidated correspondence yields Unknown.</summary>
    public ValueTask<SecretOutcome<InfisicalEnvironment>> GetEnvironmentAsync(SecretReference target,
        CancellationToken cancellationToken = default) =>
        _organization.EnvironmentOperationAsync(target, new() { Method = HttpMethod.Get }, payload: null, authority: null, receipt: null, cancellationToken);

    /// <summary>Inspects the selected native tag without acquiring secret material.</summary>
    public ValueTask<SecretOutcome<InfisicalTag>> GetTagAsync(SecretReference target,
        CancellationToken cancellationToken = default) =>
        _organization.TagOperationAsync(target, HttpMethod.Get, payload: null, authority: null, receipt: null, cancellationToken);

    /// <summary>Lists bounded project tag metadata using an address without an individual selector.</summary>
    public async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalTag>>> ListTagsAsync(SecretReference target,
        int maximumItems = 1000, CancellationToken cancellationToken = default)
    {
        _admission.Check(cancellationToken);
        return await InfisicalOperationBudget.RunWithBudgetAsync(_timing.Timeout, _timing.Clock,
            InfisicalOperation.Native, ExecuteAsync, shutdown: _admission.Shutdown, caller: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalTag>>> ExecuteAsync(OperationBudget budget)
        {
            InfisicalDispatch.ValidateItemLimit(maximumItems);
            if (target.Address is not InfisicalTagAddress { Selector: null } address)
            {
                return SecretOutcome<InfisicalNativeList<InfisicalTag>>.Failure(new SecretError(SecretErrorCode.Invalid));
            }
            return await ReadOrganizationAsync(_dispatch, target, new() { Method = HttpMethod.Get }, payload: null, authority: null, receipt: null,
                OrganizationWireContext.Default.ListSecretTagsResult, (value, token) => ProjectOrganizationList(value.Tags,
                    maximumItems, item => ProjectTag(address, project: item.ProjectId, item.Id, item.Slug, item.Color), token),
                budget).ConfigureAwait(false);
        }
    }

    /// <summary>Lists bounded folders with explicitly selected recursion and modification filtering.</summary>
    /// <remarks>Completeness indicates local response coverage, not an atomic provider snapshot.</remarks>
    public async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalFolder>>> ListFoldersAsync(SecretReference target,
        int maximumItems = 1000, bool recursive = false, DateTimeOffset? lastSecretModified = null,
        CancellationToken cancellationToken = default)
    {
        _admission.Check(cancellationToken);
        return await InfisicalOperationBudget.RunWithBudgetAsync(_timing.Timeout, _timing.Clock,
            InfisicalOperation.Native, ExecuteAsync, shutdown: _admission.Shutdown, caller: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalFolder>>> ExecuteAsync(OperationBudget budget)
        {
            InfisicalDispatch.ValidateItemLimit(maximumItems);
            if (target.Address is not InfisicalFolderAddress address)
            {
                return SecretOutcome<InfisicalNativeList<InfisicalFolder>>.Failure(new SecretError(SecretErrorCode.Invalid));
            }
            var operation = new InfisicalNativeOperation
            {
                Method = HttpMethod.Get,
                Kind = InfisicalNativeOperationKind.ListFolders,
                Recursive = recursive,
                LastSecretModified = lastSecretModified
            };
            return await ReadOrganizationAsync(_dispatch, target, operation, payload: null, authority: null, receipt: null,
                OrganizationWireContext.Default.ListSecretFoldersResult, (value, token) => ProjectOrganizationList(value.Folders,
                    maximumItems, item => ProjectListedFolder(address, item), token), budget).ConfigureAwait(false);
        }
    }

    private async ValueTask<SecretOutcome<IReadOnlyList<InfisicalFolder>>> ListInventoryFoldersAsync(
        string path, InfisicalInventoryContext context)
    {
        var selection = context.Selection;
        var address = new InfisicalFolderAddress(selection.ProjectId, selection.Environment,
            selection.EnvironmentId!, path);
        var operation = new InfisicalNativeOperation
        {
            Method = HttpMethod.Get,
            Kind = InfisicalNativeOperationKind.ListFolders,
            Recursive = false
        };
        using HttpRequestMessage request = NativeWireBindings.BuildNativeRequest(_origin, address, operation, null, context.Budget.Token);
        var outcome = await _dispatch.ReadResponseAsync(request, context.Budget,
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
                return SecretOutcome<IReadOnlyList<InfisicalFolder>>.Failure(new SecretError(SecretErrorCode.UncertainResponse));
            if (item.EnvId != address.EnvironmentId)
                return SecretOutcome<IReadOnlyList<InfisicalFolder>>.Failure(new SecretError(SecretErrorCode.InvalidResponse));
            if (!Guid.TryParse(item.Id, out _))
                return SecretOutcome<IReadOnlyList<InfisicalFolder>>.Failure(new SecretError(SecretErrorCode.UncertainResponse));
            folders.Add(new(item.Id, environmentId: item.EnvId, item.Name, item.ParentId, path: item.RelativePath, item.Description));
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
        _organization.FolderOperationAsync(target, HttpMethod.Get, payload: null, authority: null, receipt: null, cancellationToken);
}

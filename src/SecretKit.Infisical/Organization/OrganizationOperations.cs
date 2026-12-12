using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;
using static SecretKit.Infisical.Internal.Organization.OrganizationProjection;

namespace SecretKit.Infisical.Internal.Organization;

internal sealed class OrganizationOperations(InfisicalOperationAdmission admission, InfisicalOperationTiming timing, InfisicalDispatch dispatch)
{
    internal async ValueTask<SecretOutcome<InfisicalEnvironment>> EnvironmentOperationAsync(SecretReference target,
        InfisicalNativeOperation operation, Func<int, SecretOutcome<byte[]>>? payload, InfisicalNativeAuthority? authority,
        MutationReceipt? receipt, CancellationToken cancellationToken)
    {
        admission.Check(cancellationToken);
        return await InfisicalOperationBudget.RunWithBudgetAsync(timing.Timeout, timing.Clock,
            InfisicalOperation.Native, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
            shutdown: admission.Shutdown, caller: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalEnvironment>> ExecuteAsync(OperationBudget budget)
        {
            if (target.Address is not InfisicalEnvironmentAddress address ||
                !ValidEnvironmentSelection(operation, address, authority, receipt))
            {
                return SecretOutcome<InfisicalEnvironment>.Failure(new SecretError(SecretErrorCode.Invalid));
            }
            return await ((operation.Method.Method, operation.Kind, address.Selection) switch
            {
                ("GET", _, InfisicalOrganizationSelector.Id) => Read(OrganizationWireContext.Default.GetEnvironmentByIdResult, value =>
                    ProjectEnvironment(address, project: value.Environment.ProjectId, value.Environment.Id, value.Environment.Name,
                        value.Environment.Slug, value.Environment.Position, value.Environment.SoftDeletedAt, value.Environment.DeleteAfter)),
                ("GET", _, InfisicalOrganizationSelector.Slug) => Read(OrganizationWireContext.Default.GetEnvironmentBySlugResult, value =>
                    ProjectEnvironment(address, project: value.Environment.ProjectId, value.Environment.Id, value.Environment.Name,
                        value.Environment.Slug, value.Environment.Position, value.Environment.SoftDeletedAt, value.Environment.DeleteAfter)),
                ("POST", InfisicalNativeOperationKind.Standard, _) => Read(OrganizationWireContext.Default.CreateEnvironmentResult, value =>
                    ProjectEnvironment(address, project: value.Environment.ProjectId, value.Environment.Id, value.Environment.Name,
                        value.Environment.Slug, value.Environment.Position, value.Environment.SoftDeletedAt, value.Environment.DeleteAfter, value.ProjectId)),
                ("PATCH", _, _) => Read(OrganizationWireContext.Default.UpdateEnvironmentResult, value =>
                    ProjectEnvironment(address, project: value.Environment.ProjectId, value.Environment.Id, value.Environment.Name,
                        value.Environment.Slug, value.Environment.Position, value.Environment.SoftDeletedAt, value.Environment.DeleteAfter, value.ProjectId)),
                ("DELETE", _, _) => Read(OrganizationWireContext.Default.DeleteEnvironmentResult, value =>
                    ProjectEnvironment(address, project: value.Environment.ProjectId, value.Environment.Id, value.Environment.Name,
                        value.Environment.Slug, value.Environment.Position, value.Environment.SoftDeletedAt, value.Environment.DeleteAfter, value.ProjectId)),
                ("POST", InfisicalNativeOperationKind.RestoreEnvironment, _) => Read(OrganizationWireContext.Default.RestoreEnvironmentResult, value =>
                    ProjectEnvironment(address, project: value.Environment.ProjectId, value.Environment.Id, value.Environment.Name,
                        value.Environment.Slug, value.Environment.Position, value.Environment.SoftDeletedAt, value.Environment.DeleteAfter, value.ProjectId)),
                _ => throw new InvalidOperationException("Invalid environment operation.")
            });

            ConfiguredValueTaskAwaitable<SecretOutcome<InfisicalEnvironment>> Read<T>(
                JsonTypeInfo<T> metadata, Func<T, InfisicalEnvironment> project)
                where T : class, IWireResponse => ReadOrganizationAsync(dispatch, target, operation, payload, authority, receipt,
                    metadata, (value, _) => project(value), budget).ConfigureAwait(false);
        }
    }

    private static bool ValidEnvironmentSelection(InfisicalNativeOperation operation, InfisicalEnvironmentAddress address,
        InfisicalNativeAuthority? authority, MutationReceipt? receipt)
    {
        if (operation.Method == HttpMethod.Get) return true;
        if (authority is null || receipt is null) return false;
        return operation.Method == HttpMethod.Post && operation.Kind == InfisicalNativeOperationKind.Standard
            ? address.Selection == InfisicalOrganizationSelector.Slug
            : address.Selection == InfisicalOrganizationSelector.Id;
    }

    internal async ValueTask<SecretOutcome<InfisicalTag>> TagOperationAsync(SecretReference target, HttpMethod method,
        Func<int, SecretOutcome<byte[]>>? payload, InfisicalNativeAuthority? authority, MutationReceipt? receipt, CancellationToken cancellationToken)
    {
        admission.Check(cancellationToken);
        return await InfisicalOperationBudget.RunWithBudgetAsync(timing.Timeout, timing.Clock,
            InfisicalOperation.Native, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
            shutdown: admission.Shutdown, caller: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalTag>> ExecuteAsync(OperationBudget budget)
        {
            if (target.Address is not InfisicalTagAddress { Selector: not null } address ||
                ((method == HttpMethod.Patch || method == HttpMethod.Delete) && address.Selection != InfisicalOrganizationSelector.Id))
            {
                return SecretOutcome<InfisicalTag>.Failure(new SecretError(SecretErrorCode.Invalid));
            }
            return await ((method.Method, address.Selection) switch
            {
                ("GET", InfisicalOrganizationSelector.Id) => Read(OrganizationWireContext.Default.GetSecretTagByIdResult, value =>
                    ProjectTag(address, project: value.Tag.ProjectId, value.Tag.Id, value.Tag.Slug, value.Tag.Color, value.Tag.Name)),
                ("GET", InfisicalOrganizationSelector.Slug) => Read(OrganizationWireContext.Default.GetSecretTagBySlugResult, value =>
                    ProjectTag(address, project: value.Tag.ProjectId, value.Tag.Id, value.Tag.Slug, value.Tag.Color, value.Tag.Name)),
                ("POST", _) => Read(OrganizationWireContext.Default.CreateSecretTagResult, value =>
                    ProjectTag(address, project: value.Tag.ProjectId, value.Tag.Id, value.Tag.Slug, value.Tag.Color)),
                ("PATCH", _) => Read(OrganizationWireContext.Default.UpdateSecretTagResult, value =>
                    ProjectTag(address, project: value.Tag.ProjectId, value.Tag.Id, value.Tag.Slug, value.Tag.Color)),
                ("DELETE", _) => Read(OrganizationWireContext.Default.DeleteSecretTagResult, value =>
                    ProjectTag(address, project: value.Tag.ProjectId, value.Tag.Id, value.Tag.Slug, value.Tag.Color)),
                _ => throw new InvalidOperationException("Invalid tag operation.")
            });

            ConfiguredValueTaskAwaitable<SecretOutcome<InfisicalTag>> Read<T>(
                JsonTypeInfo<T> metadata, Func<T, InfisicalTag> project)
                where T : class, IWireResponse => ReadOrganizationAsync(dispatch, target, new() { Method = method }, payload, authority, receipt,
                    metadata, (value, _) => project(value), budget).ConfigureAwait(false);
        }
    }

    internal async ValueTask<SecretOutcome<InfisicalFolder>> FolderOperationAsync(SecretReference target, HttpMethod method,
        Func<int, SecretOutcome<byte[]>>? payload, InfisicalNativeAuthority? authority, MutationReceipt? receipt, CancellationToken cancellationToken)
    {
        admission.Check(cancellationToken);
        return await InfisicalOperationBudget.RunWithBudgetAsync(timing.Timeout, timing.Clock,
            InfisicalOperation.Native, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
            shutdown: admission.Shutdown, caller: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalFolder>> ExecuteAsync(OperationBudget budget)
        {
            if (target.Address is not InfisicalFolderAddress address || !ValidFolderSelection(method, address))
            {
                return SecretOutcome<InfisicalFolder>.Failure(new SecretError(SecretErrorCode.Invalid));
            }
            return await (method.Method switch
            {
                "GET" => Read(OrganizationWireContext.Default.GetSecretFolderByIdResult, value =>
                {
                    var item = value.Folder;
                    if (item.ProjectId != address.ProjectId || item.Environment.EnvSlug != address.Environment ||
                        item.Environment.EnvId != address.EnvironmentId)
                        throw new JsonException();
                    return Project(environmentId: item.EnvId, item.Id, item.Name, item.ParentId, item.Path, item.Description);
                }),
                "POST" => Read(OrganizationWireContext.Default.CreateSecretFolderResult, value => Project(environmentId: value.Folder.EnvId,
                    value.Folder.Id, value.Folder.Name, value.Folder.ParentId, value.Folder.Path, value.Folder.Description)),
                "PATCH" => Read(OrganizationWireContext.Default.UpdateSecretFolderResult, value => Project(environmentId: value.Folder.EnvId,
                    value.Folder.Id, value.Folder.Name, value.Folder.ParentId, value.Folder.Path, value.Folder.Description)),
                "DELETE" => Read(OrganizationWireContext.Default.DeleteSecretFolderResult, value => Project(environmentId: value.Folder.EnvId,
                    value.Folder.Id, value.Folder.Name, value.Folder.ParentId, null, value.Folder.Description)),
                _ => throw new InvalidOperationException("Invalid folder operation.")
            });

            ConfiguredValueTaskAwaitable<SecretOutcome<InfisicalFolder>> Read<T>(
                JsonTypeInfo<T> metadata, Func<T, InfisicalFolder> project)
                where T : class, IWireResponse => ReadOrganizationAsync(dispatch, target, new() { Method = method }, payload, authority, receipt,
                    metadata, (value, _) => project(value), budget).ConfigureAwait(false);
            InfisicalFolder Project(string environmentId, string id, string name, string? parentId,
                string? path, string? description) =>
                ProjectFolder(address, environmentId, id, name, parentId, path, description, selected: true);
        }
    }

    private static bool ValidFolderSelection(HttpMethod method, InfisicalFolderAddress address) =>
        method.Method switch
        {
            "GET" or "PATCH" => address.Id is not null,
            "DELETE" => address.Id is not null || address.Name is not null,
            "POST" => true,
            _ => false
        };

    internal async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalFolder>>> UpdateFoldersAsync(SecretReference target,
        IReadOnlyList<InfisicalFolderUpdate> updates, InfisicalNativeAuthority authority, MutationReceipt receipt,
        CancellationToken cancellationToken)
    {
        admission.Check(cancellationToken);
        return await InfisicalOperationBudget.RunWithBudgetAsync(timing.Timeout, timing.Clock,
            InfisicalOperation.Native, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
            shutdown: admission.Shutdown, caller: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalFolder>>> ExecuteAsync(OperationBudget budget)
        {
            ArgumentNullException.ThrowIfNull(updates);
            if (FreezeUpdates(updates) is not { } owned || target.Address is not InfisicalFolderAddress address)
            {
                return SecretOutcome<InfisicalNativeList<InfisicalFolder>>.Failure(new SecretError(SecretErrorCode.Invalid));
            }
            return await ReadOrganizationAsync(dispatch, target,
                new() { Method = HttpMethod.Patch, Kind = InfisicalNativeOperationKind.UpdateFolders },
                maximum => InfisicalOperationBudget.Serialize(writer => WriteUpdates(writer, address, owned), maximum),
                authority, receipt, OrganizationWireContext.Default.UpdateSecretFoldersBatchResult, (value, token) =>
                {
                    if (value.Folders.Length > owned.Length) throw new JsonException();
                    var observed = new HashSet<string>(StringComparer.Ordinal);
                    var folders = ProjectOrganizationList(value.Folders, owned.Length, item =>
                    {
                        var folder = ProjectFolder(address, environmentId: item.EnvId, item.Id, item.Name, item.ParentId, null, item.Description);
                        if (!owned.Any(update => update.Id == folder.Id && update.Name == folder.Name) || !observed.Add(folder.Id))
                            throw new JsonException();
                        return folder;
                    }, token);
                    return new InfisicalNativeList<InfisicalFolder>(folders.Items, folders.Items.Count == owned.Length);
                }, budget, isApplied: static result => result.IsComplete).ConfigureAwait(false);
        }
    }

    private static InfisicalFolderUpdate[]? FreezeUpdates(IReadOnlyList<InfisicalFolderUpdate> updates)
    {
        int count = updates.Count;
        if (count is < 1 or > 128) return null;
        var owned = updates.Take(count + 1).ToArray();
        if (owned.Length != count || owned.Any(item => item is null) ||
            owned.Select(item => item.Id).Distinct(StringComparer.Ordinal).Count() != count) return null;
        return owned;
    }

    private static void WriteUpdates(Utf8JsonWriter writer, InfisicalFolderAddress address, InfisicalFolderUpdate[] updates)
    {
        writer.WriteStartObject();
        writer.WriteString(propertyName: "projectId", value: address.ProjectId);
        writer.WriteStartArray("folders");
        foreach (InfisicalFolderUpdate update in updates)
        {
            writer.WriteStartObject();
            writer.WriteString(propertyName: "id", value: update.Id);
            writer.WriteString(propertyName: "name", value: update.Name);
            writer.WriteString(propertyName: "environment", value: address.Environment);
            writer.WriteString(propertyName: "path", value: address.Folder);
            if (update.Description is not null || update.ClearDescription)
                writer.WriteString(propertyName: "description", value: update.Description);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
        writer.WriteEndObject();
    }
}

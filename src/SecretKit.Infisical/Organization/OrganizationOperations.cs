using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

using static SecretKit.Infisical.OrganizationProjection;

namespace SecretKit.Infisical;

internal static class OrganizationOperations
{
    internal static async ValueTask<SecretOutcome<InfisicalEnvironment>> EnvironmentOperationAsync(InfisicalConnection _connection, SecretReference target,
        HttpMethod method, Func<int, byte[]>? payload, InfisicalNativeAuthority? authority, MutationReceipt? receipt,
        bool restore, bool hardDelete, CancellationToken cancellationToken)
    {
        _connection.ThrowIfDisposed(cancellationToken);
        return await InfisicalOperationBudget.RunAsync(_connection.OperationTimeout, _connection.Time, cancellationToken,
            InfisicalOperation.Native, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched, shutdown: _connection.Shutdown).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalEnvironment>> ExecuteAsync(CancellationToken operationToken)
        {
            if (target.Address is not InfisicalEnvironmentAddress address ||
                (method != HttpMethod.Get && (authority is null || receipt is null)) ||
                ((restore || method == HttpMethod.Patch || method == HttpMethod.Delete) &&
                    address.Selection != InfisicalOrganizationSelector.Id))
            {
                return SecretOutcome<InfisicalEnvironment>.Failure(SecretStatus.Invalid);
            }
            var operation = new InfisicalNativeOperation(method,
                restore ? InfisicalNativeOperationKind.RestoreEnvironment : InfisicalNativeOperationKind.Standard,
                HardDelete: hardDelete);
            var outcome = await ((method.Method, restore, address.Selection) switch
            {
                ("GET", _, InfisicalOrganizationSelector.Id) => Read(OrganizationWireContext.Default.GetEnvironmentByIdResult, value =>
                    Project(value.Environment.ProjectId, value.Environment.Id, value.Environment.Name,
                        value.Environment.Slug, value.Environment.Position, value.Environment.SoftDeletedAt, value.Environment.DeleteAfter)),
                ("GET", _, InfisicalOrganizationSelector.Slug) => Read(OrganizationWireContext.Default.GetEnvironmentBySlugResult, value =>
                    Project(value.Environment.ProjectId, value.Environment.Id, value.Environment.Name,
                        value.Environment.Slug, value.Environment.Position, value.Environment.SoftDeletedAt, value.Environment.DeleteAfter)),
                ("POST", false, _) => Read(OrganizationWireContext.Default.CreateEnvironmentResult, value =>
                    Project(value.Environment.ProjectId, value.Environment.Id, value.Environment.Name,
                        value.Environment.Slug, value.Environment.Position, value.Environment.SoftDeletedAt, value.Environment.DeleteAfter, value.ProjectId)),
                ("PATCH", _, _) => Read(OrganizationWireContext.Default.UpdateEnvironmentResult, value =>
                    Project(value.Environment.ProjectId, value.Environment.Id, value.Environment.Name,
                        value.Environment.Slug, value.Environment.Position, value.Environment.SoftDeletedAt, value.Environment.DeleteAfter, value.ProjectId)),
                ("DELETE", _, _) => Read(OrganizationWireContext.Default.DeleteEnvironmentResult, value =>
                    Project(value.Environment.ProjectId, value.Environment.Id, value.Environment.Name,
                        value.Environment.Slug, value.Environment.Position, value.Environment.SoftDeletedAt, value.Environment.DeleteAfter, value.ProjectId)),
                ("POST", true, _) => Read(OrganizationWireContext.Default.RestoreEnvironmentResult, value =>
                    Project(value.Environment.ProjectId, value.Environment.Id, value.Environment.Name,
                        value.Environment.Slug, value.Environment.Position, value.Environment.SoftDeletedAt, value.Environment.DeleteAfter, value.ProjectId)),
                _ => throw new InvalidOperationException("Invalid environment operation.")
            });
            if (outcome.IsSuccess && receipt is not null) _connection.Receipts.Record(receipt, DispatchEvidence.Applied);
            return outcome;

            ConfiguredValueTaskAwaitable<SecretOutcome<InfisicalEnvironment>> Read<T>(
                JsonTypeInfo<T> metadata, Func<T, InfisicalEnvironment> project)
                where T : class, IWireResponse => ReadOrganizationAsync(_connection, target, operation, payload, authority, receipt,
                    metadata, (value, _) => project(value), operationToken).ConfigureAwait(false);

            InfisicalEnvironment Project(string project, string id, string name, string slug, double position,
                DateTimeOffset? softDeletedAt, DateTimeOffset? deleteAfter, string? responseProject = null)
            {
                if (responseProject is not null) RequireOrganizationProject(responseProject, address.ProjectId);
                return ProjectEnvironment(address, project, id, name, slug, position, softDeletedAt, deleteAfter);
            }
        }
    }

    internal static async ValueTask<SecretOutcome<InfisicalTag>> TagOperationAsync(InfisicalConnection _connection, SecretReference target, HttpMethod method,
        Func<int, byte[]>? payload, InfisicalNativeAuthority? authority, MutationReceipt? receipt, CancellationToken cancellationToken)
    {
        _connection.ThrowIfDisposed(cancellationToken);
        return await InfisicalOperationBudget.RunAsync(_connection.OperationTimeout, _connection.Time, cancellationToken,
            InfisicalOperation.Native, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched, shutdown: _connection.Shutdown).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalTag>> ExecuteAsync(CancellationToken operationToken)
        {
            if (target.Address is not InfisicalTagAddress { Selector: not null } address ||
                ((method == HttpMethod.Patch || method == HttpMethod.Delete) && address.Selection != InfisicalOrganizationSelector.Id))
            {
                return SecretOutcome<InfisicalTag>.Failure(SecretStatus.Invalid);
            }
            var outcome = await ((method.Method, address.Selection) switch
            {
                ("GET", InfisicalOrganizationSelector.Id) => Read(OrganizationWireContext.Default.GetSecretTagByIdResult, value =>
                    ProjectTag(address, value.Tag.ProjectId, value.Tag.Id, value.Tag.Slug, value.Tag.Color, value.Tag.Name)),
                ("GET", InfisicalOrganizationSelector.Slug) => Read(OrganizationWireContext.Default.GetSecretTagBySlugResult, value =>
                    ProjectTag(address, value.Tag.ProjectId, value.Tag.Id, value.Tag.Slug, value.Tag.Color, value.Tag.Name)),
                ("POST", _) => Read(OrganizationWireContext.Default.CreateSecretTagResult, value =>
                    ProjectTag(address, value.Tag.ProjectId, value.Tag.Id, value.Tag.Slug, value.Tag.Color)),
                ("PATCH", _) => Read(OrganizationWireContext.Default.UpdateSecretTagResult, value =>
                    ProjectTag(address, value.Tag.ProjectId, value.Tag.Id, value.Tag.Slug, value.Tag.Color)),
                ("DELETE", _) => Read(OrganizationWireContext.Default.DeleteSecretTagResult, value =>
                    ProjectTag(address, value.Tag.ProjectId, value.Tag.Id, value.Tag.Slug, value.Tag.Color)),
                _ => throw new InvalidOperationException("Invalid tag operation.")
            });
            if (outcome.IsSuccess && receipt is not null) _connection.Receipts.Record(receipt, DispatchEvidence.Applied);
            return outcome;

            ConfiguredValueTaskAwaitable<SecretOutcome<InfisicalTag>> Read<T>(
                JsonTypeInfo<T> metadata, Func<T, InfisicalTag> project)
                where T : class, IWireResponse => ReadOrganizationAsync(_connection, target, new(method), payload, authority, receipt,
                    metadata, (value, _) => project(value), operationToken).ConfigureAwait(false);
        }
    }

    internal static async ValueTask<SecretOutcome<InfisicalFolder>> FolderOperationAsync(InfisicalConnection _connection, SecretReference target, HttpMethod method,
        Func<int, byte[]>? payload, InfisicalNativeAuthority? authority, MutationReceipt? receipt, CancellationToken cancellationToken)
    {
        _connection.ThrowIfDisposed(cancellationToken);
        return await InfisicalOperationBudget.RunAsync(_connection.OperationTimeout, _connection.Time, cancellationToken,
            InfisicalOperation.Native, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched, shutdown: _connection.Shutdown).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalFolder>> ExecuteAsync(CancellationToken operationToken)
        {
            if (target.Address is not InfisicalFolderAddress address ||
                ((method == HttpMethod.Get || method == HttpMethod.Patch) && address.Id is null) ||
                (method == HttpMethod.Delete && address.Id is null && address.Name is null))
            {
                return SecretOutcome<InfisicalFolder>.Failure(SecretStatus.Invalid);
            }
            var outcome = await (method.Method switch
            {
                "GET" => Read(OrganizationWireContext.Default.GetSecretFolderByIdResult, value =>
                {
                    var item = value.Folder;
                    if (item.ProjectId != address.ProjectId || item.Environment.EnvSlug != address.Environment ||
                        item.Environment.EnvId != address.EnvironmentId)
                        throw new JsonException();
                    return Project(item.EnvId, item.Id, item.Name, item.ParentId, item.Path, item.Description);
                }),
                "POST" => Read(OrganizationWireContext.Default.CreateSecretFolderResult, value => Project(value.Folder.EnvId,
                    value.Folder.Id, value.Folder.Name, value.Folder.ParentId, value.Folder.Path, value.Folder.Description)),
                "PATCH" => Read(OrganizationWireContext.Default.UpdateSecretFolderResult, value => Project(value.Folder.EnvId,
                    value.Folder.Id, value.Folder.Name, value.Folder.ParentId, value.Folder.Path, value.Folder.Description)),
                "DELETE" => Read(OrganizationWireContext.Default.DeleteSecretFolderResult, value => Project(value.Folder.EnvId,
                    value.Folder.Id, value.Folder.Name, value.Folder.ParentId, null, value.Folder.Description)),
                _ => throw new InvalidOperationException("Invalid folder operation.")
            });
            if (outcome.IsSuccess && receipt is not null) _connection.Receipts.Record(receipt, DispatchEvidence.Applied);
            return outcome;

            ConfiguredValueTaskAwaitable<SecretOutcome<InfisicalFolder>> Read<T>(
                JsonTypeInfo<T> metadata, Func<T, InfisicalFolder> project)
                where T : class, IWireResponse => ReadOrganizationAsync(_connection, target, new(method), payload, authority, receipt,
                    metadata, (value, _) => project(value), operationToken).ConfigureAwait(false);

            InfisicalFolder Project(string environmentId, string id, string name, string? parentId,
                string? path, string? description) =>
                ProjectFolder(address, environmentId, id, name, parentId, path, description, selected: true);
        }
    }
}

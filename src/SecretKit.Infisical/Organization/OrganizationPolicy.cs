using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

using static SecretKit.Infisical.OrganizationProjection;

namespace SecretKit.Infisical;

public sealed partial class InfisicalPolicyClient
{
    /// <summary>Creates an environment selected by slug under explicit native authority and retained dispatch evidence.</summary>
    public ValueTask<SecretOutcome<InfisicalEnvironment>> CreateEnvironmentAsync(SecretReference target,
        string name, InfisicalNativeAuthority authority, MutationReceipt receipt, double? position = null,
        CancellationToken cancellationToken = default)
    {
        Connection.ThrowIfDisposed(cancellationToken);
        InfisicalNativeAddress.NativeText(name, 255);
        if (position is { } number && (!double.IsFinite(number) || number < 1))
        {
            throw new ArgumentException("Invalid environment position.");
        }
        if (target.Address is not InfisicalEnvironmentAddress { Selection: InfisicalOrganizationSelector.Slug } address)
        {
            return ValueTask.FromResult(SecretOutcome<InfisicalEnvironment>.Failure(SecretStatus.Invalid));
        }
        return OrganizationOperations.EnvironmentOperationAsync(Connection, target, HttpMethod.Post,
            maximum => InfisicalOperationBudget.Serialize(writer =>
            {
                writer.WriteStartObject();
                writer.WriteString("name", name);
                InfisicalOperationBudget.WriteStringIfNotNull(writer, "slug", address.Selector);
                InfisicalOperationBudget.WriteOptionalNumber(writer, "position", position);
                writer.WriteEndObject();
            }, maximum),
            authority, receipt, false, false, cancellationToken);
    }

    /// <summary>Updates supplied environment fields by native ID; cancellation does not undo a dispatched change.</summary>
    public ValueTask<SecretOutcome<InfisicalEnvironment>> UpdateEnvironmentAsync(SecretReference target,
        InfisicalNativeAuthority authority, MutationReceipt receipt, string? name = null, string? slug = null,
        double? position = null, CancellationToken cancellationToken = default)
    {
        Connection.ThrowIfDisposed(cancellationToken);
        if (name is not null) { InfisicalNativeAddress.NativeText(name, 255); }
        if (slug is not null) { InfisicalNativeAddress.NativeText(slug, 64); }
        if (position is { } number && !double.IsFinite(number))
        {
            throw new ArgumentException("Invalid environment position.");
        }
        return OrganizationOperations.EnvironmentOperationAsync(Connection, target, HttpMethod.Patch,
            maximum => InfisicalOperationBudget.Serialize(writer =>
            {
                writer.WriteStartObject();
                InfisicalOperationBudget.WriteStringIfNotNull(writer, "name", name);
                InfisicalOperationBudget.WriteStringIfNotNull(writer, "slug", slug);
                InfisicalOperationBudget.WriteOptionalNumber(writer, "position", position);
                writer.WriteEndObject();
            }, maximum),
            authority, receipt, false, false, cancellationToken);
    }

    /// <summary>Deletes by native ID, with hard deletion only when explicitly selected; retain receipt uncertainty.</summary>
    public ValueTask<SecretOutcome<InfisicalEnvironment>> DeleteEnvironmentAsync(SecretReference target,
        InfisicalNativeAuthority authority, MutationReceipt receipt, bool hardDelete = false,
        CancellationToken cancellationToken = default) =>
        OrganizationOperations.EnvironmentOperationAsync(Connection, target, HttpMethod.Delete, null, authority, receipt, false, hardDelete, cancellationToken);

    /// <summary>Explicitly restores a selected native environment; no automatic recovery or mutation replay occurs.</summary>
    public ValueTask<SecretOutcome<InfisicalEnvironment>> RestoreEnvironmentAsync(SecretReference target,
        InfisicalNativeAuthority authority, MutationReceipt receipt, CancellationToken cancellationToken = default) =>
        OrganizationOperations.EnvironmentOperationAsync(Connection, target, HttpMethod.Post, null, authority, receipt, true, false, cancellationToken);

    /// <summary>Creates a slug-selected tag using explicit native authority and a caller-held mutation receipt.</summary>
    public ValueTask<SecretOutcome<InfisicalTag>> CreateTagAsync(SecretReference target, string color,
        InfisicalNativeAuthority authority, MutationReceipt receipt, CancellationToken cancellationToken = default)
    {
        Connection.ThrowIfDisposed(cancellationToken);
        InfisicalNativeAddress.NativeText(color);
        if (target.Address is not InfisicalTagAddress { Selection: InfisicalOrganizationSelector.Slug, Selector: not null } address)
        {
            return ValueTask.FromResult(SecretOutcome<InfisicalTag>.Failure(SecretStatus.Invalid));
        }
        return OrganizationOperations.TagOperationAsync(Connection, target, HttpMethod.Post, maximum => InfisicalOperationBudget.Serialize(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString("slug", address.Selector);
            writer.WriteString("color", color);
            writer.WriteEndObject();
        }, maximum), authority, receipt, cancellationToken);
    }

    /// <summary>Updates an ID-selected tag; a missing or mismatched response leaves the outcome Unknown.</summary>
    public ValueTask<SecretOutcome<InfisicalTag>> UpdateTagAsync(SecretReference target, string slug, string color,
        InfisicalNativeAuthority authority, MutationReceipt receipt, CancellationToken cancellationToken = default)
    {
        Connection.ThrowIfDisposed(cancellationToken);
        InfisicalNativeAddress.NativeText(slug, 64);
        InfisicalNativeAddress.NativeText(color);
        return OrganizationOperations.TagOperationAsync(Connection, target, HttpMethod.Patch, maximum => InfisicalOperationBudget.Serialize(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString("slug", slug);
            writer.WriteString("color", color);
            writer.WriteEndObject();
        }, maximum), authority, receipt, cancellationToken);
    }

    /// <summary>Deletes an ID-selected tag; retain the receipt across cancellation and uncertain responses.</summary>
    public ValueTask<SecretOutcome<InfisicalTag>> DeleteTagAsync(SecretReference target,
        InfisicalNativeAuthority authority, MutationReceipt receipt, CancellationToken cancellationToken = default) =>
        OrganizationOperations.TagOperationAsync(Connection, target, HttpMethod.Delete, null, authority, receipt, cancellationToken);

    /// <summary>Creates a named child under explicit scope and native authority; receipt evidence is retained on failure.</summary>
    public ValueTask<SecretOutcome<InfisicalFolder>> CreateFolderAsync(SecretReference target,
        InfisicalNativeAuthority authority, MutationReceipt receipt, string? description = null,
        CancellationToken cancellationToken = default) =>
        ChangeFolderAsync(target, authority, receipt, HttpMethod.Post, description, false, cancellationToken);

    /// <summary>Updates an ID-selected named folder, distinguishing omitted and explicitly cleared description.</summary>
    public ValueTask<SecretOutcome<InfisicalFolder>> UpdateFolderAsync(SecretReference target,
        InfisicalNativeAuthority authority, MutationReceipt receipt, string? description = null,
        bool clearDescription = false, CancellationToken cancellationToken = default) =>
        ChangeFolderAsync(target, authority, receipt, HttpMethod.Patch, description, clearDescription, cancellationToken);

    private ValueTask<SecretOutcome<InfisicalFolder>> ChangeFolderAsync(SecretReference target,
        InfisicalNativeAuthority authority, MutationReceipt receipt, HttpMethod method, string? description,
        bool clearDescription, CancellationToken cancellationToken)
    {
        Connection.ThrowIfDisposed(cancellationToken);
        if (description?.Length > 4096 || (description is not null && clearDescription))
        {
            throw new ArgumentException("Invalid folder description.");
        }
        if (target.Address is not InfisicalFolderAddress { Name: not null } address)
        {
            return ValueTask.FromResult(SecretOutcome<InfisicalFolder>.Failure(SecretStatus.Invalid));
        }
        return OrganizationOperations.FolderOperationAsync(Connection, target, method, maximum => InfisicalOperationBudget.Serialize(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString("projectId", address.ProjectId);
            writer.WriteString("environment", address.Environment);
            writer.WriteString("path", address.Folder);
            writer.WriteString("name", address.Name);
            if (description is not null || clearDescription) writer.WriteString("description", description);
            writer.WriteEndObject();
        }, maximum), authority, receipt, cancellationToken);
    }

    /// <summary>Deletes a selected folder with explicit optional force; cancellation is not remote rollback.</summary>
    public ValueTask<SecretOutcome<InfisicalFolder>> DeleteFolderAsync(SecretReference target,
        InfisicalNativeAuthority authority, MutationReceipt receipt, bool forceDelete = false,
        CancellationToken cancellationToken = default)
    {
        Connection.ThrowIfDisposed(cancellationToken);
        if (target.Address is not InfisicalFolderAddress address)
        {
            return ValueTask.FromResult(SecretOutcome<InfisicalFolder>.Failure(SecretStatus.Invalid));
        }
        return OrganizationOperations.FolderOperationAsync(Connection, target, HttpMethod.Delete, maximum => InfisicalOperationBudget.Serialize(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString("projectId", address.ProjectId);
            writer.WriteString("environment", address.Environment);
            writer.WriteString("path", address.Folder);
            writer.WriteBoolean("forceDelete", forceDelete);
            writer.WriteEndObject();
        }, maximum), authority, receipt, cancellationToken);
    }

    /// <summary>Updates bounded distinct folder IDs while retaining partial response coverage.</summary>
    /// <remarks>A successful list can be incomplete; only complete correspondence marks the envelope Applied.
    /// Retain the receipt after Unknown or cancellation; this is not an atomic batch or a replay guarantee.</remarks>
    public async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalFolder>>> UpdateFoldersAsync(SecretReference target,
        IReadOnlyList<InfisicalFolderUpdate> updates, InfisicalNativeAuthority authority, MutationReceipt receipt,
        CancellationToken cancellationToken = default)
    {
        Connection.ThrowIfDisposed(cancellationToken);
        return await InfisicalOperationBudget.RunAsync(Connection.OperationTimeout, Connection.Time, cancellationToken,
            InfisicalOperation.Native, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched, shutdown: Connection.Shutdown).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalNativeList<InfisicalFolder>>> ExecuteAsync(CancellationToken operationToken)
        {
            ArgumentNullException.ThrowIfNull(updates);
            if (updates.Count is < 1 or > 128 || updates.Any(item => item is null) ||
                updates.Select(item => item.Id).Distinct(StringComparer.Ordinal).Count() != updates.Count ||
                target.Address is not InfisicalFolderAddress address)
            {
                return SecretOutcome<InfisicalNativeList<InfisicalFolder>>.Failure(SecretStatus.Invalid);
            }
            InfisicalFolderUpdate[] owned = updates.ToArray();
            var outcome = await ReadOrganizationAsync(Connection, target,
                new(HttpMethod.Patch, InfisicalNativeOperationKind.UpdateFolders),
                maximum => InfisicalOperationBudget.Serialize(writer =>
                {
                    writer.WriteStartObject();
                    writer.WriteString("projectId", address.ProjectId);
                    writer.WriteStartArray("folders");
                    foreach (InfisicalFolderUpdate update in owned)
                    {
                        writer.WriteStartObject();
                        writer.WriteString("id", update.Id);
                        writer.WriteString("name", update.Name);
                        writer.WriteString("environment", address.Environment);
                        writer.WriteString("path", address.Folder);
                        if (update.Description is not null || update.ClearDescription)
                            writer.WriteString("description", update.Description);
                        writer.WriteEndObject();
                    }
                    writer.WriteEndArray();
                    writer.WriteEndObject();
                }, maximum),
                authority, receipt, OrganizationWireContext.Default.UpdateSecretFoldersBatchResult, (value, token) =>
                {
                    if (value.Folders.Length > owned.Length) throw new JsonException();
                    var observed = new HashSet<string>(StringComparer.Ordinal);
                    var folders = ProjectOrganizationList(value.Folders, owned.Length, item =>
                    {
                        var folder = ProjectFolder(address, item.EnvId, item.Id, item.Name, item.ParentId, null, item.Description);
                        if (!owned.Any(update => update.Id == folder.Id && update.Name == folder.Name) || !observed.Add(folder.Id))
                            throw new JsonException();
                        return folder;
                    }, token);
                    return new InfisicalNativeList<InfisicalFolder>(folders.Items, folders.Items.Count == owned.Length);
                }, operationToken).ConfigureAwait(false);
            if (outcome.IsSuccess && outcome.Value.IsComplete) Connection.Receipts.Record(receipt, DispatchEvidence.Applied);
            return outcome;
        }
    }

    /// <summary>Moves a selected folder only within the explicit authority's source and destination scope.</summary>
    /// <remarks>Applied evidence requires a correlated response; a lost response remains uncertain without replay.</remarks>
    public async ValueTask<SecretOutcome<InfisicalFolderMove>> MoveFolderAsync(SecretReference target,
        InfisicalFolderAddress destination, InfisicalNativeAuthority authority, MutationReceipt receipt,
        CancellationToken cancellationToken = default)
    {
        Connection.ThrowIfDisposed(cancellationToken);
        return await InfisicalOperationBudget.RunAsync(Connection.OperationTimeout, Connection.Time, cancellationToken,
            InfisicalOperation.Native, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched, shutdown: Connection.Shutdown).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalFolderMove>> ExecuteAsync(CancellationToken operationToken)
        {
            ArgumentNullException.ThrowIfNull(destination);
            if (target.Address is not InfisicalFolderAddress { Id: not null } address ||
                address.ProjectId != destination.ProjectId || !authority.Matches(Authority, destination))
            {
                return SecretOutcome<InfisicalFolderMove>.Failure(SecretStatus.Invalid);
            }
            var outcome = await ReadOrganizationAsync(Connection, target,
                new(HttpMethod.Post, InfisicalNativeOperationKind.MoveFolder),
                maximum => InfisicalOperationBudget.Serialize(writer =>
                {
                    writer.WriteStartObject();
                    writer.WriteString("projectId", address.ProjectId);
                    writer.WriteString("folderId", address.Id);
                    writer.WriteString("destinationEnvironment", destination.Environment);
                    writer.WriteString("destinationPath", destination.Folder);
                    writer.WriteEndObject();
                }, maximum),
                authority, receipt, OrganizationWireContext.Default.MoveSecretFolderResult, (item, _) =>
                {
                    if (item.FolderId != address.Id || item.SourceEnvironment != address.Environment ||
                        item.DestinationEnvironment != destination.Environment || item.DestinationPath != destination.Folder)
                        throw new JsonException();
                    return new InfisicalFolderMove(item.FolderId, item.SourceEnvironment, item.SourcePath,
                        item.DestinationEnvironment, item.DestinationPath);
                }, operationToken).ConfigureAwait(false);
            if (outcome.IsSuccess) Connection.Receipts.Record(receipt, DispatchEvidence.Applied);
            return outcome;
        }
    }
}

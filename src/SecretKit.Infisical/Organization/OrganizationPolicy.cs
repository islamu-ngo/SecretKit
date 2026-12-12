using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Internal;
using SecretKit.Infisical.Internal.Organization;
using SecretKit.Internal;
using static SecretKit.Infisical.Internal.Organization.OrganizationProjection;

namespace SecretKit.Infisical;

public sealed partial class InfisicalPolicyClient
{
    /// <summary>Creates an environment selected by slug under explicit native authority and retained dispatch evidence.</summary>
    public ValueTask<SecretOutcome<InfisicalEnvironment>> CreateEnvironmentAsync(SecretReference target,
        string name, InfisicalNativeAuthority authority, MutationReceipt receipt, double? position = null,
        CancellationToken cancellationToken = default)
    {
        _admission.Check(cancellationToken);
        InfisicalNativeAddress.NativeText(name, 255);
        if (position is { } number && (!double.IsFinite(number) || number < 1))
        {
            throw new ArgumentException("Invalid environment position.");
        }
        if (target.Address is not InfisicalEnvironmentAddress { Selection: InfisicalOrganizationSelector.Slug } address)
        {
            return ValueTask.FromResult(SecretOutcome<InfisicalEnvironment>.Failure(new SecretError(SecretErrorCode.Invalid)));
        }
        return _organization.EnvironmentOperationAsync(target, new() { Method = HttpMethod.Post },
            maximum => InfisicalOperationBudget.Serialize(writer =>
            {
                writer.WriteStartObject();
                writer.WriteString(propertyName: "name", value: name);
                InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "slug", value: address.Selector);
                InfisicalOperationBudget.WriteOptionalNumber(writer, "position", position);
                writer.WriteEndObject();
            }, maximum),
            authority, receipt, cancellationToken);
    }

    /// <summary>Updates supplied environment fields by native ID; cancellation does not undo a dispatched change.</summary>
    public ValueTask<SecretOutcome<InfisicalEnvironment>> UpdateEnvironmentAsync(SecretReference target,
        InfisicalNativeAuthority authority, MutationReceipt receipt, string? name = null, string? slug = null,
        double? position = null, CancellationToken cancellationToken = default)
    {
        _admission.Check(cancellationToken);
        if (name is not null) { InfisicalNativeAddress.NativeText(name, 255); }
        if (slug is not null) { InfisicalNativeAddress.NativeText(slug, 64); }
        if (position is { } number && !double.IsFinite(number))
        {
            throw new ArgumentException("Invalid environment position.");
        }
        return _organization.EnvironmentOperationAsync(target, new() { Method = HttpMethod.Patch },
            maximum => InfisicalOperationBudget.Serialize(writer =>
            {
                writer.WriteStartObject();
                InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "name", value: name);
                InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "slug", value: slug);
                InfisicalOperationBudget.WriteOptionalNumber(writer, "position", position);
                writer.WriteEndObject();
            }, maximum),
            authority, receipt, cancellationToken);
    }

    /// <summary>Deletes by native ID, with hard deletion only when explicitly selected; retain receipt uncertainty.</summary>
    public ValueTask<SecretOutcome<InfisicalEnvironment>> DeleteEnvironmentAsync(SecretReference target,
        InfisicalNativeAuthority authority, MutationReceipt receipt, bool hardDelete = false,
        CancellationToken cancellationToken = default) =>
        _organization.EnvironmentOperationAsync(target, new() { Method = HttpMethod.Delete, HardDelete = hardDelete },
            null, authority, receipt, cancellationToken);

    /// <summary>Explicitly restores a selected native environment; no automatic recovery or mutation replay occurs.</summary>
    public ValueTask<SecretOutcome<InfisicalEnvironment>> RestoreEnvironmentAsync(SecretReference target,
        InfisicalNativeAuthority authority, MutationReceipt receipt, CancellationToken cancellationToken = default) =>
        _organization.EnvironmentOperationAsync(target,
            new() { Method = HttpMethod.Post, Kind = InfisicalNativeOperationKind.RestoreEnvironment },
            null, authority, receipt, cancellationToken);

    /// <summary>Creates a slug-selected tag using explicit native authority and a caller-held mutation receipt.</summary>
    public ValueTask<SecretOutcome<InfisicalTag>> CreateTagAsync(SecretReference target, string color,
        InfisicalNativeAuthority authority, MutationReceipt receipt, CancellationToken cancellationToken = default)
    {
        _admission.Check(cancellationToken);
        InfisicalNativeAddress.NativeText(color);
        if (target.Address is not InfisicalTagAddress { Selection: InfisicalOrganizationSelector.Slug, Selector: not null } address)
        {
            return ValueTask.FromResult(SecretOutcome<InfisicalTag>.Failure(new SecretError(SecretErrorCode.Invalid)));
        }
        return _organization.TagOperationAsync(target, HttpMethod.Post, maximum => InfisicalOperationBudget.Serialize(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString(propertyName: "slug", value: address.Selector);
            writer.WriteString(propertyName: "color", value: color);
            writer.WriteEndObject();
        }, maximum), authority, receipt, cancellationToken);
    }

    /// <summary>Updates an ID-selected tag; a missing or mismatched response leaves the outcome Unknown.</summary>
    public ValueTask<SecretOutcome<InfisicalTag>> UpdateTagAsync(SecretReference target, string slug, string color,
        InfisicalNativeAuthority authority, MutationReceipt receipt, CancellationToken cancellationToken = default)
    {
        _admission.Check(cancellationToken);
        InfisicalNativeAddress.NativeText(slug, 64);
        InfisicalNativeAddress.NativeText(color);
        return _organization.TagOperationAsync(target, HttpMethod.Patch, maximum => InfisicalOperationBudget.Serialize(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString(propertyName: "slug", value: slug);
            writer.WriteString(propertyName: "color", value: color);
            writer.WriteEndObject();
        }, maximum), authority, receipt, cancellationToken);
    }

    /// <summary>Deletes an ID-selected tag; retain the receipt across cancellation and uncertain responses.</summary>
    public ValueTask<SecretOutcome<InfisicalTag>> DeleteTagAsync(SecretReference target,
        InfisicalNativeAuthority authority, MutationReceipt receipt, CancellationToken cancellationToken = default) =>
        _organization.TagOperationAsync(target, HttpMethod.Delete, null, authority, receipt, cancellationToken);

    /// <summary>Creates a named child under explicit scope and native authority; receipt evidence is retained on failure.</summary>
    public ValueTask<SecretOutcome<InfisicalFolder>> CreateFolderAsync(SecretReference target,
        InfisicalNativeAuthority authority, MutationReceipt receipt, string? description = null,
        CancellationToken cancellationToken = default) =>
        ChangeFolderAsync(target, authority, receipt, HttpMethod.Post, description, clearDescription: false, cancellationToken);

    /// <summary>Updates an ID-selected named folder, distinguishing omitted and explicitly cleared description.</summary>
    public ValueTask<SecretOutcome<InfisicalFolder>> UpdateFolderAsync(SecretReference target,
        InfisicalNativeAuthority authority, MutationReceipt receipt, string? description = null,
        bool clearDescription = false, CancellationToken cancellationToken = default) =>
        ChangeFolderAsync(target, authority, receipt, HttpMethod.Patch, description, clearDescription, cancellationToken);

    private ValueTask<SecretOutcome<InfisicalFolder>> ChangeFolderAsync(SecretReference target,
        InfisicalNativeAuthority authority, MutationReceipt receipt, HttpMethod method, string? description,
        bool clearDescription, CancellationToken cancellationToken)
    {
        _admission.Check(cancellationToken);
        if (description?.Length > 4096 || (description is not null && clearDescription))
        {
            throw new ArgumentException("Invalid folder description.");
        }
        if (target.Address is not InfisicalFolderAddress { Name: not null } address)
        {
            return ValueTask.FromResult(SecretOutcome<InfisicalFolder>.Failure(new SecretError(SecretErrorCode.Invalid)));
        }
        return _organization.FolderOperationAsync(target, method, maximum => InfisicalOperationBudget.Serialize(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString(propertyName: "projectId", value: address.ProjectId);
            writer.WriteString(propertyName: "environment", value: address.Environment);
            writer.WriteString(propertyName: "path", value: address.Folder);
            writer.WriteString(propertyName: "name", value: address.Name);
            if (description is not null || clearDescription) writer.WriteString(propertyName: "description", value: description);
            writer.WriteEndObject();
        }, maximum), authority, receipt, cancellationToken);
    }

    /// <summary>Deletes a selected folder with explicit optional force; cancellation is not remote rollback.</summary>
    public ValueTask<SecretOutcome<InfisicalFolder>> DeleteFolderAsync(SecretReference target,
        InfisicalNativeAuthority authority, MutationReceipt receipt, bool forceDelete = false,
        CancellationToken cancellationToken = default)
    {
        _admission.Check(cancellationToken);
        if (target.Address is not InfisicalFolderAddress address)
        {
            return ValueTask.FromResult(SecretOutcome<InfisicalFolder>.Failure(new SecretError(SecretErrorCode.Invalid)));
        }
        return _organization.FolderOperationAsync(target, HttpMethod.Delete, maximum => InfisicalOperationBudget.Serialize(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString(propertyName: "projectId", value: address.ProjectId);
            writer.WriteString(propertyName: "environment", value: address.Environment);
            writer.WriteString(propertyName: "path", value: address.Folder);
            writer.WriteBoolean("forceDelete", forceDelete);
            writer.WriteEndObject();
        }, maximum), authority, receipt, cancellationToken);
    }

    /// <summary>Updates bounded distinct folder IDs while retaining partial response coverage.</summary>
    /// <remarks>A successful list can be incomplete; only complete correspondence marks the envelope Applied.
    /// Retain the receipt after Unknown or cancellation; this is not an atomic batch or a replay guarantee.</remarks>
    public ValueTask<SecretOutcome<InfisicalNativeList<InfisicalFolder>>> UpdateFoldersAsync(SecretReference target,
        IReadOnlyList<InfisicalFolderUpdate> updates, InfisicalNativeAuthority authority, MutationReceipt receipt,
        CancellationToken cancellationToken = default) =>
        _organization.UpdateFoldersAsync(target, updates, authority, receipt, cancellationToken);

    /// <summary>Moves a selected folder only within the explicit authority's source and destination scope.</summary>
    /// <remarks>Applied evidence requires a correlated response; a lost response remains uncertain without replay.</remarks>
    public async ValueTask<SecretOutcome<InfisicalFolderMove>> MoveFolderAsync(SecretReference target,
        InfisicalFolderAddress destination, InfisicalNativeAuthority authority, MutationReceipt receipt,
        CancellationToken cancellationToken = default)
    {
        _admission.Check(cancellationToken);
        return await InfisicalOperationBudget.RunWithBudgetAsync(_timing.Timeout, _timing.Clock,
            InfisicalOperation.Native, ExecuteAsync, () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
            shutdown: _admission.Shutdown, caller: cancellationToken).ConfigureAwait(false);

        async ValueTask<SecretOutcome<InfisicalFolderMove>> ExecuteAsync(OperationBudget budget)
        {
            ArgumentNullException.ThrowIfNull(destination);
            if (target.Address is not InfisicalFolderAddress { Id: not null } address ||
                address.ProjectId != destination.ProjectId || !authority.Matches(Authority, destination))
            {
                return SecretOutcome<InfisicalFolderMove>.Failure(new SecretError(SecretErrorCode.Invalid));
            }
            return await ReadOrganizationAsync(_dispatch, target,
                new() { Method = HttpMethod.Post, Kind = InfisicalNativeOperationKind.MoveFolder },
                maximum => InfisicalOperationBudget.Serialize(writer =>
                {
                    writer.WriteStartObject();
                    writer.WriteString(propertyName: "projectId", value: address.ProjectId);
                    writer.WriteString(propertyName: "folderId", value: address.Id);
                    writer.WriteString(propertyName: "destinationEnvironment", value: destination.Environment);
                    writer.WriteString(propertyName: "destinationPath", value: destination.Folder);
                    writer.WriteEndObject();
                }, maximum),
                authority, receipt, OrganizationWireContext.Default.MoveSecretFolderResult, (item, _) =>
                {
                    if (item.FolderId != address.Id || item.SourceEnvironment != address.Environment ||
                        item.DestinationEnvironment != destination.Environment || item.DestinationPath != destination.Folder)
                        throw new JsonException();
                    return new InfisicalFolderMove(id: item.FolderId, item.SourceEnvironment, item.SourcePath,
                        item.DestinationEnvironment, item.DestinationPath);
                }, budget).ConfigureAwait(false);
        }
    }
}

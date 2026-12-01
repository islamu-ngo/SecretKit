using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical;

[JsonSerializable(typeof(GetEnvironmentByIdResult))]
[JsonSerializable(typeof(GetEnvironmentBySlugResult))]
[JsonSerializable(typeof(CreateEnvironmentResult))]
[JsonSerializable(typeof(UpdateEnvironmentResult))]
[JsonSerializable(typeof(DeleteEnvironmentResult))]
[JsonSerializable(typeof(RestoreEnvironmentResult))]
[JsonSerializable(typeof(GetSecretTagByIdResult))]
[JsonSerializable(typeof(GetSecretTagBySlugResult))]
[JsonSerializable(typeof(CreateSecretTagResult))]
[JsonSerializable(typeof(UpdateSecretTagResult))]
[JsonSerializable(typeof(DeleteSecretTagResult))]
[JsonSerializable(typeof(ListSecretTagsResult))]
[JsonSerializable(typeof(GetSecretFolderByIdResult))]
[JsonSerializable(typeof(CreateSecretFolderResult))]
[JsonSerializable(typeof(UpdateSecretFolderResult))]
[JsonSerializable(typeof(DeleteSecretFolderResult))]
[JsonSerializable(typeof(ListSecretFoldersResult))]
[JsonSerializable(typeof(UpdateSecretFoldersBatchResult))]
[JsonSerializable(typeof(MoveSecretFolderResult))]
[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata, MaxDepth = 32,
    AllowDuplicateProperties = false, RespectNullableAnnotations = true,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    Converters = [typeof(WireDateTimeOffsetConverter)])]
internal sealed partial class OrganizationWireContext : JsonSerializerContext;

internal static class OrganizationProjection
{
    internal static ValueTask<SecretOutcome<TResult>> ReadOrganizationAsync<TWire, TResult>(InfisicalConnection _connection,
        SecretReference target, InfisicalNativeOperation operation, Func<int, byte[]>? payload,
        InfisicalNativeAuthority? authority, MutationReceipt? receipt, JsonTypeInfo<TWire> metadata,
        Func<TWire, CancellationToken, TResult> project, CancellationToken cancellationToken)
        where TWire : class, IWireResponse where TResult : class =>
        _connection.Dispatch.NativeResponseAsync(target, operation, payload, authority, receipt,
            readResponse: (request, budget) => _connection.Dispatch.ReadResponseAsync<TResult>(request, budget, async (response, limit, token) =>
            {
                TWire? value = await WireMaterialScope.ReadAsync(response, limit, metadata, token).ConfigureAwait(false);
                return value is null ? null : project(value, token);
            }, receipt, target, authority?.Tokens, typedResponse: true),
            cancellationToken: cancellationToken);

    internal static InfisicalEnvironment ProjectEnvironment(InfisicalEnvironmentAddress address, string project,
        string id, string name, string slug, double position, DateTimeOffset? softDeletedAt,
        DateTimeOffset? deleteAfter)
    {
        if (project != address.ProjectId || !Guid.TryParse(id, out _) || !double.IsFinite(position) ||
            (address.Selection == InfisicalOrganizationSelector.Id ? id != address.Selector : slug != address.Selector))
            throw new JsonException();
        return new(id, project, name, slug, position, softDeletedAt, deleteAfter);
    }

    internal static void RequireOrganizationProject(string actual, string expected)
    {
        if (actual != expected) throw new JsonException();
    }

    internal static InfisicalTag ProjectTag(InfisicalTagAddress address, string project,
        string id, string slug, string? color, string? name = null)
    {
        if (project != address.ProjectId || !Guid.TryParse(id, out _) ||
            (address.Selector is not null &&
                (address.Selection == InfisicalOrganizationSelector.Id ? id != address.Selector : slug != address.Selector)))
            throw new JsonException();
        return new(id, project, slug, color, name);
    }

    internal static InfisicalFolder ProjectFolder(InfisicalFolderAddress address, string environmentId,
        string id, string name, string? parentId, string? path, string? description, bool selected = false)
    {
        if (environmentId != address.EnvironmentId || !Guid.TryParse(id, out _) ||
            (selected && ((address.Id is not null && id != address.Id) ||
                (address.Name is not null && name != address.Name))))
            throw new JsonException();
        return new(id, environmentId, name, parentId, path, description);
    }

    internal static InfisicalFolder ProjectListedFolder(InfisicalFolderAddress address,
        ListSecretFoldersResultFoldersItem item) =>
        ProjectFolder(address, item.EnvId, item.Id, item.Name, item.ParentId, item.RelativePath, item.Description);

    internal static InfisicalNativeList<TResult> ProjectOrganizationList<TItem, TResult>(
        TItem[] items, int maximumItems, Func<TItem, TResult> project, CancellationToken cancellationToken)
        where TItem : class where TResult : notnull
    {
        int count = Math.Min(items.Length, maximumItems);
        var result = new List<TResult>(count);
        for (int i = 0; i < count; ++i)
        {
            cancellationToken.ThrowIfCancellationRequested();
            result.Add(project(items[i] ?? throw new JsonException()));
        }
        return new(result, count == items.Length);
    }
}

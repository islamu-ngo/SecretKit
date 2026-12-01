using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical;

[JsonSerializable(typeof(GetSecretImportResult))]
[JsonSerializable(typeof(CreateSecretImportResult))]
[JsonSerializable(typeof(UpdateSecretImportResult))]
[JsonSerializable(typeof(DeleteSecretImportResult))]
[JsonSerializable(typeof(ListSecretImportsResult))]
[JsonSerializable(typeof(GetRawSecretsFromImportsResult))]
[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata, MaxDepth = 32,
    AllowDuplicateProperties = false, RespectNullableAnnotations = true,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    Converters = [typeof(WireDateTimeOffsetConverter)])]
internal sealed partial class ImportWireContext : JsonSerializerContext;

public sealed partial class InfisicalImportClient
{
    private ValueTask<SecretOutcome<TResult>> ReadImportAsync<TWire, TResult>(
        SecretReference target, InfisicalNativeOperation operation, Func<int, byte[]>? payload,
        InfisicalNativeAuthority? authority, MutationReceipt? receipt, JsonTypeInfo<TWire> metadata,
        Func<TWire, TResult> project, CancellationToken cancellationToken)
        where TWire : class, IWireResponse where TResult : class =>
        InfisicalOperationBudget.RunWithBudgetAsync(Connection.OperationTimeout, Connection.Time, InfisicalOperation.Native,
            operationBudget => Connection.Dispatch.NativeResponseAsync(target, operation, payload, authority, receipt,
            (request, budget) => Connection.Dispatch.ReadResponseAsync<TResult>(request, budget, async (response, limit, token) =>
            {
                TWire? wire = await WireMaterialScope.ReadAsync(response, limit, metadata, token).ConfigureAwait(false);
                if (wire is null) return null;
                TResult result = project(wire);
                // Configuration acknowledgement is not destination application or intended delivery.
                if (receipt is not null) Connection.Receipts.Record(receipt, DispatchEvidence.Applied);
                budget.Check();
                return result;
            }, receipt, target, authority?.Tokens, typedResponse: true), operationBudget),
            () => receipt?.Evidence ?? DispatchEvidence.NotDispatched,
            shutdown: Connection.Shutdown, caller: cancellationToken);

    private static InfisicalImport ProjectImport(GetSecretImportResultSecretImport item, InfisicalImportAddress address)
    {
        if (item.ProjectId != address.ProjectId || item.SecretPath != address.Folder ||
            item.Environment.Slug != address.Environment)
            throw new JsonException();
        return MatchImport(address, new(item.Id, item.FolderId, item.ImportEnv.Slug, item.ImportPath, null,
            item.Position, item.IsReplication, item.IsReplicationSuccess, item.ReplicationStatus, item.LastReplicated));
    }

    private static InfisicalNativeList<InfisicalImport> ProjectListedImports(ListSecretImportsResult result,
        InfisicalImportAddress address, int maximumItems)
    {
        int count = Math.Min(result.SecretImports.Length, maximumItems);
        var imports = new List<InfisicalImport>(count);
        var ids = new HashSet<Guid>();
        foreach (var item in result.SecretImports)
        {
            if (item is null || !Guid.TryParseExact(item.Id, "D", out Guid id) || !ids.Add(id))
                throw new JsonException();
            var import = MatchImport(address, new(item.Id, item.FolderId, item.ImportEnv.Slug, item.ImportPath,
                item.ImportEnv.HasProjectId ? item.ImportEnv.ProjectId : null,
                item.Position, item.IsReplication, item.IsReplicationSuccess, item.ReplicationStatus, item.LastReplicated));
            if (imports.Count < count) imports.Add(import);
        }
        return new(imports, count == result.SecretImports.Length);
    }

    private static InfisicalImport MatchImport(InfisicalImportAddress address, InfisicalImport import,
        string? sourceEnvironment = null, string? sourcePath = null, bool? replication = null)
    {
        if (import.FolderId != address.FolderId || !double.IsFinite(import.Position) ||
            (address.ImportId is not null && import.Id != address.ImportId) ||
            (sourceEnvironment is not null && import.SourceEnvironment != sourceEnvironment) ||
            (sourcePath is not null && import.SourcePath != sourcePath) ||
            (replication is not null && import.IsReplication != replication))
            throw new JsonException();

        try
        {
            InfisicalNativeAddress.NativeFolder(import.SourcePath);
            InfisicalNativeAddress.NativeText(import.SourceEnvironment);
        }
        catch (ArgumentException) { throw new JsonException(); }
        return import;
    }

    private static InfisicalImportedSecrets ProjectImportedSecrets(GetRawSecretsFromImportsResult result,
        int maximumItems, CancellationToken token)
    {
        if (result.Secrets.Length > 1000) throw new JsonException();
        var secrets = new List<InfisicalImportedSecret>();
        var groups = new List<InfisicalImportedSecretGroup>(result.Secrets.Length);
        bool complete = true;
        foreach (var group in result.Secrets)
        {
            token.ThrowIfCancellationRequested();
            if (group is null || !group.HasFolderId || !Guid.TryParse(group.FolderId, out _))
                throw new JsonException();

            int start = secrets.Count;
            foreach (var item in group.Secrets)
            {
                token.ThrowIfCancellationRequested();
                if (item is null || item.Environment != group.Environment || item.Type != "shared" ||
                    item.Version.PositiveInt32 is not { } version)
                    throw new JsonException();
                if (secrets.Count == maximumItems)
                {
                    complete = false;
                    continue;
                }
                // Workspace and source coordinates describe the server-resolved group, not the destination.
                secrets.Add(new(item.SecretKey, item.Workspace, group.Environment, group.SecretPath,
                    version.ToString(CultureInfo.InvariantCulture), item.SecretValue));
            }
            groups.Add(new(group.Environment, group.SecretPath, group.FolderId, secrets.Skip(start)));
        }
        return new(secrets, groups, complete);
    }
}

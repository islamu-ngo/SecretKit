using System.Globalization;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Internal.Imports;

internal readonly struct ImportReplication
{
    internal required bool? Requested { get; init; }
    internal required bool? ReportedSuccessful { get; init; }
    internal required string? Status { get; init; }
    internal required DateTimeOffset? LastReplicated { get; init; }
}

internal static class ImportProjection
{
    internal static InfisicalImport ProjectImport(GetSecretImportResultSecretImport item, InfisicalImportAddress address)
    {
        if (item.ProjectId != address.ProjectId || item.SecretPath != address.Folder ||
            item.Environment.Slug != address.Environment)
            throw new JsonException();
        return MatchImport(address, new(item.Id, item.FolderId, ObservedSource(environment: item.ImportEnv.Slug, path: item.ImportPath),
            item.Position, new()
            {
                Requested = item.IsReplication,
                ReportedSuccessful = item.IsReplicationSuccess,
                Status = item.ReplicationStatus,
                LastReplicated = item.LastReplicated
            }));
    }

    internal static InfisicalNativeList<InfisicalImport> ProjectListedImports(ListSecretImportsResult result,
        InfisicalImportAddress address, int maximumItems)
    {
        int count = Math.Min(val1: result.SecretImports.Length, val2: maximumItems);
        var imports = new List<InfisicalImport>(count);
        var ids = new HashSet<Guid>();
        foreach (var item in result.SecretImports)
        {
            if (item is null || !WireUuidFormat.TryParse(item.Id, out Guid id) || !ids.Add(id))
                throw new JsonException();
            var import = MatchImport(address, new(item.Id, item.FolderId, ObservedSource(environment: item.ImportEnv.Slug, path: item.ImportPath,
                projectId: item.ImportEnv.HasProjectId ? item.ImportEnv.ProjectId : null),
                item.Position, new()
                {
                    Requested = item.IsReplication,
                    ReportedSuccessful = item.IsReplicationSuccess,
                    Status = item.ReplicationStatus,
                    LastReplicated = item.LastReplicated
                }));
            if (imports.Count < count) imports.Add(import);
        }
        return new(imports, count == result.SecretImports.Length);
    }

    internal static InfisicalImportSource ObservedSource(string environment, string path, string? projectId = null)
    {
        try { return new(environment, path, sourceProjectId: projectId); }
        catch (ArgumentException) { throw new JsonException(); }
    }

    internal static InfisicalImport MatchImport(InfisicalImportAddress address, InfisicalImport import,
        string? sourceEnvironment = null, string? sourcePath = null, bool? replication = null)
    {
        if (!MatchesDestination(address, import) ||
            (sourceEnvironment is not null && import.SourceEnvironment != sourceEnvironment) ||
            (sourcePath is not null && import.SourcePath != sourcePath) ||
            (replication is not null && import.IsReplication != replication))
            throw new JsonException();

        return import;
    }

    private static bool MatchesDestination(InfisicalImportAddress address, InfisicalImport import) =>
        import.FolderId == address.FolderId && double.IsFinite(import.Position) &&
        (address.ImportId is null || import.Id == address.ImportId);

    internal static InfisicalImportedSecrets ProjectImportedSecrets(GetRawSecretsFromImportsResult result,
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
                int version = ValidateImportedSecret(item, group.Environment);
                if (secrets.Count == maximumItems)
                {
                    complete = false;
                    continue;
                }
                // Workspace and source coordinates describe the server-resolved group, not the destination.
                secrets.Add(new(key: item.SecretKey, project: item.Workspace, group.Environment, path: group.SecretPath,
                    version: version.ToString(CultureInfo.InvariantCulture), item.SecretValue));
            }
            groups.Add(new(group.Environment, path: group.SecretPath, group.FolderId, secrets.Skip(start)));
        }
        return new(secrets, groups, complete);
    }

    private static int ValidateImportedSecret(GetRawSecretsFromImportsResultSecretsItemSecretsItem item, string environment)
    {
        if (item is null || item.Environment != environment || item.Type != "shared" ||
            item.Version.PositiveInt32 is not { } version)
            throw new JsonException();
        return version;
    }
}

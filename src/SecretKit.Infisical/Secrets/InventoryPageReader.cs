using System.Collections.ObjectModel;
using System.Globalization;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Internal.Secrets;

internal enum InventoryEvidence { Portable, Native }

internal sealed class InventoryPageReader(InfisicalConnection connection, InfisicalInventoryContext context,
    InventoryEvidence evidence)
{
    internal SecretErrorCode? Parse(ListSecretsV4Result page, SecretLocation location)
    {
        if (page.Secrets is not { } rows) return SecretErrorCode.UncertainResponse;
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var observation in rows)
        {
            context.Budget.Check();
            if (AtLimit(context.Entries.Count)) return null;
            if (observation.Value is not { } row) return SecretErrorCode.UncertainResponse;
            if (ReadDirect(row, location, names) is { } error) return error;
        }
        return context.Selection.IncludeImports ? ReadImports(page, location) : null;
    }

    private SecretErrorCode? ReadDirect(InventoryWireRow row, SecretLocation location, HashSet<string> names)
    {
        if (!SecretLocation.Segment(row.SecretKey.Value)) return SecretErrorCode.UncertainResponse;
        string key = row.SecretKey.Value;
        SecretErrorCode? scope = ReadScope(row, project: location.ProjectId, location.Environment, path: location.Folder, evidence);
        if (scope == SecretErrorCode.InvalidResponse || evidence == InventoryEvidence.Portable && scope is not null)
            return scope;
        if (!names.Add(key)) return SecretErrorCode.InvalidResponse;
        if (row.Id.Value is { Length: > 0 } id && !context.ResourceIds.Add(id))
            return SecretErrorCode.InvalidResponse;

        var reference = new SecretReference(connection.Authority, new InfisicalSecretAddress(location, key));
        var revision = QualifyRevision(row, location, scope);
        context.Entries.Add(CreateEntry(row, location, reference, revision, null));
        return null;
    }

    private InfisicalSecretRevision? QualifyRevision(InventoryWireRow row, SecretLocation location, SecretErrorCode? scope)
    {
        if (evidence != InventoryEvidence.Native) return null;
        var revision = scope is null
            ? InfisicalSecretRevision.Observe(connection.Transport.Origin, location, row.Id.Value, Version(row))
            : null;
        if (revision is null) context.Reasons.Add(InfisicalInventoryIncompleteReason.RevisionUnestablished);
        return revision;
    }

    private SecretErrorCode? ReadImports(ListSecretsV4Result page, SecretLocation location)
    {
        if (page.Imports.Value is not { } imports)
        {
            context.Reasons.Add(InfisicalInventoryIncompleteReason.ImportProvenanceUnestablished);
            return null;
        }
        int order = 0;
        foreach (var observation in imports)
        {
            context.Budget.Check();
            // Count even empty groups so they cannot create an unbounded result.
            if (AtLimit(context.Groups.Count)) break;
            if (observation.Value is not { } group) return SecretErrorCode.UncertainResponse;
            if (ReadGroup(group, location, order++) is { } error) return error;
            if (context.Reasons.Contains(InfisicalInventoryIncompleteReason.ItemLimit)) break;
        }
        return null;
    }

    private SecretErrorCode? ReadGroup(InventoryWireImport group, SecretLocation location, int order)
    {
        string? path = group.SecretPath.Value;
        if (path is not null && !SecretLocation.CanonicalPath(path)) return SecretErrorCode.InvalidResponse;

        var source = new ImportSource(Environment: ValidText(group.Environment.Value) ? group.Environment.Value : null, path);
        if (!source.Established) context.Reasons.Add(InfisicalInventoryIncompleteReason.ImportProvenanceUnestablished);
        if (group.Secrets.Value is not { } rows) return SecretErrorCode.UncertainResponse;
        var entries = new List<InfisicalInventoryEntry>();
        foreach (var candidate in rows)
        {
            context.Budget.Check();
            if (AtLimit(context.Entries.Count)) break;
            if (candidate.Value is not { } row) return SecretErrorCode.UncertainResponse;
            if (ReadCandidate(row, location, source, entries) is { } error) return error;
        }
        context.Groups.Add(new(order, destinationPath: location.Folder, sourceEnvironment: source.Environment, sourcePath: source.Path, entries.AsReadOnly(), source.Established));
        return null;
    }

    private SecretErrorCode? ReadCandidate(InventoryWireRow row, SecretLocation location, ImportSource source,
        List<InfisicalInventoryEntry> entries)
    {
        if (!ValidText(row.SecretKey.Value) || row.SecretKey.Value is "." or "..") return SecretErrorCode.UncertainResponse;
        var scope = ReadScope(row, project: location.ProjectId, source.Environment, source.Path, InventoryEvidence.Native);
        if (scope == SecretErrorCode.InvalidResponse) return scope;
        if (scope == SecretErrorCode.UncertainResponse)
            context.Reasons.Add(InfisicalInventoryIncompleteReason.ImportProvenanceUnestablished);

        var entry = CreateEntry(row, location, reference: null, revision: null, source);
        entries.Add(entry);
        context.Entries.Add(entry);
        return null;
    }

    private InfisicalInventoryEntry CreateEntry(InventoryWireRow row, SecretLocation location,
        SecretReference? reference, InfisicalSecretRevision? revision, ImportSource? source)
    {
        var tagIds = ReadTags(row);
        bool? rotated = row.IsRotatedSecret.State == InventoryFieldState.Value ? row.IsRotatedSecret.Value : null;
        DateTimeOffset? updatedAt = DateTimeOffset.TryParse(row.UpdatedAt.Value, CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind, out DateTimeOffset date) ? date : null;
        return new(key: row.SecretKey.Value, location.Folder,
            source is null ? InfisicalInventoryOrigin.Direct : InfisicalInventoryOrigin.Imported,
            reference, revision, Version(row)?.ToString(CultureInfo.InvariantCulture),
            connection.Timing.Clock.GetUtcNow(), updatedAt, tagIds, rotated, sourceEnvironment: source?.Environment, sourcePath: source?.Path);
    }

    private ReadOnlyCollection<string>? ReadTags(InventoryWireRow row)
    {
        if (row.Tags.Value is not { } tags) return null;
        var ids = new List<string>();
        foreach (var tag in tags)
        {
            context.Budget.Check();
            if (tag.Value?.Id.Value is not { } tagId || !Guid.TryParse(tagId, out _)) return null;
            ids.Add(tagId);
        }
        return ids.AsReadOnly();
    }

    private bool AtLimit(int count)
    {
        if (count < context.Selection.MaximumItems) return false;
        context.Reasons.Add(InfisicalInventoryIncompleteReason.ItemLimit);
        return true;
    }

    private static bool ValidText(string? value) =>
        !string.IsNullOrWhiteSpace(value) && value.Length <= 1024 && !value.Any(char.IsControl);

    private static int? Version(InventoryWireRow row) =>
        row.Version.State == InventoryFieldState.Value ? row.Version.Value : null;

    private static SecretErrorCode? ReadScope(InventoryWireRow row, string project, string? environment,
        string? path, InventoryEvidence requirement)
    {
        bool complete = true;
        foreach ((InventoryField<string> field, string? expected) in new[]
        {
            (row.Workspace, project), (row.Environment, environment), (row.SecretPath, path), (row.Type, "shared")
        })
        {
            if (expected is null) continue;
            if (field.State == InventoryFieldState.Missing && requirement == InventoryEvidence.Portable) continue;
            if (field.State != InventoryFieldState.Value) { complete = false; continue; }
            if (field.Value != expected) return SecretErrorCode.InvalidResponse;
        }
        return complete ? null : SecretErrorCode.UncertainResponse;
    }

    private sealed record ImportSource(string? Environment, string? Path)
    {
        internal bool Established => Environment is not null && Path is not null;
        public override string ToString() => "[ImportSource]";
    }
}

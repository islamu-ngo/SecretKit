using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Internal;
using SecretKit.Infisical.Internal.Secrets;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical;

/// <summary>Whether metadata describes a direct resource or an unresolved imported candidate.</summary>
public enum InfisicalInventoryOrigin
{
    /// <summary>A resource in the selected direct folder.</summary>
    Direct,
    /// <summary>An imported candidate, not a local writable resource or effective winner.</summary>
    Imported
}

/// <summary>Closed reasons why the selected visible view could not be fully established.</summary>
public enum InfisicalInventoryIncompleteReason
{
    /// <summary>The aggregate entry allowance was exhausted.</summary>
    ItemLimit,
    /// <summary>The aggregate folder allowance was exhausted.</summary>
    FolderLimit,
    /// <summary>The aggregate request allowance was exhausted.</summary>
    RequestLimit,
    /// <summary>A response or aggregate consumed-body byte allowance was exceeded.</summary>
    ByteLimit,
    /// <summary>Children remain beyond the selected depth.</summary>
    DepthLimit,
    /// <summary>A selected child could not be enumerated.</summary>
    FolderFailure,
    /// <summary>Returned evidence did not establish direct-child ancestry.</summary>
    AncestryUnestablished,
    /// <summary>A direct row lacks the evidence required for a native revision.</summary>
    RevisionUnestablished,
    /// <summary>Returned import source evidence is missing or malformed.</summary>
    ImportProvenanceUnestablished
}

/// <summary>Folder coverage requested for value-free metadata inventory.</summary>
public enum InfisicalInventoryTraversal
{
    /// <summary>Inspect the selected folder only.</summary>
    Direct,
    /// <summary>Inspect the selected folder and bounded descendants.</summary>
    Recursive
}

/// <summary>An authority-bound, value-free selection with operation-wide resource limits.</summary>
public sealed class InfisicalInventorySelection : SecretInventoryScope
{
    /// <summary>Selects a visible folder view; recursive selection requires the expected environment UUID.</summary>
    /// <remarks>Timeout defaults to the client's operation timeout and cannot exceed it.
    /// Folder count includes the selected root. Depth zero still checks for child presence.</remarks>
    public InfisicalInventorySelection(SecretAuthority authority, string projectId, string environment,
        string folder, InfisicalInventoryTraversal traversal = InfisicalInventoryTraversal.Direct,
        string? environmentId = null, bool includeImports = false,
        int maximumItems = 1000, int maximumFolders = 100, int maximumRequests = 100,
        int maximumResponseBytes = 1024 * 1024, int maximumDepth = 20, TimeSpan? timeout = null) : base(authority)
    {
        Location = new(projectId, environment, folder);
        ValidateTraversal(traversal, environmentId);
        if (maximumItems is < 1 or > 10000) throw new ArgumentOutOfRangeException(nameof(maximumItems));
        if (maximumFolders is < 1 or > 1000) throw new ArgumentOutOfRangeException(nameof(maximumFolders));
        if (maximumRequests is < 1 or > 1000) throw new ArgumentOutOfRangeException(nameof(maximumRequests));
        if (!TransferLimits.IsValidByteBudget(maximumResponseBytes)) throw new ArgumentOutOfRangeException(nameof(maximumResponseBytes));
        if (maximumDepth is < 0 or > 20) throw new ArgumentOutOfRangeException(nameof(maximumDepth));
        if (timeout is { } duration && (!TransferLimits.IsValidTimeout(duration)))
            throw new ArgumentOutOfRangeException(nameof(timeout));
        Traversal = traversal;
        EnvironmentId = environmentId;
        IncludeImports = includeImports;
        MaximumItems = maximumItems;
        MaximumFolders = maximumFolders;
        MaximumRequests = maximumRequests;
        MaximumResponseBytes = maximumResponseBytes;
        MaximumDepth = maximumDepth;
        Timeout = timeout;
    }

    internal SecretLocation Location { get; }

    /// <summary>The protected selected project.</summary>
    [JsonIgnore] public string ProjectId => Location.ProjectId;
    /// <summary>The protected selected environment slug.</summary>
    [JsonIgnore] public string Environment => Location.Environment;
    /// <summary>The protected canonical selected root.</summary>
    [JsonIgnore] public string Folder => Location.Folder;
    /// <summary>Selected folder coverage, with children visited serially.</summary>
    [JsonIgnore] public InfisicalInventoryTraversal Traversal { get; }
    /// <summary>The expected environment UUID for folder response validation.</summary>
    [JsonIgnore] public string? EnvironmentId { get; }
    /// <summary>Whether the value-free list includes unresolved import groups.</summary>
    [JsonIgnore] public bool IncludeImports { get; }
    /// <summary>The aggregate direct and imported entry allowance.</summary>
    [JsonIgnore] public int MaximumItems { get; }
    /// <summary>The aggregate folder allowance, including the root.</summary>
    [JsonIgnore] public int MaximumFolders { get; }
    /// <summary>The aggregate transport request allowance.</summary>
    [JsonIgnore] public int MaximumRequests { get; }
    /// <summary>The aggregate consumed-body byte allowance, including discarded fields and failures.</summary>
    [JsonIgnore] public int MaximumResponseBytes { get; }
    /// <summary>The maximum child depth relative to the selected root.</summary>
    [JsonIgnore] public int MaximumDepth { get; }
    /// <summary>The optional whole-operation timeout, bounded by the client timeout.</summary>
    [JsonIgnore] public TimeSpan? Timeout { get; }

    private static void ValidateTraversal(InfisicalInventoryTraversal traversal, string? environmentId)
    {
        if (!Enum.IsDefined(traversal)) throw new ArgumentOutOfRangeException(nameof(traversal));
        if (environmentId is null ? traversal == InfisicalInventoryTraversal.Recursive : !Guid.TryParse(environmentId, out _))
            throw new ArgumentException("Recursive inventory requires an environment UUID.", nameof(environmentId));
    }
}

/// <summary>Protected metadata only; imported candidates never contain a direct reference or revision.</summary>
public sealed class InfisicalInventoryEntry
{
    internal InfisicalInventoryEntry(string key, string folder, InfisicalInventoryOrigin origin,
        SecretReference? reference, InfisicalSecretRevision? revision, string? version, DateTimeOffset observedAt,
        DateTimeOffset? modifiedAt, IReadOnlyList<string>? tagIds, bool? isRotatedSecret,
        string? sourceEnvironment = null, string? sourcePath = null)
    {
        Key = key;
        Folder = folder;
        Origin = origin;
        Reference = reference;
        Revision = revision;
        Version = version;
        ObservedAt = observedAt;
        ModifiedAt = modifiedAt;
        TagIds = tagIds;
        IsRotatedSecret = isRotatedSecret;
        SourceEnvironment = sourceEnvironment;
        SourcePath = sourcePath;
    }

    /// <summary>The protected returned secret key.</summary>
    [JsonIgnore] public string Key { get; }
    /// <summary>The logical destination folder, not an imported source path.</summary>
    [JsonIgnore] public string Folder { get; }
    /// <summary>The direct or imported classification, not precedence.</summary>
    [JsonIgnore] public InfisicalInventoryOrigin Origin { get; }
    /// <summary>A direct reference only; it grants no write or read permission.</summary>
    [JsonIgnore] public SecretReference? Reference { get; }
    /// <summary>The existing opaque revision, only when direct returned identity is established.</summary>
    [JsonIgnore] public InfisicalSecretRevision? Revision { get; }
    /// <summary>The optional positive version, without implied qualification.</summary>
    [JsonIgnore] public string? Version { get; }
    /// <summary>The local observation time.</summary>
    [JsonIgnore] public DateTimeOffset ObservedAt { get; }
    /// <summary>The optional returned modification time.</summary>
    [JsonIgnore] public DateTimeOffset? ModifiedAt { get; }
    /// <summary>Returned tag IDs, or null when unestablished; names and colors are discarded.</summary>
    [JsonIgnore] public IReadOnlyList<string>? TagIds { get; }
    /// <summary>True or false only when the provider returned a Boolean; null means unknown.</summary>
    [JsonIgnore] public bool? IsRotatedSecret { get; }
    /// <summary>The import group's returned source environment, or null.</summary>
    [JsonIgnore] public string? SourceEnvironment { get; }
    /// <summary>The import group's returned canonical source path, or null.</summary>
    [JsonIgnore] public string? SourcePath { get; }
    /// <summary>Formats no protected metadata.</summary>
    public override string ToString() => "[InfisicalInventoryEntry]";
}

/// <summary>One returned import group; duplicate groups and order remain observable without a winner.</summary>
public sealed class InfisicalInventoryImportGroup
{
    internal InfisicalInventoryImportGroup(int order, string destinationPath, string? sourceEnvironment,
        string? sourcePath, IReadOnlyList<InfisicalInventoryEntry> entries, bool provenanceEstablished)
    {
        Order = order;
        DestinationPath = destinationPath;
        SourceEnvironment = sourceEnvironment;
        SourcePath = sourcePath;
        Entries = entries;
        IsProvenanceEstablished = provenanceEstablished;
    }
    /// <summary>The group's zero-based order within this destination's returned import array.</summary>
    [JsonIgnore] public int Order { get; }
    /// <summary>The selected logical destination, never a direct write target inferred from an import.</summary>
    [JsonIgnore] public string DestinationPath { get; }
    /// <summary>The returned source environment, if established.</summary>
    [JsonIgnore] public string? SourceEnvironment { get; }
    /// <summary>The returned canonical source folder, if established.</summary>
    [JsonIgnore] public string? SourcePath { get; }
    /// <summary>The value-free candidates in provider order.</summary>
    [JsonIgnore] public IReadOnlyList<InfisicalInventoryEntry> Entries { get; }
    /// <summary>Whether the group's source coordinates were returned and validated.</summary>
    [JsonIgnore] public bool IsProvenanceEstablished { get; }
    /// <summary>Formats no source or destination metadata.</summary>
    public override string ToString() => "[InfisicalInventoryImportGroup]";
}

/// <summary>A bounded visible-view observation, never ACL completeness or an atomic remote snapshot.</summary>
public sealed class InfisicalInventory
{
    internal InfisicalInventory(InfisicalInventorySelection selection, List<InfisicalInventoryEntry> entries,
        List<InfisicalInventoryImportGroup> groups, DateTimeOffset startedAt, DateTimeOffset completedAt,
        HashSet<InfisicalInventoryIncompleteReason> reasons)
    {
        Selection = selection;
        Entries = entries.AsReadOnly();
        ImportGroups = groups.AsReadOnly();
        StartedAt = startedAt;
        CompletedAt = completedAt;
        IncompleteReasons = Array.AsReadOnly(reasons.Order().ToArray());
    }
    /// <summary>The requested coverage and limits.</summary>
    [JsonIgnore] public InfisicalInventorySelection Selection { get; }
    /// <summary>Direct entries and import candidates in traversal and returned order.</summary>
    [JsonIgnore] public IReadOnlyList<InfisicalInventoryEntry> Entries { get; }
    /// <summary>Returned groups, including duplicates and empty groups.</summary>
    [JsonIgnore] public IReadOnlyList<InfisicalInventoryImportGroup> ImportGroups { get; }
    /// <summary>The start of the observation window.</summary>
    [JsonIgnore] public DateTimeOffset StartedAt { get; }
    /// <summary>The end of the observation window.</summary>
    [JsonIgnore] public DateTimeOffset CompletedAt { get; }
    /// <summary>Whether the selected visible view was established without a known gap.</summary>
    public bool IsComplete => IncompleteReasons.Count == 0;
    /// <summary>Closed reasons for unestablished coverage; omission is never proof of absence.</summary>
    public IReadOnlyList<InfisicalInventoryIncompleteReason> IncompleteReasons { get; }
    /// <summary>Formats no entries or coordinates.</summary>
    public override string ToString() => "[InfisicalInventory]";
}

public sealed partial class InfisicalInventoryClient
{
    /// <summary>Collects bounded value-free native metadata with explicit traversal and import provenance.</summary>
    /// <remarks>One deadline covers credentials, all children, parsing and publication. Completeness
    /// never proves hidden-resource absence, read permission, an effective import winner or atomicity.</remarks>
    public ValueTask<SecretOutcome<InfisicalInventory>> InspectNativeAsync(InfisicalInventorySelection selection,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(selection);
        _admission.Check(cancellationToken);
        TimeSpan timeout = selection.Timeout ?? _timing.Timeout;
        if (timeout > _timing.Timeout) throw new ArgumentOutOfRangeException(nameof(selection));
        return InfisicalOperationBudget.RunWithBudgetAsync(timeout, _timing.Clock, InfisicalOperation.Inventory,
            budget => InspectInventoryAsync(selection, timeout, budget), shutdown: _admission.Shutdown, caller: cancellationToken);
    }

    private async ValueTask<SecretOutcome<InfisicalInventory>> InspectInventoryAsync(
        InfisicalInventorySelection selection, TimeSpan timeout, OperationBudget parentBudget)
    {
        if (!selection.BelongsTo(Authority))
            return SecretOutcome<InfisicalInventory>.Failure(new SecretError(SecretErrorCode.AuthorityMismatch));
        using var budget = InfisicalOperationBudget.CreateChild(parentBudget, timeout, _timing.Clock, _admission.Shutdown);
        var context = new InfisicalInventoryContext(selection, budget);
        var traversal = new InventoryTraversal(context);
        var parser = new InventoryPageReader(Connection, context, InventoryEvidence.Native);
        DateTimeOffset startedAt = _timing.Clock.GetUtcNow();
        using IDisposable lease = _admission.Enter();
        while (traversal.Pending.TryDequeue(out InventoryFolder? folder))
        {
            budget.Check();
            var response = await ReadInventoryPageAsync(folder.Location, context).ConfigureAwait(false);
            if (!response.IsSuccess)
            {
                if (traversal.PageFailed(folder, response.Error)) return response.ConvertFailure<InfisicalInventory>();
                break;
            }
            budget.Check();
            if (parser.Parse(response.Value, folder.Location) is { } parseError)
                return SecretOutcome<InfisicalInventory>.Failure(new SecretError(parseError));
            if (context.Reasons.Contains(InfisicalInventoryIncompleteReason.ItemLimit)) break;
            if (selection.Traversal == InfisicalInventoryTraversal.Direct) continue;
            var children = await ListInventoryFoldersAsync(folder.Location.Folder, context).ConfigureAwait(false);
            budget.Check();
            if (traversal.VisitChildren(folder, children) is { } failure)
                return SecretOutcome<InfisicalInventory>.Failure(failure);
        }
        budget.Check();
        return SecretOutcome<InfisicalInventory>.Success(new(selection, context.Entries, context.Groups,
            startedAt, completedAt: _timing.Clock.GetUtcNow(), context.Reasons));
    }

    private async ValueTask<SecretOutcome<ListSecretsV4Result>> ReadInventoryPageAsync(SecretLocation location,
        InfisicalInventoryContext context)
    {
        var selection = context.Selection;
        using HttpRequestMessage request = RuntimeWire.ListSecretsV4(null, location.ProjectId,
            location.Environment, secretPath: location.Folder, viewSecretValue: "false", expandSecretReferences: "false", recursive: "false", includePersonalOverrides: "false",
            includeImports: NativeWireBindings.Boolean(selection.IncludeImports), null);
        return await _dispatch.ReadResponseAsync(request, context.Budget,
            (response, limit, token) => limit == 0
                ? ReadExhaustedInventoryPageAsync(response, context, token)
                : WireMaterialScope.ReadAsync(response, limit, InventoryWireContext.Metadata.ListSecretsV4Result,
                    count =>
                    {
                        if (!context.ConsumeBytes(count)) return false;
                        context.Budget.Check();
                        return true;
                    }, token),
            inventory: context, typedResponse: true).ConfigureAwait(false);
    }

    private static async ValueTask<ListSecretsV4Result?> ReadExhaustedInventoryPageAsync(
        HttpResponseMessage response, InfisicalInventoryContext context, CancellationToken token)
    {
        if ((int)response.StatusCode != ListSecretsV4Result.SuccessStatus)
            throw new JsonException("Unexpected success response status.");
        // The shared typed reader requires a positive limit. At an exhausted
        // aggregate budget, inspect exactly one byte to distinguish EOF from overflow.
        Stream body = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
        byte[] probe = new byte[1];
        try
        {
            int count = await body.ReadAsync(probe, token).ConfigureAwait(false);
            if (count == 0) throw new StructuralJsonException();
            context.ConsumeBytes(count);
            return null;
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(probe); }
    }
}

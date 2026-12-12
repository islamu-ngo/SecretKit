using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Internal;
using SecretKit.Infisical.Internal.Imports;
using SecretKit.Infisical.Wire;
using static SecretKit.Infisical.Internal.Imports.ImportProjection;

namespace SecretKit.Infisical;

/// <summary>Destination coordinates and the known folder identity protect ID-only responses.</summary>
public sealed class InfisicalImportAddress : InfisicalNativeAddress
{
    /// <summary>Selects a destination folder UUID and optional import UUID within protected native scope.</summary>
    public InfisicalImportAddress(string projectId, string environment, string folder, string folderId,
        string? importId = null) : base(projectId, environment, folder)
    {
        if (!Guid.TryParse(folderId, out _) || (importId is not null && !Guid.TryParse(importId, out _)))
        {
            throw new ArgumentException("Invalid import or destination folder identity.");
        }
        FolderId = folderId;
        ImportId = importId;
    }
    /// <summary>Expected destination folder identity used to validate import responses.</summary>
    [JsonIgnore]
    public string FolderId { get; }
    /// <summary>Selected import identity, or null for creation/listing.</summary>
    [JsonIgnore]
    public string? ImportId { get; }
}

/// <summary>Protected explicit import source coordinates; no source acquisition or recursion is implied.</summary>
public sealed class InfisicalImportSource
{
    /// <summary>Selects an absolute source path and environment, optionally in another project.</summary>
    public InfisicalImportSource(string environment, string path, string? sourceProjectId = null)
    {
        InfisicalNativeAddress.NativeText(environment);
        InfisicalNativeAddress.NativeFolder(path);
        if (sourceProjectId is not null) { InfisicalNativeAddress.NativeText(sourceProjectId); }
        Environment = environment;
        Path = path;
        ProjectId = sourceProjectId;
    }
    /// <summary>The protected source environment slug.</summary>
    [JsonIgnore]
    public string Environment { get; }
    /// <summary>The absolute source folder path.</summary>
    [JsonIgnore]
    public string Path { get; }
    /// <summary>The optional explicit source project.</summary>
    [JsonIgnore]
    public string? ProjectId { get; }
    /// <summary>Returns a fixed label without source coordinates.</summary>
    public override string ToString() => "[InfisicalImportSource]";
}

/// <summary>Observed import configuration and provider replication metadata, not delivery or approval proof.</summary>
public sealed class InfisicalImport
{
    internal InfisicalImport(string id, string folderId, InfisicalImportSource source, double position,
        ImportReplication replication)
    {
        Id = id;
        FolderId = folderId;
        SourceEnvironment = source.Environment;
        SourcePath = source.Path;
        SourceProjectId = source.ProjectId;
        Position = position;
        IsReplication = replication.Requested;
        ReplicationReportedSuccessful = replication.ReportedSuccessful;
        ReplicationStatus = replication.Status;
        LastReplicated = replication.LastReplicated;
    }
    /// <summary>The observed native import identity.</summary>
    [JsonIgnore]
    public string Id { get; }
    /// <summary>The validated destination folder identity.</summary>
    [JsonIgnore]
    public string FolderId { get; }
    /// <summary>The observed source environment slug.</summary>
    [JsonIgnore]
    public string SourceEnvironment { get; }
    /// <summary>The observed absolute source path.</summary>
    [JsonIgnore]
    public string SourcePath { get; }
    /// <summary>The source project if reported; not inferred when absent.</summary>
    [JsonIgnore]
    public string? SourceProjectId { get; }
    /// <summary>The native import ordering position; local precedence is not resolved.</summary>
    [JsonIgnore]
    public double Position { get; }
    /// <summary>Whether configuration requests replication, or null if unreported.</summary>
    public bool? IsReplication { get; }
    /// <summary>Reported replication success only; not a fresh intended-client read.</summary>
    public bool? ReplicationReportedSuccessful { get; }
    /// <summary>Protected provider text with no established status vocabulary; never interpreted as approval evidence.</summary>
    [JsonIgnore]
    public string? ReplicationStatus { get; }
    /// <summary>The last reported replication time, if available.</summary>
    [JsonIgnore]
    public DateTimeOffset? LastReplicated { get; }
    /// <summary>Returns a fixed label without protected fields.</summary>
    public override string ToString() => "[InfisicalImport]";
}

/// <summary>One owned imported value with observed source coordinates; default formatting does not reveal it.</summary>
public sealed class InfisicalImportedSecret : IDisposable
{
    internal InfisicalImportedSecret(string key, string project, string environment, string path,
        string? version, SecretMaterial material)
    {
        Key = key;
        ProjectId = project;
        Environment = environment;
        Path = path;
        Version = version;
        Material = material;
    }
    /// <summary>The protected observed secret key.</summary>
    [JsonIgnore]
    public string Key { get; }
    /// <summary>The observed source project identity.</summary>
    [JsonIgnore]
    public string ProjectId { get; }
    /// <summary>The observed source environment.</summary>
    [JsonIgnore]
    public string Environment { get; }
    /// <summary>The source group path.</summary>
    [JsonIgnore]
    public string Path { get; }
    /// <summary>The validated returned version.</summary>
    [JsonIgnore]
    public string? Version { get; }
    /// <summary>The owned imported material; reveal/export creates ordinary plaintext copies.</summary>
    [JsonIgnore]
    public SecretMaterial Material { get; }
    /// <summary>Disposes this imported value's material only.</summary>
    public void Dispose() => Material.Dispose();
    /// <summary>Returns a fixed label without coordinates or material.</summary>
    public override string ToString() => "[InfisicalImportedSecret]";
}

/// <summary>Preserves one provider import group and its order without deduplicating or resolving precedence.</summary>
public sealed class InfisicalImportedSecretGroup
{
    internal InfisicalImportedSecretGroup(string environment, string path, string folderId,
        IEnumerable<InfisicalImportedSecret> items)
    {
        Environment = environment;
        Path = path;
        FolderId = folderId;
        Items = Array.AsReadOnly(items.ToArray());
    }
    /// <summary>The protected source environment.</summary>
    [JsonIgnore]
    public string Environment { get; }
    /// <summary>The observed source path.</summary>
    [JsonIgnore]
    public string Path { get; }
    /// <summary>The observed native source folder identity.</summary>
    [JsonIgnore]
    public string FolderId { get; }
    /// <summary>Read-only group items shared with the owning imported-secrets result.</summary>
    [JsonIgnore]
    public IReadOnlyList<InfisicalImportedSecret> Items { get; }
    /// <summary>Returns a fixed label without group details.</summary>
    public override string ToString() => "[InfisicalImportedSecretGroup]";
}

/// <summary>Provider groups and order retained without local precedence resolution or recursive acquisition.</summary>
public sealed class InfisicalImportedSecrets : IDisposable
{
    internal InfisicalImportedSecrets(IEnumerable<InfisicalImportedSecret> items,
        IEnumerable<InfisicalImportedSecretGroup> groups, bool complete)
    {
        Items = Array.AsReadOnly(items.ToArray());
        Groups = Array.AsReadOnly(groups.ToArray());
        IsComplete = complete;
    }
    /// <summary>Flattened observed values in provider order, owned by this result.</summary>
    [JsonIgnore]
    public IReadOnlyList<InfisicalImportedSecret> Items { get; }
    /// <summary>Provider groups referencing the same owned items, with no local precedence resolution.</summary>
    [JsonIgnore]
    public IReadOnlyList<InfisicalImportedSecretGroup> Groups { get; }
    /// <summary>Whether all returned values fit the local item budget; not a transactional snapshot.</summary>
    public bool IsComplete { get; }
    /// <summary>Disposes every owned imported value; previously exported plaintext cannot be erased here.</summary>
    public void Dispose()
    {
        foreach (InfisicalImportedSecret item in Items) { item.Dispose(); }
    }
    /// <summary>Returns a fixed label without source coordinates or values.</summary>
    public override string ToString() => "[InfisicalImportedSecrets]";
}

public sealed partial class InfisicalImportClient
{
    /// <summary>Inspects one import through this client's identity; unvalidated response correspondence yields Unknown.</summary>
    public ValueTask<SecretOutcome<InfisicalImport>> GetImportAsync(SecretReference target,
        CancellationToken cancellationToken = default)
    {
        _admission.Check(cancellationToken);
        if (target.Address is not InfisicalImportAddress { ImportId: not null } address)
            return ValueTask.FromResult(SecretOutcome<InfisicalImport>.Failure(new SecretError(SecretErrorCode.Invalid)));
        return ReadImportAsync(target, new() { Method = HttpMethod.Get }, payload: null, authority: null, receipt: null,
            ImportWireContext.Default.GetSecretImportResult, result => ProjectImport(result.SecretImport, address),
            cancellationToken);
    }

    /// <summary>Creates import configuration under explicit native authority and caller-held dispatch evidence.</summary>
    /// <remarks>Applied receipt evidence concerns configuration only, not replication, approval or intended delivery.
    /// Cancellation and uncertain responses do not authorize replay.</remarks>
    public ValueTask<SecretOutcome<InfisicalImport>> CreateImportAsync(SecretReference target,
        InfisicalImportSource source, bool replication, InfisicalNativeAuthority authority, MutationReceipt receipt,
        CancellationToken cancellationToken = default)
    {
        _admission.Check(cancellationToken);
        ArgumentNullException.ThrowIfNull(source);
        if (target.Address is not InfisicalImportAddress { ImportId: null } address)
        {
            return ValueTask.FromResult(SecretOutcome<InfisicalImport>.Failure(new SecretError(SecretErrorCode.Invalid)));
        }
        Func<int, SecretOutcome<byte[]>> payload = maximum => InfisicalOperationBudget.Serialize(writer =>
        {
            writer.WriteStartObject();
            InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "projectId", value: address.ProjectId);
            InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "environment", value: address.Environment);
            InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "path", value: address.Folder);
            writer.WriteStartObject("import");
            InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "environment", value: source.Environment);
            InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "path", value: source.Path);
            InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "sourceProjectId", value: source.ProjectId);
            writer.WriteEndObject();
            writer.WriteBoolean("isReplication", replication);
            writer.WriteEndObject();
        }, maximum);
        return ReadImportAsync(target, new() { Method = HttpMethod.Post }, payload, authority, receipt,
            ImportWireContext.Default.CreateSecretImportResult, result =>
            {
                var item = result.SecretImport;
                return MatchImport(address, new(item.Id, item.FolderId, ObservedSource(environment: item.ImportEnv.Slug, path: item.ImportPath),
                    item.Position, new()
                    {
                        Requested = item.IsReplication,
                        ReportedSuccessful = item.IsReplicationSuccess,
                        Status = item.ReplicationStatus,
                        LastReplicated = item.LastReplicated
                    }),
                    sourceEnvironment: source.Environment, sourcePath: source.Path, replication);
            }, cancellationToken);
    }

    /// <summary>Updates explicitly supplied source/order fields; omitted fields remain unspecified.</summary>
    /// <remarks>Retain the receipt after failure or cancellation. Configuration success does not prove destination application.</remarks>
    public ValueTask<SecretOutcome<InfisicalImport>> UpdateImportAsync(SecretReference target,
        InfisicalNativeAuthority authority, MutationReceipt receipt, string? sourceEnvironment = null,
        string? sourcePath = null, double? position = null, CancellationToken cancellationToken = default)
    {
        _admission.Check(cancellationToken);
        if (sourceEnvironment is not null) { InfisicalNativeAddress.NativeText(sourceEnvironment); }
        if (sourcePath is not null) { InfisicalNativeAddress.NativeFolder(sourcePath); }
        if (position is { } number && !double.IsFinite(number)) { throw new ArgumentException("Invalid import position."); }
        if (target.Address is not InfisicalImportAddress { ImportId: not null } address)
        {
            return ValueTask.FromResult(SecretOutcome<InfisicalImport>.Failure(new SecretError(SecretErrorCode.Invalid)));
        }
        Func<int, SecretOutcome<byte[]>> payload = maximum => InfisicalOperationBudget.Serialize(writer =>
        {
            writer.WriteStartObject();
            InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "projectId", value: address.ProjectId);
            InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "environment", value: address.Environment);
            InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "path", value: address.Folder);
            writer.WriteStartObject("import");
            InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "environment", value: sourceEnvironment);
            InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "path", value: sourcePath);
            InfisicalOperationBudget.WriteOptionalNumber(writer, "position", position);
            writer.WriteEndObject();
            writer.WriteEndObject();
        }, maximum);
        return ReadImportAsync(target, new() { Method = HttpMethod.Patch }, payload, authority, receipt,
            ImportWireContext.Default.UpdateSecretImportResult, result =>
            {
                var item = result.SecretImport;
                return MatchImport(address, new(item.Id, item.FolderId, ObservedSource(environment: item.ImportEnv.Slug, path: item.ImportPath),
                    item.Position, new()
                    {
                        Requested = item.IsReplication,
                        ReportedSuccessful = item.IsReplicationSuccess,
                        Status = item.ReplicationStatus,
                        LastReplicated = item.LastReplicated
                    }),
                    sourceEnvironment, sourcePath);
            }, cancellationToken);
    }

    /// <summary>Deletes selected import configuration with explicit authority and retained receipt; no remote rollback is implied.</summary>
    public ValueTask<SecretOutcome<InfisicalImport>> DeleteImportAsync(SecretReference target,
        InfisicalNativeAuthority authority, MutationReceipt receipt, CancellationToken cancellationToken = default)
    {
        _admission.Check(cancellationToken);
        if (target.Address is not InfisicalImportAddress { ImportId: not null } address)
        {
            return ValueTask.FromResult(SecretOutcome<InfisicalImport>.Failure(new SecretError(SecretErrorCode.Invalid)));
        }
        return ReadImportAsync(target, new() { Method = HttpMethod.Delete }, maximum => InfisicalOperationBudget.Serialize(writer =>
        {
            writer.WriteStartObject();
            writer.WriteString(propertyName: "projectId", value: address.ProjectId);
            writer.WriteString(propertyName: "environment", value: address.Environment);
            writer.WriteString(propertyName: "path", value: address.Folder);
            writer.WriteEndObject();
        }, maximum), authority, receipt, ImportWireContext.Default.DeleteSecretImportResult, result =>
            {
                var item = result.SecretImport;
                return MatchImport(address, new(item.Id, item.FolderId, ObservedSource(environment: item.ImportEnv.Slug, path: item.ImportPath),
                    item.Position, new()
                    {
                        Requested = item.IsReplication,
                        ReportedSuccessful = item.IsReplicationSuccess,
                        Status = item.ReplicationStatus,
                        LastReplicated = item.LastReplicated
                    }));
            }, cancellationToken);
    }

    /// <summary>Lists bounded import configuration for a destination without inferring replication or delivery.</summary>
    public ValueTask<SecretOutcome<InfisicalNativeList<InfisicalImport>>> ListImportsAsync(SecretReference target,
        int maximumItems = 1000, CancellationToken cancellationToken = default)
    {
        _admission.Check(cancellationToken);
        InfisicalDispatch.ValidateItemLimit(maximumItems);
        if (target.Address is not InfisicalImportAddress { ImportId: null } address)
            return ValueTask.FromResult(SecretOutcome<InfisicalNativeList<InfisicalImport>>.Failure(new SecretError(SecretErrorCode.Invalid)));
        return ReadImportAsync(target, new() { Method = HttpMethod.Get }, payload: null, authority: null, receipt: null,
            ImportWireContext.Default.ListSecretImportsResult,
            result => ProjectListedImports(result, address, maximumItems),
            cancellationToken);
    }

    /// <summary>Returns caller-owned imported material in provider groups/order, without recursive acquisition or precedence resolution.</summary>
    /// <remarks>Dispose a successful result. Unknown indicates missing or unvalidated native evidence;
    /// incomplete local coverage is reported separately. Cancellation propagates and untransferred material is disposed.</remarks>
    public ValueTask<SecretOutcome<InfisicalImportedSecrets>> ReadImportedSecretsAsync(SecretReference target,
        int maximumItems = 1000, CancellationToken cancellationToken = default)
    {
        _admission.Check(cancellationToken);
        InfisicalDispatch.ValidateItemLimit(maximumItems);
        if (target.Address is not InfisicalImportAddress { ImportId: null })
            return ValueTask.FromResult(SecretOutcome<InfisicalImportedSecrets>.Failure(new SecretError(SecretErrorCode.Invalid)));
        return InfisicalOperationBudget.RunWithBudgetAsync(_timing.Timeout, _timing.Clock, InfisicalOperation.Native,
            operationBudget => _dispatch.NativeResponseAsync(target, new() { Method = HttpMethod.Get, Kind = InfisicalNativeOperationKind.ReadImportedSecrets },
            serialize: null, authority: null, receipt: null, (request, budget) => _dispatch.ReadResponseAsync<InfisicalImportedSecrets>(request, budget,
            async (response, limit, token) =>
            {
                using var scope = new WireMaterialScope(32);
                var options = new JsonSerializerOptions(ImportWireContext.Default.Options);
                options.Converters.Add(scope);
                var context = new ImportWireContext(options);
                var wire = await WireMaterialScope.ReadAsync(response, limit, context.GetRawSecretsFromImportsResult, token)
                    .ConfigureAwait(false);
                if (wire is null) return null;
                var result = ProjectImportedSecrets(wire, maximumItems, token);
                budget.Check();
                foreach (InfisicalImportedSecret item in result.Items)
                    scope.Transfer(item.Material);
                return result;
            }, typedResponse: true), operationBudget),
            shutdown: _admission.Shutdown, caller: cancellationToken);
    }
}

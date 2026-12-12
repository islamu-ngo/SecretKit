using System.Collections.ObjectModel;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Internal.Secrets;

namespace SecretKit.Infisical;

/// <summary>Protected batch destination; optional folder identity enables approval correlation.</summary>
public sealed class InfisicalBulkAddress : InfisicalNativeAddress
{
    /// <summary>Selects one project/environment/folder and an optional expected folder UUID.</summary>
    public InfisicalBulkAddress(string projectId, string environment, string folder, string? folderId = null) : base(projectId, environment, folder)
    {
        if (folderId is not null && !Guid.TryParse(folderId, out _))
        {
            throw new ArgumentException("Invalid destination folder identity.");
        }
        FolderId = folderId;
    }
    /// <summary>Expected folder identity for approval validation, or null if not supplied.</summary>
    [JsonIgnore]
    public string? FolderId { get; }
}

/// <summary>Explicit native policy for update targets absent at the provider.</summary>
public enum InfisicalBulkUpdateMode { /** <summary>Ignore missing update targets.</summary> */ Ignore, /** <summary>Create missing update targets.</summary> */ Upsert, /** <summary>Reject missing update targets.</summary> */ FailOnNotFound }
/// <summary>Native shared or personal secret selection; operations admit only their documented subset.</summary>
public enum InfisicalSecretType { /** <summary>A shared secret.</summary> */ Shared, /** <summary>A personal secret.</summary> */ Personal }

/// <summary>The single native batch intent bound to a caller-held receipt.</summary>
public enum InfisicalBulkOperation { /** <summary>Create a batch.</summary> */ Create, /** <summary>Update a batch.</summary> */ Update, /** <summary>Delete a batch.</summary> */ Delete }

/// <summary>Retains immutable item snapshots independently of an operation return or cancellation.</summary>
/// <remarks>Binds the exact connection/target, method, update mode and ordered nonmaterial selectors.
/// It retains no secret values or value hashes. One accepted invocation consumes it, even
/// when token acquisition fails before dispatch. Earlier snapshots never change.</remarks>
public sealed class InfisicalBulkReceipt
{
    private readonly Lock _gate = new();
    private readonly InfisicalConnection _owner;
    private readonly SecretReference _target;
    private readonly InfisicalBulkOperation _operation;
    private readonly InfisicalBulkUpdateMode _mode;
    private readonly Selector[] _selectors;
    private readonly InfisicalBulkItemObservation[] _items;
    private bool _invoked;
    internal MutationReceipt Envelope { get; }

    /// <summary>Freezes ordered selectors before any credential acquisition or dispatch.</summary>
    /// <exception cref="ArgumentException">The target is foreign or selectors/operation are invalid.</exception>
    public InfisicalBulkReceipt(InfisicalConnection connection, SecretReference target,
        IReadOnlyList<InfisicalBulkSecret> inputs, InfisicalBulkOperation operation,
        InfisicalBulkUpdateMode mode = InfisicalBulkUpdateMode.FailOnNotFound)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(inputs);
        if (!target.BelongsTo(connection.Authority) || target.Address is not InfisicalBulkAddress ||
            !Enum.IsDefined(operation) || !Enum.IsDefined(mode) ||
            Snapshot(inputs) is not { } snapshot)
            throw new ArgumentException("Invalid bulk receipt selection.");
        _owner = connection;
        _target = target;
        _operation = operation;
        _mode = mode;
        _selectors = snapshot.Select(Select).ToArray();
        _items = Enumerable.Range(start: 0, count: snapshot.Length)
            .Select(index => new InfisicalBulkItemObservation(index, DispatchEvidence.NotDispatched, null)).ToArray();
        Envelope = connection.CreateReceipt(target);
    }

    internal static InfisicalBulkSecret[]? Snapshot(IReadOnlyList<InfisicalBulkSecret> inputs)
    {
        int count = inputs.Count;
        if (count is < 0 or > 128) return null;
        var snapshot = inputs.Take(count + 1).ToArray();
        return snapshot.Length == count && !snapshot.Contains(null) ? snapshot : null;
    }

    /// <summary>Envelope evidence does not imply all individual items were applied.</summary>
    public DispatchEvidence Evidence => Envelope.Evidence;

    /// <summary>A fresh immutable snapshot in input order, including uncertain or unobserved items.</summary>
    [JsonIgnore]
    public IReadOnlyList<InfisicalBulkItemObservation> Items
    {
        get { lock (_gate) return Array.AsReadOnly(_items.ToArray()); }
    }

    internal bool Claim(InfisicalConnection connection, SecretReference target,
        IReadOnlyList<InfisicalBulkSecret> inputs, InfisicalBulkOperation operation, InfisicalBulkUpdateMode mode)
    {
        lock (_gate)
        {
            if (_invoked || !ReferenceEquals(connection, _owner) || !ReferenceEquals(target, _target) ||
                operation != _operation || mode != _mode || inputs.Count != _selectors.Length ||
                !inputs.Select(Select).SequenceEqual(_selectors))
                return false;
            _invoked = true;
            return true;
        }
    }

    internal void BeginDispatch(MutationReceiptIssuer issuer)
    {
        lock (_gate)
        {
            issuer.BeginDispatch(Envelope, _target);
            for (int index = 0; index < _items.Length; index++)
                _items[index] = new(index, DispatchEvidence.PossiblyDispatched, null);
        }
    }

    internal void RecordItem(int index, DispatchEvidence evidence, string? version)
    {
        lock (_gate) _items[index] = new(index, evidence, version);
    }

    private static Selector Select(InfisicalBulkSecret input) => new(input.Key, input.NewName, input.Type, input.SecretPath);
    private sealed record Selector(string Key, string? NewName, InfisicalSecretType Type, string? SecretPath);

    /// <summary>Returns bounded evidence without selectors, material or observations.</summary>
    public override string ToString() => $"[InfisicalBulkReceipt:{Evidence}]";
}

/// <summary>Bounded native metadata; values remain protected from default JSON and formatting.</summary>
public sealed class InfisicalSecretMetadata
{
    /// <summary>Selects a metadata key, optional value and provider encryption flag.</summary>
    public InfisicalSecretMetadata(string key, string? value = null, bool encrypted = false)
    {
        InfisicalNativeAddress.NativeText(key, 255);
        if (value?.Length > 1020) { throw new ArgumentException("Invalid metadata length."); }
        Key = key;
        Value = value;
        IsEncrypted = encrypted;
    }
    /// <summary>The protected metadata key.</summary>
    [JsonIgnore]
    public string Key { get; }
    /// <summary>The optional protected metadata value.</summary>
    [JsonIgnore]
    public string? Value { get; }
    /// <summary>Whether provider-side encrypted metadata is requested.</summary>
    [JsonIgnore]
    public bool IsEncrypted { get; }
    /// <summary>Returns a fixed label without metadata fields.</summary>
    public override string ToString() => "[InfisicalSecretMetadata]";
}

/// <summary>Reminder fields explicitly cleared on update. Unselected fields without values are omitted.</summary>
[Flags]
public enum InfisicalReminderClearFields
{
    /// <summary>Leave unspecified fields unchanged.</summary>
    None = 0,
    /// <summary>Clear the reminder text.</summary>
    Note = 1,
    /// <summary>Clear the repeat interval.</summary>
    RepeatDays = 2
}

/// <summary>Host-owned input material is copied before the first await.</summary>
public sealed class InfisicalBulkSecret
{
    /// <summary>Freezes bounded nonmaterial fields; borrows material until the selected operation copies it before awaiting.</summary>
    /// <remarks>Not all fields apply to every operation. Create/update/delete validate their own admitted input shape.</remarks>
    public InfisicalBulkSecret(string key, SecretMaterial? material = null, string? newName = null,
        string? comment = null, IReadOnlyList<InfisicalSecretMetadata>? metadata = null,
        IReadOnlyList<string>? tagIds = null, string? secretPath = null, bool? skipMultilineEncoding = null,
        string? reminderNote = null, double? reminderRepeatDays = null,
        InfisicalReminderClearFields clearReminder = InfisicalReminderClearFields.None,
        IReadOnlyDictionary<string, string>? creationMetadata = null, InfisicalSecretType type = InfisicalSecretType.Shared)
    {
        InfisicalNativeAddress.NativeText(key);
        if (newName is not null) { InfisicalNativeAddress.NativeText(newName); }
        if (secretPath is not null) { InfisicalNativeAddress.NativeFolder(secretPath); }
        if (comment?.Length > 65536 || !Enum.IsDefined(type))
            throw new ArgumentException("Invalid bounded bulk input.");
        ValidateReminder(reminderNote, reminderRepeatDays, clearReminder);
        Key = key;
        Material = material;
        NewName = newName;
        Comment = comment;
        Metadata = Freeze(metadata);
        TagIds = Freeze(tagIds);
        if (TagIds is not null)
            foreach (string id in TagIds) InfisicalNativeAddress.NativeText(id);
        SecretPath = secretPath;
        SkipMultilineEncoding = skipMultilineEncoding;
        ReminderNote = reminderNote;
        ReminderRepeatDays = reminderRepeatDays;
        ClearReminder = clearReminder;
        CreationMetadata = FreezeCreationMetadata(creationMetadata);
        Type = type;
    }

    private static void ValidateReminder(string? note, double? interval, InfisicalReminderClearFields clear)
    {
        const InfisicalReminderClearFields allowed = InfisicalReminderClearFields.Note | InfisicalReminderClearFields.RepeatDays;
        if ((clear & ~allowed) != 0 || note?.Length > 1024 ||
            (note is not null && clear.HasFlag(InfisicalReminderClearFields.Note)) ||
            (interval is { } days && (!double.IsFinite(days) || clear.HasFlag(InfisicalReminderClearFields.RepeatDays))))
            throw new ArgumentException("Invalid bounded bulk input.");
    }

    private static ReadOnlyCollection<T>? Freeze<T>(IReadOnlyList<T>? items) where T : class
    {
        if (items is null) return null;
        int count = items.Count;
        if (count is < 0 or > 128) throw new ArgumentException("Invalid bounded bulk input.");
        T[] snapshot = items.Take(count + 1).ToArray();
        if (snapshot.Length != count || snapshot.Contains(null))
            throw new ArgumentException("Invalid bounded bulk input.");
        return Array.AsReadOnly(snapshot);
    }

    private static ReadOnlyDictionary<string, string>? FreezeCreationMetadata(IReadOnlyDictionary<string, string>? metadata)
    {
        if (metadata is null) return null;
        int count = metadata.Count;
        if (count is < 0 or > 128) throw new ArgumentException("Invalid metadata input.");
        var snapshot = new Dictionary<string, string>(count, StringComparer.Ordinal);
        foreach (var (name, value) in metadata)
        {
            InfisicalNativeAddress.NativeText(name, 255);
            if (value is null || value.Length > 65536 || snapshot.Count == count || !snapshot.TryAdd(key: name, value))
                throw new ArgumentException("Invalid metadata input.");
        }
        if (snapshot.Count != count) throw new ArgumentException("Invalid metadata input.");
        return snapshot.AsReadOnly();
    }
    /// <summary>The existing or new secret key.</summary>
    [JsonIgnore]
    public string Key { get; }
    /// <summary>Borrowed input material; this input object never disposes it.</summary>
    [JsonIgnore]
    public SecretMaterial? Material { get; }
    /// <summary>Optional rename for an update.</summary>
    [JsonIgnore]
    public string? NewName { get; }
    /// <summary>Optional protected secret comment.</summary>
    [JsonIgnore]
    public string? Comment { get; }
    /// <summary>Frozen metadata input, or null to leave it unspecified.</summary>
    [JsonIgnore]
    public IReadOnlyList<InfisicalSecretMetadata>? Metadata { get; }
    /// <summary>Frozen tag identifiers, or null to leave them unspecified.</summary>
    [JsonIgnore]
    public IReadOnlyList<string>? TagIds { get; }
    /// <summary>Optional path; cross-folder rows are unsupported because responses cannot correlate them.</summary>
    [JsonIgnore]
    public string? SecretPath { get; }
    /// <summary>Optional provider multiline-encoding selection.</summary>
    [JsonIgnore]
    public bool? SkipMultilineEncoding { get; }
    /// <summary>Optional protected reminder text.</summary>
    [JsonIgnore]
    public string? ReminderNote { get; }
    /// <summary>Optional finite native reminder repeat interval in days.</summary>
    [JsonIgnore]
    public double? ReminderRepeatDays { get; }
    /// <summary>Reminder fields explicitly cleared on update.</summary>
    [JsonIgnore]
    public InfisicalReminderClearFields ClearReminder { get; }
    /// <summary>Frozen creation-only metadata, not receipt intent or a value hash.</summary>
    [JsonIgnore]
    public IReadOnlyDictionary<string, string>? CreationMetadata { get; }
    /// <summary>The native secret kind; create/update currently admit shared secrets only.</summary>
    [JsonIgnore]
    public InfisicalSecretType Type { get; }
    /// <summary>Returns a fixed label without selectors, metadata or material.</summary>
    public override string ToString() => "[InfisicalBulkSecret]";
}

/// <summary>Immutable evidence for one input position; absence of application proof remains uncertain.</summary>
public sealed class InfisicalBulkItemObservation
{
    internal InfisicalBulkItemObservation(int index, DispatchEvidence evidence, string? version)
    {
        InputIndex = index;
        Evidence = evidence;
        Version = version;
    }
    /// <summary>Zero-based input position, independent of response row ordering.</summary>
    public int InputIndex { get; }
    /// <summary>Evidence for this item, not the batch envelope.</summary>
    public DispatchEvidence Evidence { get; }
    /// <summary>Validated returned version when applied; otherwise null.</summary>
    [JsonIgnore]
    public string? Version { get; }
    /// <summary>Returns evidence without version or secret coordinates.</summary>
    public override string ToString() => $"[InfisicalBulkItemObservation:{Evidence}]";
}

/// <summary>A response snapshot that may contain partial application or pending approval, not atomic batch success.</summary>
public sealed class InfisicalBulkObservation
{
    internal InfisicalBulkObservation(IEnumerable<InfisicalBulkItemObservation> items, string? approvalId)
    {
        Items = Array.AsReadOnly(items.ToArray());
        ApprovalId = approvalId;
    }
    /// <summary>Immutable observations in input order; retain the receipt for evidence across failure paths.</summary>
    [JsonIgnore]
    public IReadOnlyList<InfisicalBulkItemObservation> Items { get; }
    /// <summary>Validated approval identifier when submission, rather than application, was observed.</summary>
    [JsonIgnore]
    public string? ApprovalId { get; }
    /// <summary>True only for a nonempty snapshot whose every item has applied evidence.</summary>
    public bool AllApplied => Items.Count > 0 && Items.All(item => item.Evidence == DispatchEvidence.Applied);
    /// <summary>Whether a validated approval response was observed; does not prove eventual application.</summary>
    public bool ApprovalPending => ApprovalId is not null;
    /// <summary>Returns a fixed label without item or approval details.</summary>
    public override string ToString() => "[InfisicalBulkObservation]";
}

public sealed partial class InfisicalSecretClient
{
    /// <summary>Creates a bounded batch under explicit native authority and a matching caller-held Create receipt.</summary>
    /// <remarks>Material is copied before awaiting. Retain receipt snapshots after cancellation, partial
    /// responses or malformed later rows. Envelope success does not imply every item was applied; no replay occurs.</remarks>
    public ValueTask<SecretOutcome<InfisicalBulkObservation>> CreateSecretsAsync(SecretReference target,
        IReadOnlyList<InfisicalBulkSecret> inputs, InfisicalNativeAuthority authority, InfisicalBulkReceipt receipt,
        CancellationToken cancellationToken = default) =>
        new BulkSecretOperation(Connection, InfisicalBulkOperation.Create).ExecuteAsync(target, inputs, authority, receipt, cancellationToken);

    /// <summary>Updates a bounded batch using the exact mode and ordered selectors frozen by its receipt.</summary>
    /// <remarks>A reused, foreign or changed-intent receipt is Invalid before dispatch.
    /// Partial or pending evidence must be reconciled by the caller, not automatically retried.</remarks>
    public ValueTask<SecretOutcome<InfisicalBulkObservation>> UpdateSecretsAsync(SecretReference target,
        IReadOnlyList<InfisicalBulkSecret> inputs, InfisicalNativeAuthority authority, InfisicalBulkReceipt receipt,
        InfisicalBulkUpdateMode mode = InfisicalBulkUpdateMode.FailOnNotFound, CancellationToken cancellationToken = default) =>
        new BulkSecretOperation(Connection, InfisicalBulkOperation.Update, mode).ExecuteAsync(target, inputs, authority, receipt, cancellationToken);

    /// <summary>Deletes selected batch items with explicit native authority and a matching Delete receipt.</summary>
    /// <remarks>Cancellation does not undo deletion; caller-held immutable snapshots preserve each observed item.</remarks>
    public ValueTask<SecretOutcome<InfisicalBulkObservation>> DeleteSecretsAsync(SecretReference target,
        IReadOnlyList<InfisicalBulkSecret> inputs, InfisicalNativeAuthority authority, InfisicalBulkReceipt receipt,
        CancellationToken cancellationToken = default) =>
        new BulkSecretOperation(Connection, InfisicalBulkOperation.Delete).ExecuteAsync(target, inputs, authority, receipt, cancellationToken);
}

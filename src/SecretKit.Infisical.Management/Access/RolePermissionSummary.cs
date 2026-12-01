using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecretKit.Infisical.Management;

/// <summary>Protected native scalar or array metadata, not an effective authorization decision.</summary>
public sealed class RolePermissionSelection
{
    internal RolePermissionSelection(JsonElement value)
    {
        IsScalar = value.ValueKind == JsonValueKind.String;
        string[] values = IsScalar ? [String(value)] :
            ManagementJson.Array(value).Select(item => String(item, allowEmpty: true)).ToArray();
        Values = Array.AsReadOnly(values);
    }

    private static string String(JsonElement value, bool allowEmpty = false)
    {
        if (value.ValueKind != JsonValueKind.String)
            throw new ManagementContractException(SecretKit.Core.SecretStatus.Unknown);
        string result = value.GetString()!;
        if (result.Length > 16384 || !allowEmpty && result.Length == 0)
            throw new ManagementContractException(SecretKit.Core.SecretStatus.Unknown);
        return result;
    }

    /// <summary>Gets whether the returned native selection was a scalar rather than an array.</summary>
    public bool IsScalar { get; }
    /// <summary>Gets returned scalar or array values; array shape and empty entries are preserved.</summary>
    [JsonIgnore] public IReadOnlyList<string> Values { get; }
    /// <summary>Returns a marker without permission selection values.</summary>
    public override string ToString() => "[RolePermissionSelection]";
}

/// <summary>
/// Protected, lossless snapshot of a non-null returned conditions value. Its schema and
/// authorization meaning remain provider-defined; this type never evaluates permissions.
/// </summary>
public sealed class PermissionConditionSnapshot
{
    private readonly JsonElement _value;

    internal PermissionConditionSnapshot(JsonElement value) => _value = value.Clone();

    /// <summary>Gets the returned JSON kind without disclosing condition contents.</summary>
    public JsonValueKind Kind => _value.ValueKind;

    /// <summary>
    /// Explicitly exports the returned JSON without schema conversion. The read-only value
    /// survives response-document disposal, but its serialization and formatting are not redacted.
    /// </summary>
    /// <remarks>The snapshot and exports use managed storage; they do not provide secure erasure.</remarks>
    public JsonElement Export() => _value.Clone();

    /// <summary>Returns a marker without condition contents.</summary>
    public override string ToString() => "[PermissionConditionSnapshot]";
}

/// <summary>Returned permission metadata and protected conditions, never an effective authorization decision.</summary>
public sealed class RolePermissionSummary
{
    internal RolePermissionSummary(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.Object || !value.TryGetProperty("action", out var action))
            throw new ManagementContractException(SecretKit.Core.SecretStatus.Unknown);
        Action = new(action);
        if (value.TryGetProperty("subject", out var subject)) Subject = new(subject);
        if (value.TryGetProperty("inverted", out _)) Inverted = ManagementJson.Boolean(value, "inverted");
        Conditions = ProjectWire.Field(value, "conditions", child => new PermissionConditionSnapshot(child), nullable: true);
    }

    /// <summary>Gets returned native action metadata without interpreting it as an access decision.</summary>
    [JsonIgnore] public RolePermissionSelection Action { get; }
    /// <summary>Gets returned subject metadata, or null when omitted.</summary>
    [JsonIgnore] public RolePermissionSelection? Subject { get; }
    /// <summary>Gets returned inversion, or null when absent rather than inferring false.</summary>
    [JsonIgnore] public bool? Inverted { get; }
    /// <summary>Gets protected returned conditions, preserving omission, explicit null and every JSON value kind.</summary>
    [JsonIgnore] public ProjectField<PermissionConditionSnapshot> Conditions { get; }
    /// <summary>Gets whether a conditions node was returned; no condition values are interpreted.</summary>
    public bool HasConditions => Conditions.IsPresent;
    /// <summary>Gets whether a non-null condition snapshot is available, not whether permissions are effective.</summary>
    public bool IncludesConditionValues => Conditions.IsPresent && !Conditions.IsNull;
    /// <summary>Returns a marker without permission metadata.</summary>
    public override string ToString() => "[RolePermissionSummary]";
}

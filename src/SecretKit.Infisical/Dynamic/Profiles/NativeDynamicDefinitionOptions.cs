using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Infisical.Internal.Dynamic;
using SecretKit.Infisical.Internal.Dynamic.Profiles;

namespace SecretKit.Infisical.Dynamic;

/// <summary>Bounded protected native metadata, excluded from default JSON and formatting.</summary>
public sealed class NativeDynamicMetadata
{
    /// <summary>Selects a nonempty metadata key and optional value without provider I/O.</summary>
    public NativeDynamicMetadata(string key, string? value = null)
    {
        if (string.IsNullOrEmpty(key) || key.Length > 255 || value?.Length > 1020)
        {
            throw new ArgumentException("Invalid protected metadata field.");
        }
        Key = key;
        Value = value;
    }
    /// <summary>The protected metadata key.</summary>
    [JsonIgnore] public string Key { get; }
    /// <summary>The optional protected metadata value.</summary>
    [JsonIgnore] public string? Value { get; }
    /// <summary>Returns a fixed label without metadata text.</summary>
    public override string ToString() => "[NativeDynamicMetadata]";
}

/// <summary>Explicit native definition fields. No implicit provider policy or arbitrary data map.</summary>
public sealed class NativeDynamicDefinitionOptions
{
    private readonly NativeDynamicMetadata[]? _metadata;
    /// <summary>Freezes optional username-template and metadata inputs; omission does not select provider policy.</summary>
    public NativeDynamicDefinitionOptions(string? usernameTemplate = null, IReadOnlyList<NativeDynamicMetadata>? metadata = null)
    {
        if (usernameTemplate?.Length > 255)
        {
            throw new ArgumentException("Invalid protected definition options.");
        }
        UsernameTemplate = usernameTemplate;
        _metadata = metadata is null ? null : DynamicSelection.Snapshot(metadata);
    }
    /// <summary>The optional protected native username template, not evaluated locally.</summary>
    [JsonIgnore] public string? UsernameTemplate { get; }
    internal void Write(Utf8JsonWriter writer)
    {
        if (UsernameTemplate is not null)
        {
            writer.WriteString(propertyName: "usernameTemplate", value: UsernameTemplate);
        }
        if (_metadata is null)
        {
            return;
        }
        writer.WriteStartArray("metadata");
        foreach (NativeDynamicMetadata item in _metadata)
        {
            writer.WriteStartObject();
            writer.WriteString(propertyName: "key", value: item.Key);
            if (item.Value is not null)
            {
                writer.WriteString(propertyName: "value", item.Value);
            }
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
    }
    /// <summary>Returns a fixed label without template or metadata.</summary>
    public override string ToString() => "[NativeDynamicDefinitionOptions]";
}

/// <summary>Definition fields to remove by sending an explicit null.</summary>
public readonly record struct NativeDefinitionClear
{
    /// <summary>Clear the maximum duration.</summary>
    public bool MaximumTtl { get; init; }
    /// <summary>Clear the username template.</summary>
    public bool UsernameTemplate { get; init; }
}

/// <summary>Omitted versus explicitly cleared native policy fields are different.</summary>
public sealed class NativeDynamicDefinitionPatch
{
    /// <summary>Selects explicit native changes while rejecting conflicting values and clear flags.</summary>
    /// <remarks>Inputs remain caller-owned and must stay usable until the operation serializes them before awaiting.</remarks>
    public NativeDynamicDefinitionPatch(InfisicalLeaseDuration? defaultTtl = null,
        InfisicalLeaseDuration? maximumTtl = null,
        InfisicalDynamicProfile? inputs = null, string? newName = null,
        NativeDynamicDefinitionOptions? options = null, NativeDefinitionClear clear = default)
    {
        if (clear.MaximumTtl && maximumTtl is not null ||
            clear.UsernameTemplate && options?.UsernameTemplate is not null ||
            (defaultTtl is not null && maximumTtl?.Duration < defaultTtl.Duration))
        {
            throw new ArgumentException("Contradictory native definition patch.");
        }
        DefaultTtl = defaultTtl;
        MaximumTtl = maximumTtl;
        ClearMaximumTtl = clear.MaximumTtl;
        Inputs = inputs;
        RenameTo = newName is null ? null : DynamicDefinitionName.Require(newName);
        Options = options;
        ClearUsernameTemplate = clear.UsernameTemplate;
    }
    /// <summary>The new default duration, or null to omit it.</summary>
    public InfisicalLeaseDuration? DefaultTtl { get; }
    /// <summary>The new maximum duration, or null for omission unless explicitly cleared.</summary>
    public InfisicalLeaseDuration? MaximumTtl { get; }
    /// <summary>Explicitly sends a null maximum duration.</summary>
    public bool ClearMaximumTtl { get; }
    /// <summary>Explicitly clears the username template.</summary>
    public bool ClearUsernameTemplate { get; }
    /// <summary>Borrowed typed inputs; the operation requires the existing provider family.</summary>
    [JsonIgnore] public InfisicalDynamicProfile? Inputs { get; }
    internal DynamicDefinitionName? RenameTo { get; }
    /// <summary>The optional new protected definition name.</summary>
    [JsonIgnore] public string? NewName => RenameTo?.Value;
    /// <summary>Optional typed definition fields; omitted fields remain unchanged.</summary>
    [JsonIgnore] public NativeDynamicDefinitionOptions? Options { get; }
    internal void Write(Utf8JsonWriter writer)
    {
        if (DefaultTtl is not null) { writer.WriteString(propertyName: "defaultTTL", value: DefaultTtl.Wire); }
        if (MaximumTtl is not null) { writer.WriteString(propertyName: "maxTTL", value: MaximumTtl.Wire); }
        else if (ClearMaximumTtl) { writer.WriteNull("maxTTL"); }
        if (Inputs is not null)
        {
            writer.WriteStartObject("inputs");
            Inputs.WriteInputs(writer);
            writer.WriteEndObject();
        }
        if (NewName is not null) { writer.WriteString(propertyName: "newName", value: NewName); }
        Options?.Write(writer);
        if (ClearUsernameTemplate) { writer.WriteNull("usernameTemplate"); }
    }
    /// <summary>Returns a fixed label without native patch contents.</summary>
    public override string ToString() => "[NativeDynamicDefinitionPatch]";
}

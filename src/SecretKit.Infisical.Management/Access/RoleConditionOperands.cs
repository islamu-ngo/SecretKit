using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Infisical.Management.Internal.Access;

namespace SecretKit.Infisical.Management;

/// <summary>Native secret-tag predicates with independently optional inclusion and all-tag arrays.</summary>
public sealed class RoleSecretTags
{
    private readonly string[]? _included;
    private readonly string[]? _all;
    /// <summary>Copies bounded tag arrays; null omits each operator and an empty array remains explicit.</summary>
    public RoleSecretTags(IReadOnlyList<string>? included = null, IReadOnlyList<string>? all = null)
    {
        _included = included is null ? null : RolePermissionWire.CopyStrings(included);
        _all = all is null ? null : RolePermissionWire.CopyStrings(all);
    }
    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject("secretTags");
        if (_included is not null) RolePermissionWire.Strings(writer, "$in", _included);
        if (_all is not null) RolePermissionWire.Strings(writer, "$all", _all);
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without tag selectors.</summary>
    public override string ToString() => "[RoleSecretTags]";
}

/// <summary>Conjunctive key/value comparisons on one metadata entry, not independent entries.</summary>
public sealed class RoleMetadataMatch
{
    private readonly RoleStringClause? _key;
    private readonly RoleStringClause? _value;
    internal bool HasNotEqual => (_key?.HasNotEqual ?? false) || (_value?.HasNotEqual ?? false);

    /// <summary>Captures key/value comparisons on one metadata entry; literal and glob clauses are not admitted.</summary>
    public RoleMetadataMatch(RoleStringClause? key = null, RoleStringClause? value = null)
    {
        foreach (RoleStringClause? clause in new[] { key, value })
            if (clause is not null && (clause.IsLiteral || clause.HasGlob))
                throw new ArgumentException("Metadata accepts comparison objects without glob predicates.");
        _key = key;
        _value = value;
    }

    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject("metadata");
        writer.WriteStartObject("$elemMatch");
        if (_key is not null) { writer.WritePropertyName("key"); _key.Write(writer); }
        if (_value is not null) { writer.WritePropertyName("value"); _value.Write(writer); }
        writer.WriteEndObject();
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without metadata operands.</summary>
    public override string ToString() => "[RoleMetadataMatch]";
}

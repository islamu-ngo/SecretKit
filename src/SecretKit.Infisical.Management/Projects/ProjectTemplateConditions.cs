using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Projects;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native literal or comparison object, including an explicit empty comparison or inclusion array.</summary>
public sealed class ProjectTemplateStringClause
{
    private readonly string? _literal;
    private readonly string? _equal;
    private readonly string? _notEqual;
    private readonly string? _glob;
    private readonly string[]? _included;
    private ProjectTemplateStringClause(string? literal, string? equal, string? notEqual, string? glob,
        IReadOnlyList<string>? included)
    {
        if (literal is not null) RolePermissionWire.Text(literal, 16384, allowEmpty: true);
        foreach (string? value in new[] { equal, notEqual, glob })
            if (value is not null) ProjectTemplateWire.Text(value);
        _literal = literal;
        _equal = equal;
        _notEqual = notEqual;
        _glob = glob;
        _included = included is null ? null : ProjectTemplateWire.Copy(included);
        if (_included is not null)
            foreach (string value in _included) ProjectTemplateWire.Text(value);
    }
    /// <summary>Selects a literal string, including an explicit empty value.</summary>
    public static ProjectTemplateStringClause Literal(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return new(literal: value, equal: null, notEqual: null, glob: null, included: null);
    }
    /// <summary>Copies native comparison operands; all omitted operands produce an explicit empty comparison object.</summary>
    public static ProjectTemplateStringClause Compare(string? equal = null, string? notEqual = null,
        IReadOnlyList<string>? included = null, string? glob = null) => new(null, equal, notEqual, glob, included);
    // Validate operator applicability through the native peer, replacing only empty shapes
    // that that peer's narrower input contract cannot represent.
    internal RoleStringClause ValidationClause => _literal is not null ? RoleStringClause.Literal(_literal) :
        _equal is null && _notEqual is null && _glob is null && _included is null
            ? RoleStringClause.Compare(equal: "shape")
            : RoleStringClause.Compare(equal: _equal, notEqual: _notEqual,
                _included is { Length: 0 } ? ["shape"] : _included, _glob);
    internal void Write(Utf8JsonWriter writer)
    {
        if (_literal is not null) { writer.WriteStringValue(_literal); return; }
        writer.WriteStartObject();
        if (_equal is not null) writer.WriteString(propertyName: "$eq", value: _equal);
        if (_notEqual is not null) writer.WriteString(propertyName: "$ne", value: _notEqual);
        if (_included is not null) ProjectTemplateWire.Array(writer, "$in", _included, (w, v) => w.WriteStringValue(v));
        if (_glob is not null) writer.WriteString(propertyName: "$glob", value: _glob);
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without comparison operands.</summary>
    public override string ToString() => "[ProjectTemplateStringClause]";
}

/// <summary>A typed native template condition, not arbitrary condition JSON.</summary>
public sealed class ProjectTemplateCondition
{
    /// <summary>Binds one known condition field to an explicit literal or comparison clause.</summary>
    public ProjectTemplateCondition(RoleConditionField field, ProjectTemplateStringClause clause)
    {
        if (!Enum.IsDefined(field)) throw new ArgumentOutOfRangeException(nameof(field));
        ArgumentNullException.ThrowIfNull(clause);
        Field = field;
        Clause = clause;
    }
    internal RoleConditionField Field { get; }
    internal ProjectTemplateStringClause Clause { get; }
    /// <summary>Returns a marker without condition operands.</summary>
    public override string ToString() => "[ProjectTemplateCondition]";
}

/// <summary>Native secret-tag predicates preserving absent and explicit empty operator arrays.</summary>
public sealed class ProjectTemplateSecretTags
{
    private readonly string[]? _included;
    private readonly string[]? _all;
    /// <summary>Copies optional inclusion and all-tag selections; null omits each operator.</summary>
    public ProjectTemplateSecretTags(IReadOnlyList<string>? included = null, IReadOnlyList<string>? all = null)
    {
        _included = included is null ? null : ProjectTemplateWire.Copy(included);
        _all = all is null ? null : ProjectTemplateWire.Copy(all);
        foreach (string value in (_included ?? []).Concat(_all ?? [])) ProjectTemplateWire.Text(value);
    }
    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject("secretTags");
        if (_included is not null) ProjectTemplateWire.Array(writer, "$in", _included, (w, v) => w.WriteStringValue(v));
        if (_all is not null) ProjectTemplateWire.Array(writer, "$all", _all, (w, v) => w.WriteStringValue(v));
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without tag selectors.</summary>
    public override string ToString() => "[ProjectTemplateSecretTags]";
}

/// <summary>Comparisons on one metadata entry; empty elemMatch and empty key/value objects are native alternatives.</summary>
public sealed class ProjectTemplateMetadataMatch
{
    private readonly ProjectTemplateStringClause? _key;
    private readonly ProjectTemplateStringClause? _value;
    /// <summary>Selects comparisons on one metadata entry; omitted key and value retain an explicit empty elemMatch.</summary>
    public ProjectTemplateMetadataMatch(ProjectTemplateStringClause? key = null, ProjectTemplateStringClause? value = null)
    {
        _key = key;
        _value = value;
        _ = ValidationMatch;
    }
    internal RoleMetadataMatch ValidationMatch => new(
        key: _key?.ValidationClause ?? (_value is null ? RoleStringClause.Compare(equal: "shape") : null),
        value: _value?.ValidationClause);
    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject("metadata");
        writer.WriteStartObject("$elemMatch");
        if (_key is not null) { writer.WritePropertyName("key"); _key.Write(writer); }
        if (_value is not null) { writer.WritePropertyName("value"); _value.Write(writer); }
        writer.WriteEndObject();
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without metadata predicates.</summary>
    public override string ToString() => "[ProjectTemplateMetadataMatch]";
}

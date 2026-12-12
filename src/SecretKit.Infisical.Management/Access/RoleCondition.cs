using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Infisical.Management.Internal.Access;

namespace SecretKit.Infisical.Management;

/// <summary>Closed native condition keys; each subject restricts admitted keys and operators.</summary>
public enum RoleConditionField
{
    /** <summary>Matches a native application-connection identifier.</summary> */
    ConnectionId, /** <summary>Matches a native environment slug.</summary> */ Environment, /** <summary>Matches a protected secret folder path.</summary> */ SecretPath, /** <summary>Matches a protected secret key name.</summary> */ SecretName, /** <summary>Matches a native secret event discriminator.</summary> */ EventType, /** <summary>Matches a machine-identity identifier.</summary> */ IdentityId, /** <summary>Constrains which native role can be assigned.</summary> */ AssignableRole,
    /** <summary>Constrains which permission subject can be delegated.</summary> */
    AssignableSubject, /** <summary>Constrains which native action can be delegated.</summary> */ AssignableAction, /** <summary>Matches a named PKI resource.</summary> */ Name, /** <summary>Matches a PKI synchronization subscriber name.</summary> */ SubscriberName, /** <summary>Matches a certificate-profile slug.</summary> */ Slug, /** <summary>Matches a certificate common name.</summary> */ CommonName, /** <summary>Matches certificate alternative names.</summary> */ AltNames,
    /** <summary>Matches a certificate serial number.</summary> */
    SerialNumber, /** <summary>Matches a certificate friendly name.</summary> */ FriendlyName, /** <summary>Matches native certificate status.</summary> */ Status, /** <summary>Matches a project member email selector.</summary> */ UserEmail, /** <summary>Matches a project group name.</summary> */ GroupName
}

/// <summary>Explicit literal or conjunctive comparison operators. No arbitrary predicate text.</summary>
public sealed class RoleStringClause
{
    private readonly string? _literal;
    private readonly string? _equal;
    private readonly string? _notEqual;
    private readonly string? _glob;
    private readonly string[]? _included;
    internal bool HasNotEqual => _notEqual is not null;
    internal bool HasGlob => _glob is not null;
    internal bool IsLiteral => _literal is not null;

    private RoleStringClause(string? literal, string? equal, string? notEqual, string? glob,
        IReadOnlyList<string>? included)
    {
        foreach (string? value in new[] { literal, equal, notEqual, glob })
            if (value is not null) RolePermissionWire.Text(value, 1024, literal == value);
        _literal = literal;
        _equal = equal;
        _notEqual = notEqual;
        _glob = glob;
        _included = included is null ? null : RolePermissionWire.CopyStrings(included);
    }

    /// <summary>Selects a literal string rather than an operator object; an empty literal is explicit.</summary>
    public static RoleStringClause Literal(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return new(literal: value, equal: null, notEqual: null, glob: null, included: null);
    }

    /// <summary>Copies explicit comparison operands; subject validation later restricts unsupported operators.</summary>
    public static RoleStringClause Compare(string? equal = null, string? notEqual = null,
        IReadOnlyList<string>? included = null, string? glob = null) =>
        new(null, equal, notEqual, glob, included);

    internal void Write(Utf8JsonWriter writer)
    {
        if (_literal is not null) { writer.WriteStringValue(_literal); return; }
        writer.WriteStartObject();
        if (_equal is not null) writer.WriteString(propertyName: "$eq", value: _equal);
        if (_notEqual is not null) writer.WriteString(propertyName: "$ne", value: _notEqual);
        if (_included is not null) RolePermissionWire.Strings(writer, "$in", _included);
        if (_glob is not null) writer.WriteString(propertyName: "$glob", value: _glob);
        writer.WriteEndObject();
    }

    /// <summary>Returns a marker without condition operands.</summary>
    public override string ToString() => "[RoleStringClause]";
}

/// <summary>One typed native condition field and bounded string clause, not arbitrary policy JSON.</summary>
public sealed class RoleCondition
{
    /// <summary>Binds a known condition key to an explicit clause; applicability is checked by the permission constructor.</summary>
    public RoleCondition(RoleConditionField field, RoleStringClause clause)
    {
        if (!Enum.IsDefined(field)) throw new ArgumentOutOfRangeException(nameof(field));
        ArgumentNullException.ThrowIfNull(clause);
        Field = field;
        Clause = clause;
    }
    /// <summary>Gets the native condition key.</summary>
    [JsonIgnore] public RoleConditionField Field { get; }
    /// <summary>Gets the protected literal or comparison clause.</summary>
    [JsonIgnore] public RoleStringClause Clause { get; }
    /// <summary>Returns a marker without condition contents.</summary>
    public override string ToString() => "[RoleCondition]";
}

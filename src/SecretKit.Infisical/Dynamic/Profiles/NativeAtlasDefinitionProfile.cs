using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecretKit.Infisical.Dynamic;

/// <summary>Protected Atlas role/scope coordinates; no public dictionary accepts additional fields.</summary>
public sealed class NativeAtlasRole
{
    /// <summary>Selects protected database/role and optional collection coordinates.</summary>
    public NativeAtlasRole(string databaseName, string roleName, string? collectionName = null)
    {
        InfisicalNativeAddress.NativeText(databaseName); InfisicalNativeAddress.NativeText(roleName);
        if (collectionName is not null) { InfisicalNativeAddress.NativeText(collectionName); }
        DatabaseName = databaseName; RoleName = roleName; CollectionName = collectionName;
    }
    /// <summary>The protected database name.</summary>
    [JsonIgnore] public string DatabaseName { get; }
    /// <summary>The selected native role name; not a local grant.</summary>
    [JsonIgnore] public string RoleName { get; }
    /// <summary>The optional protected collection name.</summary>
    [JsonIgnore] public string? CollectionName { get; }
    /// <summary>Returns a fixed label without role coordinates.</summary>
    public override string ToString() => "[NativeAtlasRole]";
}

/// <summary>Protected Atlas scope selectors, excluded from default serialization.</summary>
public sealed class NativeAtlasScope
{
    /// <summary>Selects a bounded nonempty native scope name and type.</summary>
    public NativeAtlasScope(string name, string type)
    {
        InfisicalNativeAddress.NativeText(name); InfisicalNativeAddress.NativeText(type);
        Name = name; Type = type;
    }
    /// <summary>The protected native scope name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>The protected native scope type.</summary>
    [JsonIgnore] public string Type { get; }
    /// <summary>Returns a fixed label without scope fields.</summary>
    public override string ToString() => "[NativeAtlasScope]";
}

/// <summary>Owned MongoDB Atlas definition credentials and frozen typed role/scope selections.</summary>
public sealed class NativeAtlasDefinitionProfile : InfisicalDynamicProfile
{
    private readonly NativeAtlasRole[] _roles;
    private readonly NativeAtlasScope[] _scopes;
    /// <summary>Copies administrative keys and group ID, freezing bounded role/scope lists without issuing credentials.</summary>
    public NativeAtlasDefinitionProfile(string adminPublicKey, string adminPrivateKey, string groupId,
        IReadOnlyList<NativeAtlasRole> roles, IReadOnlyList<NativeAtlasScope> scopes)
        : base(InfisicalDynamicProvider.MongoDbAtlas)
    {
        ArgumentNullException.ThrowIfNull(roles); ArgumentNullException.ThrowIfNull(scopes);
        if (roles.Count is < 1 or > 128 || scopes.Count > 128 ||
            roles.Any(value => value is null) || scopes.Any(value => value is null))
        {
            throw new ArgumentException("Invalid native Atlas array budget.");
        }
        _roles = roles.ToArray(); _scopes = scopes.ToArray();
        Text("adminPublicKey", adminPublicKey); Text("adminPrivateKey", adminPrivateKey); Text("groupId", groupId);
    }
    private protected override void WriteAdditional(Utf8JsonWriter writer, string prefix)
    {
        if (prefix.Length != 0) { return; }
        writer.WriteStartArray("roles");
        foreach (NativeAtlasRole role in _roles)
        {
            writer.WriteStartObject(); writer.WriteString("databaseName", role.DatabaseName);
            writer.WriteString("roleName", role.RoleName);
            if (role.CollectionName is not null) { writer.WriteString("collectionName", role.CollectionName); }
            writer.WriteEndObject();
        }
        writer.WriteEndArray(); writer.WriteStartArray("scopes");
        foreach (NativeAtlasScope scope in _scopes)
        {
            writer.WriteStartObject(); writer.WriteString("name", scope.Name); writer.WriteString("type", scope.Type);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
    }
}

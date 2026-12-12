using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Identities;

// Only the lexical facts examined before a possible correspondence failure.
internal sealed class IdentityCoordinates
{
    private enum TextState { Absent, Null, Malformed, Value }

    private readonly record struct Text(TextState State, string? Value)
    {
        internal bool Present => State != TextState.Absent;
        internal string? Optional() => State == TextState.Malformed ? throw Unknown() : Value;
        public override string ToString() => "[IdentityCoordinate]";
        internal string Required() => Optional() ?? throw Unknown();
        internal void Matches(string expected)
        {
            if (Required() != expected) throw Invalid();
        }
    }

    private Text _org, _id, _identityId, _projectId, _scope, _name, _slug, _type;
    private IdentityCoordinates? _identity, _project, _organization;
    private bool _nonNullProject;
    private static ManagementContractException Invalid() => new(SecretErrorCode.Invalid);
    private static ManagementContractException Unknown() => new(SecretErrorCode.Unknown);

    internal static IdentityCoordinates Read(Utf8JsonReader reader) => Scan(ref reader, nested: true);

    private static IdentityCoordinates Scan(ref Utf8JsonReader reader, bool nested)
    {
        var result = new IdentityCoordinates();
        if (reader.TokenType != JsonTokenType.StartObject) { reader.Skip(); return result; }
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            if (!result.ReadCoordinate(ref reader) && !(nested && result.ReadChild(ref reader)))
            {
                reader.Read();
                reader.Skip();
            }
        }
        return result;
    }

    private bool ReadCoordinate(ref Utf8JsonReader reader)
    {
        if (reader.ValueTextEquals("orgId"u8)) _org = ReadText(ref reader);
        else if (reader.ValueTextEquals("id"u8)) _id = ReadText(ref reader);
        else if (reader.ValueTextEquals("identityId"u8)) _identityId = ReadText(ref reader);
        else if (reader.ValueTextEquals("projectId"u8)) _projectId = ReadText(ref reader);
        else if (reader.ValueTextEquals("scope"u8)) _scope = ReadText(ref reader);
        else if (reader.ValueTextEquals("name"u8)) _name = ReadText(ref reader);
        else if (reader.ValueTextEquals("slug"u8)) _slug = ReadText(ref reader);
        else if (reader.ValueTextEquals("type"u8)) _type = ReadText(ref reader);
        else return false;
        return true;
    }

    private bool ReadChild(ref Utf8JsonReader reader)
    {
        if (reader.ValueTextEquals("identity"u8)) { reader.Read(); _identity = Scan(ref reader, nested: false); }
        else if (reader.ValueTextEquals("organization"u8)) { reader.Read(); _organization = Scan(ref reader, nested: false); }
        else if (reader.ValueTextEquals("project"u8))
        {
            reader.Read();
            _nonNullProject = reader.TokenType != JsonTokenType.Null;
            _project = Scan(ref reader, nested: false);
        }
        else return false;
        return true;
    }

    private static Text ReadText(ref Utf8JsonReader reader)
    {
        reader.Read();
        if (reader.TokenType == JsonTokenType.String && reader.GetString() is { Length: <= 16384 } text)
            return new(TextState.Value, text);
        var state = reader.TokenType == JsonTokenType.Null ? TextState.Null : TextState.Malformed;
        reader.Skip();
        return new(state, null);
    }

    internal void Check(IdentitySelection expected)
    {
        if (expected.Mode == IdentityRowMode.Organization)
        {
            (_organization ?? throw Unknown())._id.Matches(expected.Org.Value);
            return;
        }
        _org.Matches(expected.Org.Value);
        if (expected.Mode == IdentityRowMode.Flat)
        {
            if (expected.Id is not null) _id.Matches(expected.Id.Value);
            if (_projectId.Optional() != expected.Project?.Value) throw Invalid();
            return;
        }
        if (expected.Mode == IdentityRowMode.Search) CheckSearch(expected.Scope);
        CheckMembership(expected);
    }

    private void CheckMembership(IdentitySelection expected)
    {
        string id = _identityId.Required();
        if (expected.Id is not null && expected.Id.Value != id) throw Invalid();
        var inner = _identity ?? throw Unknown();
        if (expected.Mode != IdentityRowMode.Listed || inner._org.Present) inner._org.Matches(expected.Org.Value);
        inner._id.Matches(id);
        if (inner._projectId.Optional() is not null) throw Invalid();
    }

    private void CheckSearch(IdentitySearchScope expected)
    {
        var scope = _scope.Required() switch
        {
            "organization" => IdentitySearchScope.Organization,
            "project" => IdentitySearchScope.Projects,
            _ => throw Unknown()
        };
        if ((scope & expected) == 0) throw Invalid();
        string? project = _projectId.Optional();
        if (scope == IdentitySearchScope.Organization ? project is not null : string.IsNullOrEmpty(project)) throw Invalid();
        if (_nonNullProject)
        {
            if (project is null) throw Invalid();
            _project!._id.Matches(project);
            _project._name.Required();
            _project._slug.Required();
            _project._type.Required();
        }
        _id.Required();
    }
}

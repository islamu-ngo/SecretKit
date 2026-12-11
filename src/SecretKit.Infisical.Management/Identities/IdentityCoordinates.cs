using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Identities;

// Only the lexical facts examined before a possible correspondence failure.
internal sealed class IdentityCoordinates
{
    private readonly record struct Text(bool Present, bool Malformed, string? Value)
    {
        internal string? Optional() => Malformed ? throw Unknown() : Value;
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

    internal static IdentityCoordinates Read(Utf8JsonReader reader) => Scan(ref reader, true);

    private static IdentityCoordinates Scan(ref Utf8JsonReader reader, bool nested)
    {
        var result = new IdentityCoordinates();
        if (reader.TokenType != JsonTokenType.StartObject) { reader.Skip(); return result; }
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            if (reader.ValueTextEquals("orgId"u8)) result._org = ReadText(ref reader);
            else if (reader.ValueTextEquals("id"u8)) result._id = ReadText(ref reader);
            else if (reader.ValueTextEquals("identityId"u8)) result._identityId = ReadText(ref reader);
            else if (reader.ValueTextEquals("projectId"u8)) result._projectId = ReadText(ref reader);
            else if (reader.ValueTextEquals("scope"u8)) result._scope = ReadText(ref reader);
            else if (reader.ValueTextEquals("name"u8)) result._name = ReadText(ref reader);
            else if (reader.ValueTextEquals("slug"u8)) result._slug = ReadText(ref reader);
            else if (reader.ValueTextEquals("type"u8)) result._type = ReadText(ref reader);
            else if (nested && reader.ValueTextEquals("identity"u8)) { reader.Read(); result._identity = Scan(ref reader, false); }
            else if (nested && reader.ValueTextEquals("organization"u8)) { reader.Read(); result._organization = Scan(ref reader, false); }
            else if (nested && reader.ValueTextEquals("project"u8))
            {
                reader.Read();
                result._nonNullProject = reader.TokenType != JsonTokenType.Null;
                result._project = Scan(ref reader, false);
            }
            else { reader.Read(); reader.Skip(); }
        }
        return result;
    }

    private static Text ReadText(ref Utf8JsonReader reader)
    {
        reader.Read();
        if (reader.TokenType == JsonTokenType.String && reader.GetString() is { Length: <= 16384 } text)
            return new(true, false, text);
        bool malformed = reader.TokenType != JsonTokenType.Null;
        reader.Skip();
        return new(true, malformed, null);
    }

    internal void Check(IdentitySelection expected)
    {
        if (expected.Mode == IdentityRowMode.Organization)
        {
            (_organization ?? throw Unknown())._id.Matches(expected.Org);
            return;
        }
        _org.Matches(expected.Org);
        if (expected.Mode == IdentityRowMode.Flat)
        {
            if (expected.Id is not null) _id.Matches(expected.Id);
            if (_projectId.Optional() != expected.Project) throw Invalid();
            return;
        }
        if (expected.Mode == IdentityRowMode.Search)
        {
            var scope = _scope.Required() switch
            {
                "organization" => IdentitySearchScope.Organization,
                "project" => IdentitySearchScope.Projects,
                _ => throw Unknown()
            };
            if ((scope & expected.Scope) == 0) throw Invalid();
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
        string id = _identityId.Required();
        if (expected.Id is not null && expected.Id != id) throw Invalid();
        var inner = _identity ?? throw Unknown();
        if (expected.Mode != IdentityRowMode.Listed || inner._org.Present) inner._org.Matches(expected.Org);
        inner._id.Matches(id);
        if (inner._projectId.Optional() is not null) throw Invalid();
    }
}

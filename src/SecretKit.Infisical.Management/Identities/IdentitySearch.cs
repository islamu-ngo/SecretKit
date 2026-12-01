using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Explicit membership search scopes; flags may select organization and project memberships together.</summary>
[Flags]
public enum IdentitySearchScope { /** <summary>Includes organization memberships.</summary> */ Organization = 1, /** <summary>Includes project memberships.</summary> */ Projects = 2 }
/// <summary>Native membership search sort columns.</summary>
public enum IdentitySearchOrder { /** <summary>Sorts by identity name.</summary> */ Name, /** <summary>Sorts by assigned role.</summary> */ Role, /** <summary>Sorts by reported last-login time.</summary> */ LastLogin }

/// <summary>Native string operators. Inputs are copied and bounded; no arbitrary query JSON.</summary>
public sealed class IdentitySearchText
{
    /// <summary>Copies bounded native text predicates; null omits an operator and empty strings remain explicit.</summary>
    public IdentitySearchText(string? equal = null, string? contains = null, IReadOnlyList<string>? anyOf = null)
    {
        if (equal is not null) ValidateText(equal);
        if (contains is not null) ValidateText(contains);
        string[]? copy = anyOf?.Take(101).ToArray();
        if (copy is not null)
        {
            if (copy.Length > 100) throw new ArgumentException("Invalid search item budget.");
            foreach (string item in copy) ValidateText(item);
        }
        Equal = equal;
        Contains = contains;
        AnyOf = copy is null ? null : Array.AsReadOnly(copy);
    }
    /// <summary>Gets the equality operand, or null when omitted.</summary>
    [JsonIgnore] public string? Equal { get; }
    /// <summary>Gets the substring operand, or null when omitted.</summary>
    [JsonIgnore] public string? Contains { get; }
    /// <summary>Gets copied membership operands, or null when omitted; empty remains explicit.</summary>
    [JsonIgnore] public IReadOnlyList<string>? AnyOf { get; }
    /// <summary>Gets the scalar shorthand operand, or null for operator-object form.</summary>
    [JsonIgnore] public string? ShorthandValue { get; private init; }

    /// <summary>Selects native scalar shorthand instead of an operator object.</summary>
    public static IdentitySearchText Shorthand(string value)
    {
        ValidateText(value);
        return new() { ShorthandValue = value };
    }

    private static void ValidateText(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length != 0) ManagementJson.Text(value, 255);
    }

    internal void Write(Utf8JsonWriter writer)
    {
        if (ShorthandValue is not null)
        {
            writer.WriteStringValue(ShorthandValue);
            return;
        }
        writer.WriteStartObject();
        if (Equal is not null) writer.WriteString("$eq", Equal);
        if (Contains is not null) writer.WriteString("$contains", Contains);
        if (AnyOf is not null)
        {
            writer.WriteStartArray("$in");
            foreach (string item in AnyOf) writer.WriteStringValue(item);
            writer.WriteEndArray();
        }
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without search operands.</summary>
    public override string ToString() => "[IdentitySearchText]";
}

/// <summary>An optional conjunction of name and role predicates within one search clause.</summary>
public sealed class IdentitySearchClause
{
    /// <summary>Captures optional name and role predicates without evaluating permissions.</summary>
    public IdentitySearchClause(IdentitySearchText? name = null, IdentitySearchText? role = null)
    {
        Name = name;
        Role = role;
    }
    /// <summary>Gets name predicates, or null when omitted.</summary>
    [JsonIgnore] public IdentitySearchText? Name { get; }
    /// <summary>Gets role predicates, or null when omitted.</summary>
    [JsonIgnore] public IdentitySearchText? Role { get; }
    internal void Write(Utf8JsonWriter writer)
    {
        if (Name is not null) { writer.WritePropertyName("name"); Name.Write(writer); }
        if (Role is not null) { writer.WritePropertyName("role"); Role.Write(writer); }
    }
    /// <summary>Returns a marker without clause operands.</summary>
    public override string ToString() => "[IdentitySearchClause]";
}

/// <summary>Bounded native search composition with optional conjunction and at most five alternative clauses.</summary>
public sealed class IdentitySearchFilter
{
    /// <summary>Copies alternative clauses; null omits the operator while an empty array stays explicit.</summary>
    public IdentitySearchFilter(IdentitySearchClause? all = null, IReadOnlyList<IdentitySearchClause>? anyOf = null)
    {
        IdentitySearchClause[]? copy = anyOf?.Take(6).ToArray();
        if (copy is not null && (copy.Length > 5 || copy.Any(item => item is null)))
            throw new ArgumentException("Invalid search clause budget.");
        All = all;
        AnyOf = copy is null ? null : Array.AsReadOnly(copy);
    }
    /// <summary>Gets the conjunctive clause, or null when omitted.</summary>
    [JsonIgnore] public IdentitySearchClause? All { get; }
    /// <summary>Gets copied alternative clauses, or null when omitted.</summary>
    [JsonIgnore] public IReadOnlyList<IdentitySearchClause>? AnyOf { get; }
    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject();
        All?.Write(writer);
        if (AnyOf is not null)
        {
            writer.WriteStartArray("$or");
            foreach (IdentitySearchClause clause in AnyOf)
            {
                writer.WriteStartObject();
                clause.Write(writer);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
        }
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without search clauses.</summary>
    public override string ToString() => "[IdentitySearchFilter]";
}

/// <summary>Known search project metadata; not project access evidence.</summary>
public sealed class IdentitySearchProject
{
    internal IdentitySearchProject(SearchMachineIdentitiesV2ResultIdentitiesItemProject value)
    {
        Id = IdentityMetadataWire.Checked(value.Id);
        Name = IdentityMetadataWire.Checked(value.Name);
        Slug = IdentityMetadataWire.Checked(value.Slug);
        Type = IdentityMetadataWire.Checked(value.Type);
    }
    /// <summary>Gets the returned project identifier matched to the membership.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned project name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the returned native project slug.</summary>
    [JsonIgnore] public string Slug { get; }
    /// <summary>Gets the returned native project-type label.</summary>
    [JsonIgnore] public string Type { get; }
    /// <summary>Returns a marker without project coordinates.</summary>
    public override string ToString() => "[IdentitySearchProject]";
}

/// <summary>Search assignment metadata, including nullable custom-role description; not permissions.</summary>
public sealed class IdentitySearchRole
{
    internal IdentitySearchRole(SearchMachineIdentitiesV2ResultIdentitiesItemRolesItem row)
    {
        Id = IdentityMetadataWire.Checked(row.Id);
        Role = IdentityMetadataWire.Checked(row.Role);
        IsTemporary = row.IsTemporary;
        CustomRoleIdField = CloudAuthJson.NullableText(row.CustomRoleId);
        CustomRoleNameField = CloudAuthJson.NullableText(row.CustomRoleName);
        CustomRoleSlugField = CloudAuthJson.NullableText(row.CustomRoleSlug);
        ModeField = CloudAuthJson.NullableText(row.TemporaryMode);
        RangeField = CloudAuthJson.NullableText(row.TemporaryRange);
        StartsAtField = CloudAuthJson.NullableText(row.TemporaryAccessStartTime);
        EndsAtField = CloudAuthJson.NullableText(row.TemporaryAccessEndTime);
        CustomRoleDescription = IdentityMetadataWire.TextField(row.CustomRoleDescription);
    }
    /// <summary>Gets the returned assignment identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned role label.</summary>
    [JsonIgnore] public string Role { get; }
    /// <summary>Gets custom-role identifier, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? CustomRoleId => CustomRoleIdField.IsPresent && !CustomRoleIdField.IsNull ? CustomRoleIdField.Value : null;
    /// <summary>Gets custom-role name, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? CustomRoleName => CustomRoleNameField.IsPresent && !CustomRoleNameField.IsNull ? CustomRoleNameField.Value : null;
    /// <summary>Gets custom-role slug, or null when absent or explicitly null.</summary>
    [JsonIgnore] public string? CustomRoleSlug => CustomRoleSlugField.IsPresent && !CustomRoleSlugField.IsNull ? CustomRoleSlugField.Value : null;
    /// <summary>Gets the reported temporary flag, or null when omitted.</summary>
    [JsonIgnore] public bool? IsTemporary { get; }
    /// <summary>Gets the reported validity mode, or null when not supplied.</summary>
    [JsonIgnore] public string? Mode => ModeField.IsPresent && !ModeField.IsNull ? ModeField.Value : null;
    /// <summary>Gets the native duration expression, or null when not supplied.</summary>
    [JsonIgnore] public string? Range => RangeField.IsPresent && !RangeField.IsNull ? RangeField.Value : null;
    /// <summary>Gets the reported access start time, or null when not supplied.</summary>
    [JsonIgnore] public string? StartsAt => StartsAtField.IsPresent && !StartsAtField.IsNull ? StartsAtField.Value : null;
    /// <summary>Gets the reported access end time, or null when not supplied.</summary>
    [JsonIgnore] public string? EndsAt => EndsAtField.IsPresent && !EndsAtField.IsNull ? EndsAtField.Value : null;
    /// <summary>Gets custom-role identifier presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> CustomRoleIdField { get; }
    /// <summary>Gets custom-role name presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> CustomRoleNameField { get; }
    /// <summary>Gets custom-role slug presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> CustomRoleSlugField { get; }
    /// <summary>Gets validity-mode presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> ModeField { get; }
    /// <summary>Gets duration presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> RangeField { get; }
    /// <summary>Gets access-start presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> StartsAtField { get; }
    /// <summary>Gets access-end presence, retaining explicit null.</summary>
    [JsonIgnore] public ProjectField<string> EndsAtField { get; }
    /// <summary>Gets description presence, preserving omission and explicit null.</summary>
    [JsonIgnore] public IdentityField<string> CustomRoleDescription { get; }
    /// <summary>Returns a marker without role metadata.</summary>
    public override string ToString() => "[IdentitySearchRole]";
}

/// <summary>Membership search metadata, not an effective-permission or authentication result.</summary>
public sealed class IdentitySearchSummary
{
    internal IdentitySearchSummary(SearchMachineIdentitiesV2ResultIdentitiesItem row)
    {
        Scope = row.Scope switch
        {
            "organization" => IdentitySearchScope.Organization,
            "project" => IdentitySearchScope.Projects,
            _ => throw new ManagementContractException(SecretStatus.Unknown)
        };
        ProjectId = row.ProjectId.HasValue ? IdentityMetadataWire.Checked(row.ProjectId.Value) : null;
        Project = row.Project.HasValue ? IdentityField<IdentitySearchProject>.Present(new(row.Project.Value)) :
            row.Project.IsNull ? IdentityField<IdentitySearchProject>.Null() : default;
        MembershipId = IdentityMetadataWire.Checked(row.Id);
        Identity = new IdentitySummary(row.Identity);
        CreatedAt = IdentityMetadataWire.Checked(row.CreatedAt);
        UpdatedAt = IdentityMetadataWire.Checked(row.UpdatedAt);
        LastLoginAuthMethod = IdentityMetadataWire.TextField(row.LastLoginAuthMethod);
        LastLoginTime = IdentityMetadataWire.TextField(row.LastLoginTime);
        Roles = IdentityMetadataWire.Array(row.Roles, static role => new IdentitySearchRole(role)).Value;
    }
    /// <summary>Gets the returned organization or project membership scope.</summary>
    public IdentitySearchScope Scope { get; }
    /// <summary>Gets the returned membership identifier.</summary>
    [JsonIgnore] public string MembershipId { get; }
    /// <summary>Gets the project identifier; organization membership results leave it null.</summary>
    [JsonIgnore] public string? ProjectId { get; }
    /// <summary>Gets returned nested identity metadata with matching identifier.</summary>
    [JsonIgnore] public IdentitySummary Identity { get; }
    /// <summary>Gets the returned membership creation timestamp.</summary>
    [JsonIgnore] public string CreatedAt { get; }
    /// <summary>Gets the returned membership update timestamp.</summary>
    [JsonIgnore] public string UpdatedAt { get; }
    /// <summary>Gets last-login method presence, retaining explicit null.</summary>
    [JsonIgnore] public IdentityField<string> LastLoginAuthMethod { get; }
    /// <summary>Gets last-login timestamp presence, retaining explicit null.</summary>
    [JsonIgnore] public IdentityField<string> LastLoginTime { get; }
    /// <summary>Gets nested project metadata presence; omission and explicit null remain distinct.</summary>
    [JsonIgnore] public IdentityField<IdentitySearchProject> Project { get; }
    /// <summary>Gets bounded returned assignment metadata, not effective permissions.</summary>
    [JsonIgnore] public IReadOnlyList<IdentitySearchRole> Roles { get; }
    /// <summary>Returns a marker without membership or identity details.</summary>
    public override string ToString() => "[IdentitySearchSummary]";
}

/// <summary>Returned counts for explicitly selected search scopes; unselected scopes remain null.</summary>
public sealed class IdentitySearchCounts
{
    internal IdentitySearchCounts(CountMachineIdentitiesV2ResultCounts counts, IdentitySearchScope scope)
    {
        if ((scope & IdentitySearchScope.Organization) != 0)
            Organization = Count(counts.Organization);
        if ((scope & IdentitySearchScope.Projects) != 0)
            Projects = Count(counts.Project);

        static int Count(WireOptional<ManagementNumber> number) =>
            number.HasValue && int.TryParse(number.Value.Export(), NumberStyles.AllowLeadingSign,
                CultureInfo.InvariantCulture, out int value) && value >= 0
                ? value : throw new ManagementContractException(SecretStatus.Unknown);
    }
    /// <summary>Gets organization count, or null when organization scope was not selected.</summary>
    [JsonIgnore] public int? Organization { get; }
    /// <summary>Gets project-membership count, or null when project scope was not selected.</summary>
    [JsonIgnore] public int? Projects { get; }
    /// <summary>Returns a marker without search count values.</summary>
    public override string ToString() => "[IdentitySearchCounts]";
}

/// <summary>Constructs disposable search and count requests with independently approved whole-body intent.</summary>
public static class IdentitySearchOperations
{
    /// <summary>Builds a count-validated search page; null filter omits search rather than sending an empty object.</summary>
    public static ManagementRequest<ManagementPage<IdentitySearchSummary>> SearchIdentities(
        string organizationId, IdentitySearchScope scope, IdentitySearchFilter? filter = null,
        int offset = 0, int limit = 50, IdentitySearchOrder order = IdentitySearchOrder.Name,
        ManagementListOrder direction = ManagementListOrder.Ascending)
    {
        Action<Utf8JsonWriter> write = SearchBody(scope, filter, offset, limit, order, direction);
        return ManagementRequest<ManagementPage<IdentitySearchSummary>>.Create<SearchMachineIdentitiesV2Evidence>(
            "infisical.post.v2.identities.search", body => ManagementWire.SearchMachineIdentitiesV2(body!),
            HttpMethod.Post, "/api/v2/identities/search", MembershipRoleWire.Intent(organizationId, null, Selection(scope), write), write,
            (wire, _) => wire.Body.Page(new(organizationId, Mode: IdentityRowMode.Search, Scope: scope),
                static row => new IdentitySearchSummary(row), offset, limit),
            mutation: false, reader: new SearchMachineIdentitiesV2Evidence.Reader(offset, limit));
    }

    /// <summary>Independently selected full search body, including filter shape, paging and order.</summary>
    public static ManagementTarget IdentitySearchTarget(string organizationId, IdentitySearchScope scope,
        IdentitySearchFilter? filter = null, int offset = 0, int limit = 50,
        IdentitySearchOrder order = IdentitySearchOrder.Name, ManagementListOrder direction = ManagementListOrder.Ascending) =>
        MembershipRoleWire.Intent(organizationId, null, Selection(scope),
            SearchBody(scope, filter, offset, limit, order, direction));

    private static Action<Utf8JsonWriter> SearchBody(IdentitySearchScope scope, IdentitySearchFilter? filter,
        int offset, int limit, IdentitySearchOrder order, ManagementListOrder direction)
    {
        Selection(scope);
        ManagementJson.Paging(offset, limit);
        if (!Enum.IsDefined(order) || !Enum.IsDefined(direction)) throw new ArgumentException("Invalid search order.");
        return writer =>
            {
                WriteSearch(writer, scope, filter, false);
                writer.WriteNumber("offset", offset);
                writer.WriteNumber("limit", limit);
                writer.WriteString("orderBy", order switch
                {
                    IdentitySearchOrder.Role => "role",
                    IdentitySearchOrder.LastLogin => "lastLogin",
                    _ => "name"
                });
                writer.WriteString("orderDirection", direction == ManagementListOrder.Ascending ? "asc" : "desc");
                writer.WriteEndObject();
            };
    }

    /// <summary>Builds a read-only count request for exact selected scopes and optional filter; acquires no credentials.</summary>
    public static ManagementRequest<IdentitySearchCounts> CountIdentities(
        string organizationId, IdentitySearchScope scope, IdentitySearchFilter? filter = null)
    {
        string selection = Selection(scope);
        Action<Utf8JsonWriter> write = writer => WriteSearch(writer, scope, filter, true);
        return ManagementRequest<IdentitySearchCounts>.Create<CountMachineIdentitiesV2Result>(
            "infisical.post.v2.identities.search.count",
            body => ManagementWire.CountMachineIdentitiesV2(body!),
            HttpMethod.Post, "/api/v2/identities/search/count",
            MembershipRoleWire.Intent(organizationId, null, selection, write), write,
            (wire, _) => new(wire.Counts, scope), mutation: false);
    }

    /// <summary>Independently approved complete count body; filter omission is distinct from an empty object.</summary>
    public static ManagementTarget IdentityCountTarget(string organizationId, IdentitySearchScope scope,
        IdentitySearchFilter? filter = null) =>
        MembershipRoleWire.Intent(organizationId, null, Selection(scope),
            writer => WriteSearch(writer, scope, filter, true));

    private static string Selection(IdentitySearchScope scope) => scope switch
    {
        IdentitySearchScope.Organization => "organization",
        IdentitySearchScope.Projects => "project",
        IdentitySearchScope.Organization | IdentitySearchScope.Projects => "organization,project",
        _ => throw new ArgumentException("An explicit search scope is required.")
    };

    private static void WriteSearch(Utf8JsonWriter writer, IdentitySearchScope scope, IdentitySearchFilter? filter, bool end)
    {
        writer.WriteStartObject();
        writer.WriteStartArray("scope");
        if ((scope & IdentitySearchScope.Organization) != 0) writer.WriteStringValue("organization");
        if ((scope & IdentitySearchScope.Projects) != 0) writer.WriteStringValue("project");
        writer.WriteEndArray();
        if (filter is not null) { writer.WritePropertyName("search"); filter.Write(writer); }
        if (end) writer.WriteEndObject();
    }
}

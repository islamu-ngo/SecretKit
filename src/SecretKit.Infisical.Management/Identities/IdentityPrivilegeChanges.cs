using System.Globalization;
using System.Text.Json;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native scalar actions for v1 privilege authoring, not v2 role actions.</summary>
public enum LegacyPrivilegeAction { /** <summary>Selects value-reading permission.</summary> */ Read, /** <summary>Selects resource-creation permission.</summary> */ Create, /** <summary>Selects resource-editing permission.</summary> */ Edit, /** <summary>Selects resource-deletion permission.</summary> */ Delete }
/// <summary>Native interpretation of temporary privilege validity.</summary>
public enum PrivilegeTemporaryMode { /** <summary>Interprets validity as a duration from the selected start time.</summary> */ Relative }

/// <summary>V1 conditions: literal environment and a secret-path glob only.</summary>
public sealed class LegacyPrivilegeConditions
{
    private readonly string? _environment;
    private readonly string? _path;
    internal bool HasEnvironment => _environment is not null;

    /// <summary>Captures optional environment and path-glob conditions; null omits each condition.</summary>
    public LegacyPrivilegeConditions(string? environment = null, string? secretPathGlob = null)
    {
        if (environment is not null) RolePermissionWire.Text(environment, 1024, allowEmpty: true);
        if (secretPathGlob is not null) RolePermissionWire.Text(secretPathGlob, 1024);
        _environment = environment;
        _path = secretPathGlob;
    }

    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject("conditions");
        if (_environment is not null) writer.WriteString(propertyName: "environment", value: _environment);
        if (_path is not null)
        {
            writer.WriteStartObject("secretPath");
            writer.WriteString(propertyName: "$glob", value: _path);
            writer.WriteEndObject();
        }
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without environment or path conditions.</summary>
    public override string ToString() => "[LegacyPrivilegeConditions]";
}

/// <summary>V1 scalar CRUD dialect; it is not a project-role permission.</summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1711:Identifiers should not have incorrect suffix",
    Justification = "This native privilege permission describes provider policy, not Code Access Security.")]
public sealed class LegacyPrivilegePermission
{
    private readonly ProjectRoleSubject _subject;
    private readonly LegacyPrivilegeAction _action;
    private readonly LegacyPrivilegeConditions? _conditions;

    /// <summary>Captures a native subject/action pair and optional conditions without granting access.</summary>
    public LegacyPrivilegePermission(ProjectRoleSubject subject, LegacyPrivilegeAction action,
        LegacyPrivilegeConditions? conditions = null)
    {
        if (!Enum.IsDefined(subject)) throw new ArgumentOutOfRangeException(nameof(subject));
        if (!Enum.IsDefined(action)) throw new ArgumentOutOfRangeException(nameof(action));
        _subject = subject;
        _action = action;
        _conditions = conditions;
    }

    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject();
        writer.WriteString(propertyName: "subject", value: RolePermissionWire.Name(_subject));
        writer.WriteString(propertyName: "action", value: RolePermissionWire.Name(_action));
        _conditions?.Write(writer);
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without permission conditions.</summary>
    public override string ToString() => "[LegacyPrivilegePermission]";
}

/// <summary>Native v1 privilegePermission alternative: secrets, CRUD actions and required environment.</summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1711:Identifiers should not have incorrect suffix",
    Justification = "This native secret privilege permission describes provider policy, not Code Access Security.")]
public sealed class LegacySecretPrivilegePermission
{
    private readonly LegacyPrivilegeAction[] _actions;
    private readonly LegacyPrivilegeConditions _conditions;

    /// <summary>Copies selected secret CRUD actions and requires an explicit environment condition.</summary>
    public LegacySecretPrivilegePermission(IReadOnlyList<LegacyPrivilegeAction> actions,
        LegacyPrivilegeConditions conditions)
    {
        ArgumentNullException.ThrowIfNull(conditions);
        if (!conditions.HasEnvironment) throw new ArgumentException("An environment condition is required.");
        _actions = RolePermissionWire.Actions(actions,
            [LegacyPrivilegeAction.Read, LegacyPrivilegeAction.Create, LegacyPrivilegeAction.Edit, LegacyPrivilegeAction.Delete]);
        _conditions = conditions;
    }

    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject("privilegePermission");
        writer.WriteString(propertyName: "subject", value: "secrets");
        RolePermissionWire.WriteActions(writer, "actions", _actions);
        _conditions.Write(writer);
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without secret permission selectors.</summary>
    public override string ToString() => "[LegacySecretPrivilegePermission]";
}

/// <summary>Explicit native relative access. The SDK accepts positive minute, hour or day ranges.</summary>
public sealed class PrivilegeLifetime
{
    private readonly string? _range;
    private readonly DateTimeOffset? _start;
    internal bool IsTemporary => _range is not null;
    private PrivilegeLifetime(string? range, DateTimeOffset? start) { _range = range; _start = start; }
    /// <summary>Selects permanent validity without temporary timestamps or duration.</summary>
    public static PrivilegeLifetime Permanent() => new(range: null, start: null);
    /// <summary>Selects positive minute, hour or day validity from an explicit start time.</summary>
    public static PrivilegeLifetime Temporary(string range, DateTimeOffset startsAt)
    {
        IdentityPrivilegeChangeOperations.Range(range);
        return new(range, startsAt);
    }
    internal void Write(Utf8JsonWriter writer, bool includeDiscriminator)
    {
        if (includeDiscriminator) writer.WriteBoolean("isTemporary", IsTemporary);
        if (_range is not null)
        {
            writer.WriteString(propertyName: "temporaryMode", value: "relative");
            writer.WriteString(propertyName: "temporaryRange", value: _range);
            writer.WriteString(propertyName: "temporaryAccessStartTime", value: _start!.Value.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
        }
    }
    /// <summary>Returns a marker without validity details.</summary>
    public override string ToString() => "[PrivilegeLifetime]";
}

/// <summary>V1 optional fields. Null arguments omit fields; native inputs do not accept explicit null.</summary>
public sealed class LegacyPrivilegeChange
{
    private readonly LegacyPrivilegePermission[]? _permissions;
    private readonly LegacySecretPrivilegePermission? _permission;
    private readonly bool? _temporary;
    private readonly PrivilegeTemporaryMode? _mode;
    private readonly string? _range;
    private readonly DateTimeOffset? _start;
    internal string? Slug { get; }
    internal bool HasTemporalFields => _temporary is not null || _mode is not null || _range is not null || _start is not null;

    /// <summary>Captures optional v1 change fields; creation validity belongs to the separate lifetime selection.</summary>
    public LegacyPrivilegeChange(string? slug = null, IReadOnlyList<LegacyPrivilegePermission>? permissions = null,
        LegacySecretPrivilegePermission? privilegePermission = null, bool? isTemporary = null,
        PrivilegeTemporaryMode? temporaryMode = null, string? temporaryRange = null,
        DateTimeOffset? temporaryAccessStartTime = null)
    {
        if (slug is not null) ManagementJson.Text(slug, 60);
        if (temporaryMode is { } mode && !Enum.IsDefined(mode)) throw new ArgumentOutOfRangeException(nameof(temporaryMode));
        if (temporaryRange is not null) IdentityPrivilegeChangeOperations.Range(temporaryRange);
        CheckLifetime(isTemporary, temporaryMode, temporaryRange, temporaryAccessStartTime);
        Slug = slug;
        _permissions = permissions is null ? null : RoleChangeOperations.Copy(permissions);
        _permission = privilegePermission;
        _temporary = isTemporary;
        _mode = temporaryMode;
        _range = temporaryRange;
        _start = temporaryAccessStartTime;
    }

    private static void CheckLifetime(bool? temporary, PrivilegeTemporaryMode? mode, string? range, DateTimeOffset? start)
    {
        if (temporary == true && (mode is null || range is null || start is null))
            throw new ArgumentException("Temporary access requires mode, range and start time.");
        if (temporary == false && (mode is not null || range is not null || start is not null))
            throw new ArgumentException("Permanent access cannot include temporary validity.");
    }

    internal void WriteFields(Utf8JsonWriter writer)
    {
        if (Slug is not null) writer.WriteString(propertyName: "slug", value: Slug);
        if (_permissions is not null)
        {
            writer.WriteStartArray("permissions");
            foreach (var permission in _permissions) permission.Write(writer);
            writer.WriteEndArray();
        }
        _permission?.Write(writer);
        if (_temporary is { } temporary) writer.WriteBoolean("isTemporary", temporary);
        if (_mode is not null) writer.WriteString(propertyName: "temporaryMode", value: "relative");
        if (_range is not null) writer.WriteString(propertyName: "temporaryRange", value: _range);
        if (_start is { } start) writer.WriteString(propertyName: "temporaryAccessStartTime", value: start.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
    }
    /// <summary>Returns a marker without privilege changes.</summary>
    public override string ToString() => "[LegacyPrivilegeChange]";
}

/// <summary>Copied v2 project permissions and explicit lifetime for a privilege change.</summary>
public sealed class ProjectPrivilegeChange
{
    private readonly ProjectRolePermission[] _permissions;
    private readonly PrivilegeLifetime _lifetime;
    internal string? Slug { get; }

    /// <summary>Copies permission intent and required lifetime; null slug omits the slug field.</summary>
    public ProjectPrivilegeChange(IReadOnlyList<ProjectRolePermission> permissions, PrivilegeLifetime lifetime,
        string? slug = null)
    {
        ArgumentNullException.ThrowIfNull(permissions);
        ArgumentNullException.ThrowIfNull(lifetime);
        if (slug is not null) ManagementJson.Text(slug, 60);
        _permissions = RoleChangeOperations.Copy(permissions);
        _lifetime = lifetime;
        Slug = slug;
    }
    internal void WriteFields(Utf8JsonWriter writer)
    {
        if (Slug is not null) writer.WriteString(propertyName: "slug", value: Slug);
        writer.WriteStartArray("permissions");
        foreach (var permission in _permissions) permission.Write(writer);
        writer.WriteEndArray();
        writer.WriteStartObject("type");
        _lifetime.Write(writer, includeDiscriminator: true);
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without permissions or validity.</summary>
    public override string ToString() => "[ProjectPrivilegeChange]";
}

/// <summary>
/// Native privilege authoring and inspection. Host selection binds canonical scope,
/// native slug and exact change intent; responses never attest effective permissions.
/// </summary>
public static class IdentityPrivilegeChangeOperations
{
    /// <summary>Builds a v1 update request for the selected slug and exact change body.</summary>
    public static ManagementRequest<IdentityPrivilegeSummary> UpdateLegacyPrivilege(
        LegacyPrivilegeSelection selection, string privilegeSlug, LegacyPrivilegeChange change) =>
        Legacy<UpdateIdentityProjectAdditionalPrivilegeV1Evidence>(ManagementDescriptors.IdentityPrivilegeChangeOperations.UpdateLegacyPrivilege, selection, change, privilegeSlug, null,
            static body => ManagementWire.UpdateIdentityProjectAdditionalPrivilegeV1(body!));

    /// <summary>Builds permanent v1 creation; temporal change fields cannot override the selected lifetime.</summary>
    public static ManagementRequest<IdentityPrivilegeSummary> CreatePermanentLegacyPrivilege(
        LegacyPrivilegeSelection selection, LegacyPrivilegeChange change) =>
        Legacy<CreateIdentityProjectPermanentPrivilegeV1Evidence>(ManagementDescriptors.IdentityPrivilegeChangeOperations.CreatePermanentLegacyPrivilege, selection, change, null, PrivilegeLifetime.Permanent(),
            static body => ManagementWire.CreateIdentityProjectPermanentPrivilegeV1(body!));

    /// <summary>Builds temporary v1 creation with an explicitly temporary lifetime.</summary>
    public static ManagementRequest<IdentityPrivilegeSummary> CreateTemporaryLegacyPrivilege(
        LegacyPrivilegeSelection selection, LegacyPrivilegeChange change, PrivilegeLifetime lifetime)
    {
        ArgumentNullException.ThrowIfNull(lifetime);
        if (!lifetime.IsTemporary) throw new ArgumentException("Temporary creation requires temporary validity.");
        return Legacy<CreateIdentityProjectTemporaryPrivilegeV1Evidence>(ManagementDescriptors.IdentityPrivilegeChangeOperations.CreateTemporaryLegacyPrivilege, selection, change, null, lifetime,
            static body => ManagementWire.CreateIdentityProjectTemporaryPrivilegeV1(body!));
    }

    /// <summary>Builds v2 privilege creation with exact copied permissions and lifetime.</summary>
    public static ManagementRequest<IdentityPrivilegeSummary> CreateProjectPrivilege(
        LegacyPrivilegeSelection selection, ProjectPrivilegeChange change) => Project<CreateIdentityProjectAdditionalPrivilegeEvidence>(ManagementDescriptors.IdentityPrivilegeChangeOperations.CreateProjectPrivilege, selection, change, null,
            static body => ManagementWire.CreateIdentityProjectAdditionalPrivilege(body!));

    /// <summary>Builds v2 privilege update; the replacement slug must be explicit in the change.</summary>
    public static ManagementRequest<IdentityPrivilegeSummary> UpdateProjectPrivilege(
        LegacyPrivilegeSelection selection, string privilegeId, ProjectPrivilegeChange change)
    {
        ManagementJson.Text(privilegeId);
        ArgumentNullException.ThrowIfNull(change);
        if (change.Slug is null) throw new ArgumentException("Update requires a privilege slug.");
        return Project<UpdateIdentityProjectAdditionalPrivilegeEvidence>(ManagementDescriptors.IdentityPrivilegeChangeOperations.UpdateProjectPrivilege, selection, change, privilegeId,
            body => ManagementWire.UpdateIdentityProjectAdditionalPrivilege(privilegeId, body!));
    }

    /// <summary>Builds a v2 lookup by native privilege slug without inventing missing scope evidence.</summary>
    public static ManagementRequest<IdentityPrivilegeSummary> GetProjectPrivilegeBySlug(
        LegacyPrivilegeSelection selection, string privilegeSlug)
    {
        ArgumentNullException.ThrowIfNull(selection);
        return ManagementRequest<IdentityPrivilegeSummary>.Create<GetIdentityProjectAdditionalPrivilegeBySlugEvidence>(ManagementDescriptors.IdentityPrivilegeChangeOperations.GetProjectPrivilegeBySlug,
            _ => ManagementWire.GetIdentityProjectAdditionalPrivilegeBySlug(privilegeSlug, selection.IdentityId, selection.ProjectSlug),
            "/api/v2/identity-project-additional-privilege/slug/" + ManagementJson.Escape(privilegeSlug) +
            "?identityId=" + ManagementJson.Escape(selection.IdentityId) +
            "&projectSlug=" + ManagementJson.Escape(selection.ProjectSlug),
            selection.GrantTarget(privilegeSlug), null, (wire, _) => wire.Body.Single(slug: privilegeSlug, precheck: true));
    }

    /// <summary>Construct only from independent host selection and approved changes, not a request's Target.</summary>
    public static ManagementTarget LegacyChangeTarget(LegacyPrivilegeSelection selection, LegacyPrivilegeChange change,
        string? privilegeSlug = null, PrivilegeLifetime? creationLifetime = null)
    {
        ValidateLegacy(selection, change, privilegeSlug, creationLifetime);
        return Intent(selection, privilegeSlug, writer => WriteLegacy(writer, selection, change, privilegeSlug, creationLifetime));
    }

    /// <summary>Builds independent host approval intent for v2 creation or update; null identifier selects creation.</summary>
    public static ManagementTarget ProjectChangeTarget(LegacyPrivilegeSelection selection, ProjectPrivilegeChange change,
        string? privilegeId = null)
    {
        ArgumentNullException.ThrowIfNull(selection);
        ArgumentNullException.ThrowIfNull(change);
        if (privilegeId is not null)
        {
            ManagementJson.Text(privilegeId);
            if (change.Slug is null) throw new ArgumentException("Update requires a privilege slug.");
        }
        return Intent(selection, privilegeId, writer => WriteProject(writer, selection, change, privilegeId is null));
    }

    private static ManagementRequest<IdentityPrivilegeSummary> Legacy<TWire>(ManagementDescriptor<IdentityPrivilegeSummary, TWire> descriptor, LegacyPrivilegeSelection selection,
        LegacyPrivilegeChange change, string? slug, PrivilegeLifetime? lifetime,
        Func<HttpContent?, HttpRequestMessage> build) where TWire : class, IPrivilegeWireResponse
    {
        ManagementTarget target = LegacyChangeTarget(selection, change, slug, lifetime);
        string path = "/api/v1/additional-privilege/identity" +
            (slug is not null ? "" : lifetime!.IsTemporary ? "/temporary" : "/permanent");
        return ManagementRequest<IdentityPrivilegeSummary>.Create<TWire>(descriptor, build, path, target,
            writer => WriteLegacy(writer, selection, change, slug, lifetime),
            (wire, _) => wire.Body.Single(membership: selection.MembershipId, slug: change.Slug ?? slug, precheck: true));
    }

    private static ManagementRequest<IdentityPrivilegeSummary> Project<TWire>(ManagementDescriptor<IdentityPrivilegeSummary, TWire> descriptor, LegacyPrivilegeSelection selection,
        ProjectPrivilegeChange change, string? id,
        Func<HttpContent?, HttpRequestMessage> build) where TWire : class, IPrivilegeWireResponse =>
        ManagementRequest<IdentityPrivilegeSummary>.Create<TWire>(descriptor, build,
            "/api/v2/identity-project-additional-privilege" + (id is null ? "" : "/" + ManagementJson.Escape(id)),
            ProjectChangeTarget(selection, change, id), writer => WriteProject(writer, selection, change, id is null),
            (wire, _) => wire.Body.Single(slug: change.Slug, id: id, precheck: true));

    private static void ValidateLegacy(LegacyPrivilegeSelection selection, LegacyPrivilegeChange change,
        string? slug, PrivilegeLifetime? lifetime)
    {
        ArgumentNullException.ThrowIfNull(selection);
        ArgumentNullException.ThrowIfNull(change);
        if (slug is not null) ManagementJson.Text(slug);
        if ((slug is null) == (lifetime is null)) throw new ArgumentException("Select an update or creation intent.");
        if (lifetime is not null && change.HasTemporalFields)
            throw new ArgumentException("Creation validity belongs to the selected lifetime.");
    }

    private static void WriteLegacy(Utf8JsonWriter writer, LegacyPrivilegeSelection selection,
        LegacyPrivilegeChange change, string? slug, PrivilegeLifetime? lifetime)
    {
        writer.WriteStartObject();
        writer.WriteString(propertyName: "identityId", value: selection.IdentityId);
        writer.WriteString(propertyName: "projectSlug", value: selection.ProjectSlug);
        if (slug is not null)
        {
            writer.WriteString(propertyName: "privilegeSlug", value: slug);
            writer.WriteStartObject("privilegeDetails");
        }
        change.WriteFields(writer);
        lifetime?.Write(writer, includeDiscriminator: false);
        if (slug is not null) writer.WriteEndObject();
        writer.WriteEndObject();
    }

    private static void WriteProject(Utf8JsonWriter writer, LegacyPrivilegeSelection selection,
        ProjectPrivilegeChange change, bool create)
    {
        writer.WriteStartObject();
        if (create)
        {
            writer.WriteString(propertyName: "identityId", value: selection.IdentityId);
            writer.WriteString(propertyName: "projectId", value: selection.ProjectId);
        }
        change.WriteFields(writer);
        writer.WriteEndObject();
    }

    private static ManagementTarget Intent(LegacyPrivilegeSelection selection, string? resource,
        Action<Utf8JsonWriter> write) =>
        new(selection.OrganizationId, selection.ProjectId, resourceId: selection.IdentityId, secondaryId: ManagementJson.IntentFingerprint(writer =>
        {
            writer.WriteStartArray();
            writer.WriteStringValue(selection.ProjectSlug);
            writer.WriteStringValue(selection.MembershipId);
            writer.WriteStringValue(resource);
            write(writer);
            writer.WriteEndArray();
        }, "privilege"));

    internal static void Range(string range)
    {
        RolePermissionWire.Text(range, 32);
        if (range.Length < 2 || range[0] is < '1' or > '9' || range[^1] is not ('m' or 'h' or 'd') ||
            range.AsSpan(start: 0, length: range.Length - 1).ContainsAnyExceptInRange(lowInclusive: '0', highInclusive: '9') ||
            !ulong.TryParse(range.AsSpan(start: 0, length: range.Length - 1), NumberStyles.None, CultureInfo.InvariantCulture, out _))
            throw new ArgumentException("A positive minute, hour or day range is required.");
    }
}

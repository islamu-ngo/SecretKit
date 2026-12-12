using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Projects;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Active project permission alternatives with native scalar/array and absent/empty distinctions.</summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1711:Identifiers should not have incorrect suffix",
    Justification = "This native template permission describes provider policy, not Code Access Security.")]
public sealed class ProjectTemplatePermission
{
    private readonly ProjectRoleSubject _subject;
    private readonly ProjectRoleAction[] _actions;
    private readonly bool _scalar;
    private readonly bool? _inverted;
    private readonly ProjectTemplateCondition[]? _conditions;
    private readonly ProjectTemplateSecretTags? _tags;
    private readonly ProjectTemplateMetadataMatch? _metadata;
    /// <summary>Captures a scalar native action with copied optional conditions and nullable inversion.</summary>
    public ProjectTemplatePermission(ProjectRoleSubject subject, ProjectRoleAction action, bool? inverted = null,
        IReadOnlyList<ProjectTemplateCondition>? conditions = null, ProjectTemplateSecretTags? secretTags = null,
        ProjectTemplateMetadataMatch? metadata = null)
        : this(subject, [action], inverted, conditions, secretTags, metadata) => _scalar = true;
    /// <summary>Copies an action array and optional conditions; empty supported conditions remain explicit, not omitted.</summary>
    public static ProjectTemplatePermission WithActions(ProjectRoleSubject subject, IReadOnlyList<ProjectRoleAction> actions,
        bool? inverted = null, IReadOnlyList<ProjectTemplateCondition>? conditions = null,
        ProjectTemplateSecretTags? secretTags = null, ProjectTemplateMetadataMatch? metadata = null) =>
        new(subject, actions, inverted, conditions, secretTags, metadata);

    private ProjectTemplatePermission(ProjectRoleSubject subject, IReadOnlyList<ProjectRoleAction> actions,
        bool? inverted, IReadOnlyList<ProjectTemplateCondition>? conditions,
        ProjectTemplateSecretTags? secretTags, ProjectTemplateMetadataMatch? metadata)
    {
        ArgumentNullException.ThrowIfNull(actions);
        _actions = actions.Take(101).ToArray();
        _conditions = conditions is null ? null : ProjectTemplateWire.Copy(conditions);
        _ = ProjectRolePermission.WithActions(subject, _actions, inverted,
            _conditions is { Length: > 0 }
                ? _conditions.Select(c => new RoleCondition(c.Field, c.Clause.ValidationClause)).ToArray() : null,
            secretTags is null ? null : new RoleSecretTags(included: ["shape"]), metadata?.ValidationMatch);
        if (_conditions is { Length: 0 } && !SupportsConditions(subject))
            throw new ArgumentException("Conditions are not supported for this template permission subject.");
        _subject = subject;
        _inverted = inverted;
        _tags = secretTags;
        _metadata = metadata;
    }
    private static bool SupportsConditions(ProjectRoleSubject subject) => subject is
        ProjectRoleSubject.Secrets or ProjectRoleSubject.SecretFolders or ProjectRoleSubject.SecretImports or
        ProjectRoleSubject.DynamicSecrets or ProjectRoleSubject.Identity or ProjectRoleSubject.PkiSubscribers or
        ProjectRoleSubject.CertificateTemplates or ProjectRoleSubject.SecretRotation or ProjectRoleSubject.SecretSyncs or
        ProjectRoleSubject.PkiSyncs or ProjectRoleSubject.SecretEventSubscriptions or ProjectRoleSubject.CertificateProfiles or
        ProjectRoleSubject.CertificatePolicies or ProjectRoleSubject.CertificateAuthorities or ProjectRoleSubject.Certificates or
        ProjectRoleSubject.Member or ProjectRoleSubject.Groups or ProjectRoleSubject.Commits or ProjectRoleSubject.AppConnections or
        ProjectRoleSubject.HoneyTokens or ProjectRoleSubject.ProxiedServices or ProjectRoleSubject.ProjectFolderGrant;
    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject();
        writer.WriteString(propertyName: "subject", value: RolePermissionWire.Name(_subject));
        if (_scalar) writer.WriteString(propertyName: "action", value: RolePermissionWire.Name(_actions[0]));
        else ProjectTemplateWire.Array(writer, "action", _actions, (w, v) => w.WriteStringValue(RolePermissionWire.Name(v)));
        if (_inverted is { } inverted) writer.WriteBoolean("inverted", inverted);
        if (_conditions is not null || _tags is not null || _metadata is not null)
        {
            writer.WriteStartObject("conditions");
            foreach (var condition in _conditions ?? [])
            {
                string name = condition.Field.ToString();
                writer.WritePropertyName(char.ToLowerInvariant(name[0]) + name[1..]);
                condition.Clause.Write(writer);
            }
            _tags?.Write(writer);
            _metadata?.Write(writer);
            writer.WriteEndObject();
        }
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without permission conditions.</summary>
    public override string ToString() => "[ProjectTemplatePermission]";
}

/// <summary>Template role authoring with bounded copied permissions, not effective-permission evaluation.</summary>
public sealed class ProjectTemplateRole
{
    private readonly string _name;
    private readonly string _slug;
    private readonly ProjectTemplatePermission[] _permissions;
    /// <summary>Captures role name/slug and copies bounded permission selections, including explicit empty permissions.</summary>
    public ProjectTemplateRole(string name, string slug, IReadOnlyList<ProjectTemplatePermission> permissions)
    {
        ProjectTemplateWire.Text(name);
        ProjectTemplateWire.Text(slug, 64);
        _name = name;
        _slug = slug;
        _permissions = ProjectTemplateWire.Copy(permissions);
    }
    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject();
        writer.WriteString(propertyName: "name", value: _name);
        writer.WriteString(propertyName: "slug", value: _slug);
        writer.WriteStartArray("permissions");
        foreach (var permission in _permissions) permission.Write(writer);
        writer.WriteEndArray();
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without role or permission fields.</summary>
    public override string ToString() => "[ProjectTemplateRole]";
}

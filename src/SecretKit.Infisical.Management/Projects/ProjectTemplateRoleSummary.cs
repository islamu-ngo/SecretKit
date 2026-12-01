using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Preserves the native scalar versus array selection, including an empty returned array.</summary>
public sealed class ProjectTemplatePermissionSelection
{
    internal ProjectTemplatePermissionSelection(string? scalar, string[]? array)
    {
        IsScalar = scalar is not null;
        Values = scalar is not null ? Array.AsReadOnly(new[] { ProjectTemplateWire.Returned(scalar, nonempty: true) }) :
            ProjectTemplateWire.Rows(array ?? throw new ManagementContractException(SecretStatus.Unknown), static v => ProjectTemplateWire.Returned(v));
    }
    /// <summary>Gets whether the response used a scalar string rather than an array.</summary>
    public bool IsScalar { get; }
    /// <summary>Gets the returned scalar as one value or the exact returned array, including an empty array.</summary>
    [JsonIgnore] public IReadOnlyList<string> Values { get; }
    /// <summary>Returns a marker without permission selection values.</summary>
    public override string ToString() => "[ProjectTemplatePermissionSelection]";
}

/// <summary>Native metadata, not effective permission. The provider leaves conditions unconstrained.</summary>
public sealed class ProjectTemplatePermissionSummary
{
    internal ProjectTemplatePermissionSummary(ListProjectTemplatesResultProjectTemplatesItemRolesItemPermissionsItem row)
    {
        Action = new(row.Action.Variant1, row.Action.Variant2);
        if (row.Subject.HasValue) Subject = new(row.Subject.Value.Variant1, row.Subject.Value.Variant2);
        Inverted = row.Inverted.HasValue ? row.Inverted.Value : null;
        Conditions = row.Conditions.HasValue ? ProjectField<PermissionConditionSnapshot>.Present(new(row.Conditions.Value.Value)) :
            row.Conditions.IsNull ? ProjectField<PermissionConditionSnapshot>.Null() : default;
    }
    /// <summary>Gets the returned scalar or array action selection.</summary>
    [JsonIgnore] public ProjectTemplatePermissionSelection Action { get; }
    /// <summary>Gets returned subject selection, or null when the subject field is omitted.</summary>
    [JsonIgnore] public ProjectTemplatePermissionSelection? Subject { get; }
    /// <summary>Gets returned inversion, or null when omitted rather than defaulting to false.</summary>
    [JsonIgnore] public bool? Inverted { get; }
    /// <summary>Gets protected returned conditions, preserving omission, explicit null and every JSON value kind.</summary>
    [JsonIgnore] public ProjectField<PermissionConditionSnapshot> Conditions { get; }
    /// <summary>Gets whether a conditions node exists without interpreting its unconstrained shape.</summary>
    public bool HasConditions => Conditions.IsPresent;
    /// <summary>Gets whether a non-null condition snapshot is available, not whether permissions are effective.</summary>
    public bool IncludesConditionValues => Conditions.IsPresent && !Conditions.IsNull;
    /// <summary>Returns a marker without permission metadata.</summary>
    public override string ToString() => "[ProjectTemplatePermissionSummary]";
}

/// <summary>Returned template-role configuration metadata, not an effective-permission decision.</summary>
public sealed class ProjectTemplateRoleSummary
{
    internal ProjectTemplateRoleSummary(ListProjectTemplatesResultProjectTemplatesItemRolesItem row)
    {
        Name = ProjectTemplateWire.Returned(row.Name, nonempty: true);
        Slug = ProjectTemplateWire.Returned(row.Slug, 64, true);
        Permissions = ProjectTemplateWire.Rows(row.Permissions, static v => new ProjectTemplatePermissionSummary(v));
    }
    /// <summary>Gets the returned role name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the returned native role slug.</summary>
    [JsonIgnore] public string Slug { get; }
    /// <summary>Gets bounded returned permission metadata with protected, unevaluated conditions.</summary>
    [JsonIgnore] public IReadOnlyList<ProjectTemplatePermissionSummary> Permissions { get; }
    /// <summary>Returns a marker without role configuration.</summary>
    public override string ToString() => "[ProjectTemplateRoleSummary]";
}

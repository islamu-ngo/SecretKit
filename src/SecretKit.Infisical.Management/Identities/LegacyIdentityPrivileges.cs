using System.Text.Json.Serialization;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Independently selected v1 project/identity membership, including its native project slug.</summary>
public sealed class LegacyPrivilegeSelection
{
    /// <summary>Captures independently trusted organization, project, native slug, identity and membership coordinates.</summary>
    public LegacyPrivilegeSelection(string organizationId, string projectId, string projectSlug,
        string identityId, string membershipId)
    {
        foreach (string value in new[] { organizationId, projectId, projectSlug, identityId, membershipId })
            ManagementJson.Text(value);
        OrganizationId = organizationId;
        ProjectId = projectId;
        ProjectSlug = projectSlug;
        IdentityId = identityId;
        MembershipId = membershipId;
    }
    /// <summary>Gets the selected organization coordinate.</summary>
    [JsonIgnore] public string OrganizationId { get; }
    /// <summary>Gets the canonical project identifier, distinct from its native slug.</summary>
    [JsonIgnore] public string ProjectId { get; }
    /// <summary>Gets the native project slug used by v1 privilege endpoints.</summary>
    [JsonIgnore] public string ProjectSlug { get; }
    /// <summary>Gets the selected machine-identity identifier.</summary>
    [JsonIgnore] public string IdentityId { get; }
    /// <summary>Gets the expected project-membership identifier for response correspondence.</summary>
    [JsonIgnore] public string MembershipId { get; }

    /// <summary>Build grant intent from trusted host selection, never an incoming request target.</summary>
    public ManagementTarget GrantTarget(string? privilegeSlug = null)
    {
        if (privilegeSlug is not null) ManagementJson.Text(privilegeSlug);
        return new(OrganizationId, ProjectId, resourceId: IdentityId, secondaryId: ManagementJson.IntentFingerprint(writer =>
        {
            writer.WriteStartArray();
            writer.WriteStringValue(ProjectSlug);
            writer.WriteStringValue(MembershipId);
            writer.WriteStringValue(privilegeSlug);
            writer.WriteEndArray();
        }));
    }
    /// <summary>Returns a marker without trusted selection coordinates.</summary>
    public override string ToString() => "[LegacyPrivilegeSelection]";
}

/// <summary>Native v1 metadata and deletion; returned permission conditions are protected metadata, not access decisions.</summary>
public static class LegacyIdentityPrivilegeOperations
{
    /// <summary>Builds a disposable v1 inventory request with membership correspondence and duplicate rejection.</summary>
    public static ManagementRequest<ManagementPage<IdentityPrivilegeSummary>> ListPrivileges(LegacyPrivilegeSelection selection)
    {
        ArgumentNullException.ThrowIfNull(selection);
        return ManagementRequest<ManagementPage<IdentityPrivilegeSummary>>.Create<ListIdentityProjectAdditionalPrivilegesV1Evidence>(ManagementDescriptors.LegacyIdentityPrivilegeOperations.ListPrivileges,
            _ => ManagementWire.ListIdentityProjectAdditionalPrivilegesV1(selection.IdentityId, selection.ProjectSlug),
            "/api/v1/additional-privilege/identity?" + Query(selection), selection.GrantTarget(), null,
            (wire, _) => wire.Body.Page(selection.MembershipId));
    }

    /// <summary>Builds an exact v1 privilege-slug lookup for the selected membership.</summary>
    public static ManagementRequest<IdentityPrivilegeSummary> GetPrivilege(LegacyPrivilegeSelection selection, string privilegeSlug)
    {
        ArgumentNullException.ThrowIfNull(selection);
        return ManagementRequest<IdentityPrivilegeSummary>.Create<GetIdentityProjectAdditionalPrivilegeBySlugV1Evidence>(ManagementDescriptors.LegacyIdentityPrivilegeOperations.GetPrivilege,
            _ => ManagementWire.GetIdentityProjectAdditionalPrivilegeBySlugV1(privilegeSlug, selection.IdentityId, selection.ProjectSlug),
            "/api/v1/additional-privilege/identity/" + ManagementJson.Escape(privilegeSlug) + "?" + Query(selection),
            selection.GrantTarget(privilegeSlug), null,
            (wire, _) => wire.Body.Single(membership: selection.MembershipId, slug: privilegeSlug, precheck: true));
    }

    /// <summary>Builds a v1 deletion request bound to the selected membership and privilege slug; does not execute it.</summary>
    public static ManagementRequest<IdentityPrivilegeSummary> DeletePrivilege(LegacyPrivilegeSelection selection, string privilegeSlug)
    {
        ArgumentNullException.ThrowIfNull(selection);
        ManagementJson.Text(privilegeSlug);
        return ManagementRequest<IdentityPrivilegeSummary>.Create<DeleteIdentityProjectAdditionalPrivilegeV1Evidence>(ManagementDescriptors.LegacyIdentityPrivilegeOperations.DeletePrivilege,
            body => ManagementWire.DeleteIdentityProjectAdditionalPrivilegeV1(body!),
            "/api/v1/additional-privilege/identity", selection.GrantTarget(privilegeSlug), writer =>
            {
                writer.WriteStartObject();
                writer.WriteString(propertyName: "identityId", value: selection.IdentityId);
                writer.WriteString(propertyName: "projectSlug", value: selection.ProjectSlug);
                writer.WriteString(propertyName: "privilegeSlug", value: privilegeSlug);
                writer.WriteEndObject();
            }, (wire, _) => wire.Body.Single(membership: selection.MembershipId, slug: privilegeSlug, precheck: true));
    }

    private static string Query(LegacyPrivilegeSelection selection) =>
        "identityId=" + ManagementJson.Escape(selection.IdentityId) + "&projectSlug=" + ManagementJson.Escape(selection.ProjectSlug);
}

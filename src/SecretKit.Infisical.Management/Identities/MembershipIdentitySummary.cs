using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

public sealed partial class IdentitySummary
{
    internal IdentitySummary(MembershipWireRow row, string organizationId, string? projectId, string id, bool requireAuthMethods = false)
    {
        MembershipWireRow.Equal(row.OrgId, organizationId);
        MembershipWireRow.Equal(row.Id, id);
        ProjectId = MembershipWireRow.Optional(row.ProjectId);
        if (ProjectId != projectId) throw new ManagementContractException(SecretStatus.Invalid);
        Id = row.Id.Required;
        Name = row.Name.Required;
        OrganizationIdField = row.OrgId.IdentityField();
        ProjectIdField = row.ProjectId.IdentityField(nullable: true);
        AuthMethods = IdentityMetadataWire.Array(row.AuthMethods.Optional, IdentityMetadataWire.Checked);
        ActiveLockoutAuthMethods = IdentityMetadataWire.Array(row.ActiveLockoutAuthMethods.Optional, IdentityMetadataWire.Checked);
        HasDeleteProtection = row.HasDeleteProtection.IdentityField();
        Metadata = IdentityMetadataWire.Array(row.Metadata.Optional,
            static item => new IdentityMetadataEntry(item.Id.Required, item.Key.Required, item.Value.Required, true));
        if (requireAuthMethods && !AuthMethods.IsPresent) throw new ManagementContractException(SecretStatus.Unknown);
    }
}

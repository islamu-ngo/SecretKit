using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

public sealed partial class IdentitySummary
{
    internal IdentitySummary(MembershipWireRow row, string organizationId, string? projectId, string id, bool requireAuthMethods = false)
    {
        MembershipWireRow.Equal(row.OrgId, organizationId);
        MembershipWireRow.Equal(row.Id, id);
        string? returnedProject = MembershipWireRow.Optional(row.ProjectId);
        if (returnedProject != projectId) throw new ManagementContractException(SecretErrorCode.Invalid);
        Id = row.Id.Required;
        Name = row.Name.Required;
        OrganizationId = row.OrgId.IdentityField();
        ProjectId = row.ProjectId.IdentityField(nullable: true);
        AuthMethods = IdentityMetadataWire.Array(row.AuthMethods.Optional, IdentityMetadataWire.Checked);
        ActiveLockoutAuthMethods = IdentityMetadataWire.Array(row.ActiveLockoutAuthMethods.Optional, IdentityMetadataWire.Checked);
        HasDeleteProtection = row.HasDeleteProtection.IdentityField();
        Metadata = IdentityMetadataWire.Array(row.Metadata.Optional,
            static item => new IdentityMetadataEntry(id: item.Id.Required, key: item.Key.Required, value: item.Value.Required, nonempty: true));
        if (requireAuthMethods && !AuthMethods.IsPresent) throw new ManagementContractException(SecretErrorCode.Unknown);
    }
}

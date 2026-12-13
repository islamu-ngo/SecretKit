using SecretKit.Core;
using SecretKit.Infisical.Management;

namespace SecretKit.Infisical.Conformance.Tests;

// Compare independently read state to the acknowledged identities. This check
// has no credential, receipt, mutation or cleanup capability.
internal static class GroupOwnershipObservation
{
    internal static bool Matches(GroupMetadata group, string? membershipId, string? roleId, string? linkId,
        string? runtimeIdentityId, SecretOutcome<GroupMetadata> selected, SecretOutcome<MembershipSummary> membership,
        SecretOutcome<ManagementPage<GroupMemberMetadata>> links) =>
        selected.IsSuccess && selected.Value.Id == group.Id && selected.Value.OrganizationId == group.OrganizationId &&
            selected.Value.Name == group.Name &&
            selected.Value.Slug == group.Slug && membership.IsSuccess && membership.Value.Id == membershipId &&
            IsParentMembership(group, membership.Value) &&
            membership.Value.Roles.Value[0].Id == roleId &&
            links.IsSuccess && links.Value.IsComplete && (linkId is null ? links.Value.Items.Count == 0 :
                links.Value.Items.Count == 1 && links.Value.Items[0].Id == linkId &&
                    links.Value.Items[0].PrincipalId == runtimeIdentityId &&
                    links.Value.Items[0].Kind == GroupMemberKind.MachineIdentity);

    internal static bool IsParentMembership(GroupMetadata group, MembershipSummary membership) =>
        membership.PrincipalId == group.Id && membership.Group?.Id == group.Id &&
        membership.Group.OrganizationId is { IsPresent: true, IsNull: false } owner &&
        owner.Value == group.OrganizationId &&
        membership.Roles.IsPresent && !membership.Roles.IsNull && membership.Roles.Value.Count == 1 &&
        membership.Roles.Value[0].Role == "no-access" && membership.Roles.Value[0].IsTemporary == false &&
        TemporalMembershipEffects.ProjectedText(membership.Roles.Value[0].Mode) is null &&
        TemporalMembershipEffects.ProjectedText(membership.Roles.Value[0].Range) is null &&
        TemporalMembershipEffects.ProjectedText(membership.Roles.Value[0].StartsAt) is null &&
        TemporalMembershipEffects.ProjectedText(membership.Roles.Value[0].EndsAt) is null;
}

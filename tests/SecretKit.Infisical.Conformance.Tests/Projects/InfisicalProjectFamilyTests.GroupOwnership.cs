using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed partial class InfisicalProjectFamilyTests
{
    [Test]
    [Arguments("role", false)]
    [Arguments("role", true)]
    [Arguments("group", false)]
    [Arguments("group", true)]
    [Arguments("link", false)]
    [Arguments("link", true)]
    [Arguments("target", false)]
    [Arguments("target", true)]
    public async Task OriginalOrganizationGroupSetupRequiresAcknowledgedOwnership(string stage, bool temporal)
    {
        var clock = new AuthorizationClock();
        await using var backend = new Backend("ownership-unacknowledged-" + stage, clock);
        using var environment = Environment(backend.Origin, temporal: temporal,
            organizationTemporalPolicy: temporal ? "RetainedInactive" : null);
        var result = await RunAsync(environment, Definition(operation: "MembershipOperations.UpdateOrganizationGroupRoles",
            variant: temporal ? "roles.relative-time" : "roles.permanent"),
            organizationExpiryObserver: temporal ? new ControlledOrganizationExpiryObserver(backend, clock, "good") : null);

        await Assert.That(backend.FaultApplied).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo("missing-prerequisite");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(backend.TargetGroupMutations).IsEqualTo(0);
        await Assert.That(backend.OrganizationDispatches.Any(d => d.Method == "DELETE")).IsFalse();
        await Assert.That(backend.OrganizationRoleCount).IsEqualTo(1);
        await Assert.That(backend.GroupCount).IsEqualTo(stage == "role" ? 0 : 1);
        await Assert.That(backend.OwnerRuntimeLinkCount).IsEqualTo(stage is "link" or "target" ? 1 : 0);
        await Assert.That(backend.TargetLinkCount).IsEqualTo(stage == "target" ? 1 : 0);
        await Assert.That(environment.PrerequisiteResults([
            new(Provider: "Infisical", Scope: "local", Prerequisite: "approved-sandbox-cleanup")]).Single().Confirmed).IsFalse();
    }

    [Test]
    [Arguments("MembershipOperations.RemoveOrganizationGroup", "input.organizationId-groupId")]
    [Arguments("ProjectTemplateOperations.DeleteProjectTemplate", "response.conditions-unprojected")]
    public async Task UncertainRemovalCannotReplayDuringCleanup(string operation, string variant)
    {
        await using var backend = new Backend("ownership-uncertain-removal");
        using var environment = Environment(backend.Origin);
        var result = await RunAsync(environment, Definition(operation, variant));
        await Assert.That(backend.FaultApplied).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo("contract-mismatch");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(backend.TargetUnlinks + backend.TemplateDeletes).IsEqualTo(1);
        await Assert.That(backend.TargetLinkCount + backend.TemplateCount).IsEqualTo(1);
        await Assert.That(backend.GroupCount).IsEqualTo(backend.TargetLinkCount);
        await Assert.That(backend.OrganizationRoleCount).IsEqualTo(backend.TargetLinkCount);
    }

    [Test]
    [Arguments("AddOrganizationGroup", "selected-contract")]
    [Arguments("AddOrganizationGroup", "independent-effect")]
    [Arguments("AddOrganizationGroup", "denied-authority")]
    [Arguments("AddOrganizationGroup", "cancellation-boundary")]
    [Arguments("AddOrganizationGroup", "lost-response-no-replay")]
    [Arguments("UpdateOrganizationGroupRoles", "selected-contract")]
    [Arguments("UpdateOrganizationGroupRoles", "independent-effect")]
    [Arguments("UpdateOrganizationGroupRoles", "denied-authority")]
    [Arguments("UpdateOrganizationGroupRoles", "cancellation-boundary")]
    [Arguments("UpdateOrganizationGroupRoles", "lost-response-no-replay")]
    [Arguments("GetOrganizationGroup", "selected-contract")]
    [Arguments("ListOrganizationGroups", "selected-contract")]
    [Arguments("RemoveOrganizationGroup", "independent-effect")]
    public async Task OrganizationGroupOwnershipRequiresParentTopology(string method, string caseName)
    {
        await using var backend = new Backend("ownership-good");
        using NativeEnvironment environment = Environment(backend.Origin);
        string variant = method switch
        {
            "GetOrganizationGroup" => "selector.exact",
            "ListOrganizationGroups" => "orderBy.Name",
            "RemoveOrganizationGroup" => "input.organizationId-groupId",
            _ => "roles.permanent"
        };
        NativeCaseResult result = await RunAsync(environment, Definition(operation: "MembershipOperations." + method, variant, caseName));
        if (method == "AddOrganizationGroup" && caseName == "lost-response-no-replay")
        {
            await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
            await Assert.That(result.CleanupIncomplete).IsTrue();
            await Assert.That(result.EffectObserved).IsTrue();
            await Assert.That(backend.TargetGroupMutations).IsEqualTo(1);
            await Assert.That(backend.OrganizationDispatches.Any(d => d.Method == "DELETE")).IsFalse();
            await Assert.That(backend.GroupCount + backend.TargetLinkCount + backend.OrganizationRoleCount).IsEqualTo(3);
            return;
        }
        await Assert.That(result.ReasonCode).IsEqualTo("observed");
        await Assert.That(result.Passed).IsTrue();
        await Assert.That(backend.OwnerGroupCreates).IsGreaterThan(0);
        await Assert.That(backend.OwnerUnlinkDispatches).IsEqualTo(0);
        await Assert.That(backend.GroupCount + backend.TargetLinkCount + backend.OrganizationRoleCount).IsEqualTo(0);
        await Assert.That(backend.OwnerAssignmentCount + backend.OwnerRuntimeLinkCount).IsEqualTo(0);
        if (method is not ("AddOrganizationGroup" or "UpdateOrganizationGroupRoles") ||
            caseName is not ("denied-authority" or "cancellation-boundary"))
            await Assert.That(backend.RuntimeGroupAllowed).IsGreaterThan(0);
        if (method is "AddOrganizationGroup" or "UpdateOrganizationGroupRoles")
        {
            await Assert.That(backend.RuntimeGroupDenied).IsGreaterThan(0);
            await Assert.That(backend.TargetGroupMutations).IsEqualTo(
                caseName is "denied-authority" or "cancellation-boundary" ? 0 : 1);
        }
        await Assert.That(backend.OrganizationDispatches.Where(d => d.Method is "POST" or "PATCH" &&
            d.Path.StartsWith("/api/v1/organizations/", StringComparison.Ordinal))
            .All(d => d.Credential is "setup" or "administrative")).IsTrue();
    }

    [Test]
    [Arguments("missing-profile")]
    [Arguments("missing-organizationId")]
    [Arguments("missing-setupIdentityId")]
    [Arguments("missing-observerIdentityId")]
    [Arguments("missing-setupToken")]
    [Arguments("missing-observerToken")]
    [Arguments("blank-setupToken")]
    [Arguments("blank-observerToken")]
    [Arguments("blank-organizationId")]
    [Arguments("blank-setupIdentityId")]
    [Arguments("blank-observerIdentityId")]
    [Arguments("same-organization")]
    [Arguments("same-principal")]
    [Arguments("same-token")]
    [Arguments("setup-admin-principal")]
    [Arguments("observer-runtime-principal")]
    [Arguments("setup-observer-principal")]
    [Arguments("setup-runtime-principal")]
    [Arguments("observer-admin-principal")]
    [Arguments("observer-observer-principal")]
    [Arguments("setup-target-token")]
    [Arguments("observer-target-token")]
    [Arguments("setup-alias-setup")]
    [Arguments("setup-alias-administrative")]
    [Arguments("setup-alias-observer")]
    [Arguments("setup-alias-runtime")]
    [Arguments("setup-alias-denied")]
    [Arguments("observer-alias-setup")]
    [Arguments("observer-alias-administrative")]
    [Arguments("observer-alias-observer")]
    [Arguments("observer-alias-runtime")]
    [Arguments("observer-alias-denied")]
    [Arguments("nonobject-profile")]
    [Arguments("nonstring-organizationId")]
    [Arguments("nonstring-setupIdentityId")]
    [Arguments("nonstring-observerIdentityId")]
    [Arguments("nonstring-setupToken")]
    [Arguments("nonstring-observerToken")]
    [Arguments("invalid-organizationId")]
    [Arguments("invalid-setupIdentityId")]
    [Arguments("invalid-observerIdentityId")]
    public async Task OrganizationGroupOwnershipRejectsInvalidProfileBeforeOwnership(string fault)
    {
        await using var backend = new Backend("ownership-good");
        using NativeEnvironment environment = Environment(backend.Origin, ownerFault: fault);
        NativeCaseResult result = await RunAsync(environment, Definition(
            operation: "MembershipOperations.AddOrganizationGroup", variant: "roles.permanent"));
        await Assert.That(result.ReasonCode).IsEqualTo("missing-input");
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(backend.OwnerGroupCreates).IsEqualTo(0);
        await Assert.That(backend.OrganizationDispatches.Count).IsEqualTo(0);
    }

    [Test]
    [Arguments("wrong-owner")]
    [Arguments("wrong-context")]
    [Arguments("owner-resource-substitution")]
    [Arguments("target-assignment-substitution")]
    [Arguments("group-cleanup")]
    [Arguments("role-cleanup")]
    [Arguments("unlink-cleanup")]
    [Arguments("link-drift")]
    public async Task OrganizationGroupOwnershipFaultsCannotCertifyEarlyFailure(string fault)
    {
        await AssertOwnershipFaultAsync(fault);
        if (fault == "wrong-owner")
        {
            await AssertOwnershipFaultAsync("missing-parent");
            await AssertOwnershipFaultAsync("contradictory-parent");
            await AssertOwnershipFaultAsync("stale-parent");
        }
    }

    private static async Task AssertOwnershipFaultAsync(string fault)
    {
        await using var backend = new Backend("ownership-" + fault);
        using NativeEnvironment environment = Environment(backend.Origin);
        NativeCaseResult result = await RunAsync(environment, Definition(
            operation: "MembershipOperations.UpdateOrganizationGroupRoles", variant: "roles.permanent", caseName: "independent-effect"));
        await Assert.That(result.Passed).IsFalse();
        // An unrelated setup failure is not evidence that the observer caught this fault.
        await Assert.That(backend.OwnerGroupCreates).IsGreaterThan(0);
        await Assert.That(backend.FaultApplied).IsTrue();
        await Assert.That(backend.OwnerUnlinkDispatches).IsEqualTo(0);
        if (fault is "missing-parent" or "contradictory-parent" or "stale-parent")
        {
            await Assert.That(backend.TargetGroupMutations).IsEqualTo(0);
            await Assert.That(result.ReasonCode).IsEqualTo("missing-prerequisite");
        }
        if (fault.EndsWith("cleanup", StringComparison.Ordinal))
            await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
    }

    [Test]
    [Arguments("AddOrganizationGroup")]
    [Arguments("UpdateOrganizationGroupRoles")]
    public async Task OrganizationGroupOwnershipTemporalProfileMustBeExplicit(string method)
    {
        await using var backend = new Backend("ownership-good");
        using NativeEnvironment environment = Environment(backend.Origin, temporal: true);
        NativeCaseResult result = await RunAsync(environment, Definition(
            operation: "MembershipOperations." + method, variant: "roles.relative-time"));
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo("missing-input");
        await Assert.That(backend.OrganizationDispatches.Count).IsEqualTo(0);
    }

    [Test]
    public async Task OrganizationGroupOwnershipNativeShapeUsesBearerContextAndScopedCleanup()
    {
        await using var backend = new Backend("ownership-good");
        using NativeEnvironment environment = Environment(backend.Origin);
        ManagementClient client = environment.CreateManagementClient();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        CancellationToken token = deadline.Token;
        async ValueTask<SecretOutcome<T>> Call<T>(ManagementRequest<T> request, string credential,
            string organization) where T : notnull =>
            await OwnershipExecute(client, request, credential, organization, token);
        GroupMetadata group = (await Call(ScopedAccessOperations.CreateGroup(organizationId: OwnerOrg, name: "parent", slug: "parent", role: "no-access"),
            credential: "owner-setup", organization: OwnerOrg)).Value;
        await Assert.That(group.OrganizationId).IsEqualTo(OwnerOrg);
        MembershipIdentifier runtimeLink = (await Call(ScopedAccessOperations.AddGroupIdentity(organizationId: OwnerOrg, groupId: group.Id, identityId: Runtime),
            credential: "owner-setup", organization: OwnerOrg)).Value;
        var ownerMembership = (await Call(MembershipOperations.GetOrganizationGroup(organizationId: OwnerOrg, groupId: group.Id),
            credential: "owner-observer", organization: OwnerOrg)).Value;
        await Assert.That(ownerMembership.Group!.OrganizationId.Value).IsEqualTo(OwnerOrg);
        var targetAbsent = await Call(MembershipOperations.GetOrganizationGroup(organizationId: Org, groupId: group.Id), credential: "observer", organization: Org);
        var targetInventory = await Call(MembershipOperations.ListOrganizationGroups(Org), credential: "observer", organization: Org);
        await Assert.That(AbsenceWitness.Holds(targetAbsent, targetInventory,
            new AbsenceTarget<MembershipSummary>(null, name: group.Id, itemId: m => m.Id, itemName: m => m.PrincipalId))).IsTrue();
        await Assert.That((await Call(ScopedAccessOperations.GetGroup(organizationId: OwnerOrg, groupId: group.Id),
            credential: "runtime", organization: OwnerOrg)).Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        RoleSummary custom = (await Call(RoleChangeOperations.CreateOrganizationRole(Org,
            new(name: "target-reader", slug: "target-reader", permissions: [new(OrganizationRoleSubject.Groups, OrganizationRoleAction.Read)])),
            credential: "setup", organization: Org)).Value;
        var added = (await Call(MembershipOperations.AddOrganizationGroup(organizationId: Org, groupId: group.Id, [new("no-access")]),
            credential: "administrative", organization: Org)).Value;
        await Assert.That(added.Id == ownerMembership.Id).IsFalse();
        await Assert.That(added.Group!.OrganizationId.Value).IsEqualTo(OwnerOrg);
        await Assert.That((await Call(ScopedAccessOperations.GetGroup(organizationId: OwnerOrg, groupId: group.Id),
            credential: "runtime", organization: OwnerOrg)).Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        var updated = (await Call(MembershipOperations.UpdateOrganizationGroupRoles(organizationId: Org, groupId: group.Id, [new(custom.Slug)]),
            credential: "administrative", organization: Org)).Value;
        await Assert.That(updated.Id).IsEqualTo(added.Id);
        await Assert.That(updated.Roles.Value.Single().Role).IsEqualTo("custom");
        await Assert.That(updated.Roles.Value.Single().CustomRoleId.Value).IsEqualTo(custom.Id);
        await Assert.That(updated.Roles.Value.Single().CustomRoleSlug.Value).IsEqualTo(custom.Slug);
        await Assert.That((await Call(ScopedAccessOperations.GetGroup(organizationId: OwnerOrg, groupId: group.Id),
            credential: "runtime", organization: OwnerOrg)).Value.Id).IsEqualTo(group.Id);
        var target = (await Call(MembershipOperations.GetOrganizationGroup(organizationId: Org, groupId: group.Id), credential: "observer", organization: Org)).Value;
        await Assert.That(target.Id).IsEqualTo(added.Id);
        var inventory = (await Call(MembershipOperations.ListOrganizationGroups(Org), credential: "observer", organization: Org)).Value;
        await Assert.That(inventory.IsComplete && inventory.Items.Single().Id == added.Id).IsTrue();
        var links = (await Call(ScopedAccessOperations.ListGroupMembers(organizationId: OwnerOrg, groupId: group.Id), credential: "owner-observer", organization: OwnerOrg)).Value;
        await Assert.That(links.IsComplete && links.Items.Count == 1 &&
            links.Items.Single().Kind == GroupMemberKind.MachineIdentity &&
            links.Items.Single().PrincipalId == Runtime && links.Items.Single().Id == runtimeLink.Id).IsTrue();
        await Assert.That(runtimeLink.Id == group.Id).IsFalse();

        // These grants are valid host intent. The provider still sees only the
        // bearer context, so a target token cannot acquire root write authority.
        await Assert.That((await Call(ScopedAccessOperations.DeleteGroup(organizationId: OwnerOrg, groupId: group.Id),
            credential: "administrative", organization: OwnerOrg)).Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That((await Call(RoleChangeOperations.CreateOrganizationRole(Org,
            new(name: "wrong", slug: "wrong", permissions: [new(OrganizationRoleSubject.Groups, OrganizationRoleAction.Read)])),
            credential: "owner-setup", organization: Org)).Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That((await Call(MembershipOperations.AddOrganizationGroup(organizationId: Org, groupId: group.Id, [new("viewer")]),
            credential: "owner-setup", organization: Org)).Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That((await Call(ScopedAccessOperations.DeleteGroup(organizationId: OwnerOrg, groupId: group.Id),
            credential: "owner-observer", organization: OwnerOrg)).Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        // A different host OrganizationId cannot alter the authenticated context.
        var hostOwnerIntent = (await Call(MembershipOperations.GetOrganizationGroup(organizationId: OwnerOrg, groupId: group.Id),
            credential: "observer", organization: OwnerOrg)).Value;
        await Assert.That(hostOwnerIntent.Id).IsEqualTo(added.Id);
        await Assert.That((await Call(MembershipOperations.RemoveOrganizationGroup(organizationId: Org, groupId: group.Id),
            credential: "setup", organization: Org)).Value.Id).IsEqualTo(added.Id);
        await Assert.That((await Call(ScopedAccessOperations.GetGroup(organizationId: OwnerOrg, groupId: group.Id),
            credential: "runtime", organization: OwnerOrg)).Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That((await Call(MembershipOperations.GetOrganizationGroup(organizationId: OwnerOrg, groupId: group.Id),
            credential: "owner-observer", organization: OwnerOrg)).Value.Id).IsEqualTo(ownerMembership.Id);
        await Assert.That((await Call(ScopedAccessOperations.DeleteGroup(organizationId: OwnerOrg, groupId: group.Id),
            credential: "owner-setup", organization: OwnerOrg)).IsSuccess).IsTrue();
        var ownerAbsent = await Call(ScopedAccessOperations.GetGroup(organizationId: OwnerOrg, groupId: group.Id), credential: "owner-observer", organization: OwnerOrg);
        var ownerInventory = await Call(ScopedAccessOperations.ListGroups(OwnerOrg), credential: "owner-observer", organization: OwnerOrg);
        await Assert.That(AbsenceWitness.Holds(ownerAbsent, ownerInventory,
            new AbsenceTarget<GroupMetadata>(group.Id, name: group.Slug, itemId: g => g.Id, itemName: g => g.Slug))).IsTrue();
        await Assert.That((await Call(ScopedAccessOperations.DeleteOrganizationRole(organizationId: Org, roleId: custom.Id),
            credential: "setup", organization: Org)).IsSuccess).IsTrue();
        await Assert.That(backend.OwnerUnlinkDispatches).IsEqualTo(0);
        await Assert.That(backend.GroupCount + backend.OrganizationRoleCount + backend.TargetLinkCount).IsEqualTo(0);
        await Assert.That(backend.OwnerAssignmentCount + backend.OwnerRuntimeLinkCount).IsEqualTo(0);
    }

    [Test]
    public async Task OrganizationGroupOwnershipNativeOwnerAssignmentCannotBeUnlinked()
    {
        await using var backend = new Backend("ownership-good");
        using NativeEnvironment environment = Environment(backend.Origin);
        ManagementClient client = environment.CreateManagementClient();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        GroupMetadata group = (await OwnershipExecute(client,
            ScopedAccessOperations.CreateGroup(organizationId: OwnerOrg, name: "root-owned", slug: "root-owned", role: "no-access"),
            credential: "owner-setup", organization: OwnerOrg, deadline.Token)).Value;
        var remove = await OwnershipExecute(client, MembershipOperations.RemoveOrganizationGroup(organizationId: OwnerOrg, groupId: group.Id),
            credential: "owner-setup", organization: OwnerOrg, deadline.Token);
        await Assert.That(remove.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That((await OwnershipExecute(client, MembershipOperations.GetOrganizationGroup(organizationId: OwnerOrg, groupId: group.Id),
            credential: "owner-observer", organization: OwnerOrg, deadline.Token)).IsSuccess).IsTrue();
        await Assert.That(backend.OwnerUnlinkDispatches).IsEqualTo(1);
        await Assert.That((await OwnershipExecute(client, ScopedAccessOperations.DeleteGroup(organizationId: OwnerOrg, groupId: group.Id),
            credential: "owner-setup", organization: OwnerOrg, deadline.Token)).IsSuccess).IsTrue();
        await Assert.That(backend.GroupCount).IsEqualTo(0);
    }

    private static async ValueTask<SecretOutcome<T>> OwnershipExecute<T>(ManagementClient client,
        ManagementRequest<T> request, string credential, string organization, CancellationToken token,
        string? projectId = null) where T : notnull
    {
        using (request)
        {
            var authority = new ManagementAuthority(client.Authority, new OwnershipTokens(credential), organizationId: organization, projectId);
            return await client.ExecuteAsync(request, authority, authority.IssueGrant(request.OperationId, request.Target),
                request.IsMutation ? client.CreateReceipt(request) : null, token);
        }
    }

    private sealed class OwnershipTokens(string credential) : IInfisicalTokenSource
    {
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            return ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(
                new(SecretMaterial.FromText(credential))));
        }
        public override string ToString() => "[OwnershipTokens]";
    }
}

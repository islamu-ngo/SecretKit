using System.Net;
using System.Reflection;
using System.Text.RegularExpressions;
using SecretKit.Core;
using SecretKit.Infisical;
using SecretKit.Infisical.Management;

namespace SecretKit.Architecture.Tests;

public sealed partial class ManagementOperationParityTests
{
    private const string WitnessId = "10000000-0000-4000-8000-000000000001";

    [Test]
    public async Task RepeatedSelectorsPassTheCompiledTransportGuardInOrder()
    {
        using var compiled = new CompiledWireEvidence(typeof(ManagementClient).Assembly.Location);
        compiled.RequireRepeatEnforcement();

        await Observe(MembershipOperations.ListOrganizationGroups(WitnessId,
                roles: OrganizationGroupRoleFilter.Array(["member", "admin"])),
            MembershipOperations.OrganizationGroupListTarget(WitnessId,
                roles: OrganizationGroupRoleFilter.Array(["member", "admin"])),
            ("roles", ["member", "admin"]));

        GroupMemberFilter[] filters = [GroupMemberFilter.Users, GroupMemberFilter.MachineIdentities];
        await Observe(ScopedAccessOperations.ListGroupMembers(organizationId: WitnessId, groupId: WitnessProject, memberTypes: filters),
            ScopedAccessOperations.GroupMemberListTarget(organizationId: WitnessId, groupId: WitnessProject, memberTypes: filters),
            ("memberTypeFilter", ["users", "machineIdentities"]));

        var from = new DateTimeOffset(year: 2026, month: 1, day: 1, hour: 0, minute: 0, second: 0, TimeSpan.Zero);
        var until = from.AddHours(1);
        var audit = new AuditSelectors(eventClass: AuditEventFilter.Classes([AuditEventClass.Management, AuditEventClass.Authentication]),
            eventType: AuditEventFilter.Types(["get-secrets", "create-secret"]));
        await Observe(GovernanceOperations.ReadAudit(WitnessId, from, until, selectors: audit),
            GovernanceOperations.AuditReadTarget(WitnessId, from, until, selectors: audit),
            ("eventClass", ["management", "authentication"]), ("eventType", ["get-secrets", "create-secret"]));

        static async Task Observe<T>(ManagementRequest<T> request, ManagementTarget target,
            params (string Key, string[] Values)[] expected) where T : notnull
        {
            using (request)
            using (var wire = new DispatchWitness(null))
            using (var transport = new ManagementTransport(new Uri("https://parity.invalid"),
                new() { Transport = InfisicalTransportOptions.HostControlled(wire) }))
            {
                var client = new ManagementClient(transport);
                var authority = new ManagementAuthority(client.Authority, new WitnessToken(), organizationId: WitnessId, target.ProjectId);
                var result = await client.ExecuteAsync(request, authority, authority.IssueGrant(request.OperationId, target));
                Require(result.Error?.Code == SecretErrorCode.Denied && wire.Calls == 1,
                    $"repeated selector dispatch: {request.OperationId}");
                foreach (var (key, values) in expected)
                {
                    string[] actual = wire.Query!.TrimStart('?').Split('&')
                        .Select(component => component.Split('=', 2))
                        .Where(pair => Uri.UnescapeDataString(pair[0]) == key)
                        .Select(pair => Uri.UnescapeDataString(pair[1])).ToArray();
                    await Assert.That(actual.SequenceEqual(values)).IsTrue().Because($"wire order for {key}");
                }
            }
        }
    }

    // Shared helper IL reaches several builders. Construct the exact public
    // request and observe the executor's selection through an in-process handler.
    private static async Task<WireOperation> ObserveSelection(MethodInfo method, WireOperation[] candidates)
    {
        MembershipRole[] roles = [new("member")];
        AuditClassSetting[] settings = [new(AuditEventClass.Authentication, isEnabled: true), new(AuditEventClass.Authorization, isEnabled: false)];
        string id = WitnessId;
        ProjectIdentityBinding? identity = ProjectIdentityBinding.For(method);
        using var wire = new DispatchWitness(identity);
        using var transport = new ManagementTransport(new Uri("https://parity.invalid"),
            new() { Transport = InfisicalTransportOptions.HostControlled(wire) });
        var client = new ManagementClient(transport);
        await ((method.DeclaringType!.Name, method.Name) switch
        {
            (nameof(MembershipOperations), nameof(MembershipOperations.AddProjectIdentity)) =>
                Observe(MembershipOperations.AddProjectIdentity(organizationId: id, projectId: WitnessProject, identityId: WitnessIdentity, roles)),
            (nameof(MembershipOperations), nameof(MembershipOperations.AddProjectIdentityWithRoleSelection)) =>
                Observe(MembershipOperations.AddProjectIdentityWithRoleSelection(organizationId: id, projectId: WitnessProject, identityId: WitnessIdentity,
                    new(role: "admin", roles))),
            (nameof(MembershipOperations), nameof(MembershipOperations.UpdateProjectIdentityRoles)) =>
                Observe(MembershipOperations.UpdateProjectIdentityRoles(organizationId: id, projectId: WitnessProject, identityId: WitnessIdentity, roles)),
            (nameof(MembershipOperations), nameof(MembershipOperations.RemoveProjectIdentity)) =>
                Observe(MembershipOperations.RemoveProjectIdentity(organizationId: id, projectId: WitnessProject, identityId: WitnessIdentity)),
            (nameof(MembershipOperations), nameof(MembershipOperations.AddOrganizationGroup)) =>
                Observe(MembershipOperations.AddOrganizationGroup(organizationId: id, groupId: id, roles)),
            (nameof(MembershipOperations), nameof(MembershipOperations.UpdateOrganizationGroupRoles)) =>
                Observe(MembershipOperations.UpdateOrganizationGroupRoles(organizationId: id, groupId: id, roles)),
            (nameof(ScopedAccessOperations), nameof(ScopedAccessOperations.AddGroupIdentity)) =>
                Observe(ScopedAccessOperations.AddGroupIdentity(organizationId: id, groupId: id, identityId: id)),
            (nameof(ScopedAccessOperations), nameof(ScopedAccessOperations.RemoveGroupIdentity)) =>
                Observe(ScopedAccessOperations.RemoveGroupIdentity(organizationId: id, groupId: id, identityId: id)),
            (nameof(ScopedAccessOperations), nameof(ScopedAccessOperations.AddGroupUser)) =>
                Observe(ScopedAccessOperations.AddGroupUser(organizationId: id, groupId: id, username: id)),
            (nameof(ScopedAccessOperations), nameof(ScopedAccessOperations.RemoveGroupUser)) =>
                Observe(ScopedAccessOperations.RemoveGroupUser(organizationId: id, groupId: id, username: id)),
            (nameof(GovernanceOperations), nameof(GovernanceOperations.GetOrganizationAuditSettings)) =>
                Observe(GovernanceOperations.GetOrganizationAuditSettings(id)),
            (nameof(GovernanceOperations), nameof(GovernanceOperations.SetOrganizationAuditSettings)) =>
                Observe(GovernanceOperations.SetOrganizationAuditSettings(id, settings)),
            (nameof(GovernanceOperations), nameof(GovernanceOperations.GetProjectAuditSettings)) =>
                Observe(GovernanceOperations.GetProjectAuditSettings(organizationId: id, projectId: id)),
            (nameof(GovernanceOperations), nameof(GovernanceOperations.SetProjectAuditSettings)) =>
                Observe(GovernanceOperations.SetProjectAuditSettings(organizationId: id, projectId: id, settings)),
            (nameof(PostgresSecretRotationOperations), nameof(PostgresSecretRotationOperations.CheckCredentials)) =>
                Observe(PostgresSecretRotationOperations.CheckCredentials(id, new(projectId: id, environment: "fixture", path: "/", InfisicalRotationProfile.PostgresCredentials, id))),
            (nameof(MySqlSecretRotationOperations), nameof(MySqlSecretRotationOperations.CheckCredentials)) =>
                Observe(MySqlSecretRotationOperations.CheckCredentials(id, new(projectId: id, environment: "fixture", path: "/", InfisicalRotationProfile.MysqlCredentials, id))),
            (nameof(MsSqlSecretRotationOperations), nameof(MsSqlSecretRotationOperations.CheckCredentials)) =>
                Observe(MsSqlSecretRotationOperations.CheckCredentials(id, new(projectId: id, environment: "fixture", path: "/", InfisicalRotationProfile.MssqlCredentials, id))),
            _ => throw new InvalidDataException($"No dispatch witness for ambiguous factory: {MemberId(method)}")
        });
        WireOperation[] matches = candidates.Where(candidate => wire.Method == candidate.Method &&
            wire.Path == Regex.Replace(input: candidate.Path, pattern: @"\{[^}]+\}", match => identity is null ? WitnessId :
                match.Value == "{projectId}" ? WitnessProject : WitnessIdentity)).ToArray();
        Require(matches.Length == 1, $"wire witness did not select one compiled builder: {MemberId(method)}");
        return matches[0];

        async Task Observe<T>(ManagementRequest<T> request) where T : notnull
        {
            using (request)
            {
                ManagementTarget approved = identity?.ApprovedTarget(roles) ?? request.Target;
                string grant = identity?.Grant ?? request.OperationId;
                var authority = new ManagementAuthority(client.Authority, new WitnessToken(), organizationId: id, approved.ProjectId);
                var receipt = request.IsMutation ? client.CreateReceipt(request) : null;
                var result = await client.ExecuteAsync(request, authority,
                    authority.IssueGrant(grant, approved), receipt);
                if (identity is not null)
                    Require(request.OperationId == grant && wire.Method == identity.Verb.ToUpperInvariant() &&
                        wire.Path == identity.Path && receipt is not null && wire.IdentityBodyVerified,
                        $"project identity grant, target, method, path and writer: {MemberId(method)}");
                Require(result.Error?.Code == SecretErrorCode.Denied && wire.Calls == 1 &&
                    (receipt is null || receipt.Evidence == DispatchEvidence.Rejected),
                    $"wire witness must reach the in-process rejection exactly once: {MemberId(method)}");
            }
        }
    }

    private sealed class DispatchWitness(ProjectIdentityBinding? identity) : HttpMessageHandler
    {
        internal int Calls { get; private set; }
        internal string? Method { get; private set; }
        internal string? Path { get; private set; }
        internal string? Query { get; private set; }
        internal bool IdentityBodyVerified { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            Calls++;
            Method = request.Method.Method;
            Path = request.RequestUri!.AbsolutePath;
            Query = request.RequestUri.Query;
            if (identity is not null)
            {
                await identity.RequireBody(request.Content, token);
                IdentityBodyVerified = true;
            }
            return new HttpResponseMessage(HttpStatusCode.Forbidden) { Content = new StringContent("{}") };
        }
    }

    private sealed class WitnessToken : IInfisicalTokenSource
    {
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            // Fresh synthetic material exists only in this intercepted call.
            return ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(
                new(SecretMaterial.FromText(Guid.NewGuid().ToString("N")))));
        }
    }
}

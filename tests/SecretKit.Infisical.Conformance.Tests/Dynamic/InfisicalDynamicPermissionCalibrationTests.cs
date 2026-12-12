using SecretKit.Core;
using SecretKit.Infisical.Dynamic;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

// Run this class BEFORE EffectTests. It drives public SDK methods directly,
// without DynamicPermissionEffects.Dispatch/Witness/Activate or the effect client.
public sealed class InfisicalDynamicPermissionCalibrationTests
{
    public static IEnumerable<(string Operation, string Variant, string Boundary)> Cases() =>
        InfisicalDynamicPermissionGateTests.Cases();
    [Test]
    [MethodDataSource(nameof(Cases))]
    public async Task DirectSdkCalibratesAllActionsAndOriginalBoundaries(string operation, string variant, string boundary)
    {
        await using var fixture = new InfisicalDynamicPermissionFixture();
        var action = InfisicalDynamicPermissionGateTests.Action(operation, variant);
        using var env = fixture.Environment(action);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var root = fixture.Root(operation, action, boundary);
        DynamicPermissionTrial? retained = null;
        using var capability = SecretMaterial.FromText("dynamic-capability");
        try
        {
            var trial = await DynamicPermissionTrial.OpenAsync(fixture.Source.CreateClient(), root, capability,
                t => retained = t, timeout.Token);
            await Witness(false);
            await trial.ArmAsync(timeout.Token);
            var issued = trial.Issued;
            bool create = operation.Split('.').Last().StartsWith("Create", StringComparison.Ordinal);
            ProjectRoleAction sdkAction = action switch
            {
                DynamicPermissionAction.Read => ProjectRoleAction.ReadRootCredential,
                DynamicPermissionAction.Create => ProjectRoleAction.CreateRootCredential,
                DynamicPermissionAction.Edit => ProjectRoleAction.EditRootCredential,
                DynamicPermissionAction.Delete => ProjectRoleAction.DeleteRootCredential,
                _ => ProjectRoleAction.Lease
            };
            DynamicPermissionReceipt original;
            if (operation.Contains(".ProjectTemplateOperations.", StringComparison.Ordinal))
            {
                var configuration = new ProjectTemplateConfiguration(
                    [new(name: issued.PolicySlug, slug: issued.PolicySlug, [new(ProjectRoleSubject.DynamicSecrets, sdkAction,
                        conditions: [new(RoleConditionField.Environment, ProjectTemplateStringClause.Literal("witness")),
                            new(RoleConditionField.SecretPath, ProjectTemplateStringClause.Literal("/"))])])],
                    ProjectTemplateCollection<ProjectTemplateEnvironment>.FromValues([new(name: "Witness", slug: "witness", 1)]),
                    identities: ProjectTemplateCollection<ProjectTemplateIdentity>.FromValues([new(root.Authorities.Runtime, [issued.PolicySlug])]));
                original = await Original(() => create ?
                    ProjectTemplateOperations.CreateProjectTemplate(organizationId: root.Organization, name: issued.PolicySlug, configuration: configuration) :
                    ProjectTemplateOperations.UpdateProjectTemplate(organizationId: root.Organization, issued.TemplateId, configuration: configuration));
            }
            else
            {
                ProjectRolePermission[] permissions = [new(ProjectRoleSubject.DynamicSecrets, sdkAction,
                    conditions: [new(RoleConditionField.Environment, RoleStringClause.Literal("witness")),
                        new(RoleConditionField.SecretPath, RoleStringClause.Literal("/"))])];
                if (operation.Contains(".RoleChangeOperations.", StringComparison.Ordinal))
                {
                    var change = new ProjectRoleChange(name: issued.PolicySlug, slug: issued.PolicySlug, permissions: permissions);
                    original = await Original(() => create ?
                        RoleChangeOperations.CreateProjectRole(organizationId: root.Organization, projectId: issued.Project, change) :
                        RoleChangeOperations.UpdateProjectRole(organizationId: root.Organization, projectId: issued.Project, roleId: issued.PolicyId, change));
                }
                else
                {
                    var selection = new LegacyPrivilegeSelection(organizationId: root.Organization, projectId: issued.Project, projectSlug: issued.Slug,
                        identityId: root.Authorities.Runtime, membershipId: issued.Membership);
                    var change = new ProjectPrivilegeChange(permissions, PrivilegeLifetime.Permanent(), issued.PolicySlug);
                    original = await Original(() => create ?
                        IdentityPrivilegeChangeOperations.CreateProjectPrivilege(selection, change) :
                        IdentityPrivilegeChangeOperations.UpdateProjectPrivilege(selection, issued.PolicyId, change));
                }
            }
            await trial.SettleAsync(original, timeout.Token);
            bool applied = boundary is not ("denied-authority" or "cancellation-boundary");
            await Assert.That(trial.Outcome).IsEqualTo(applied ? DynamicPermissionOutcome.Applied : DynamicPermissionOutcome.NonApplied);
            if (applied && operation.EndsWith(".CreateProjectRole", StringComparison.Ordinal))
            {
                var client = env.CreateManagementClient();
                using var request = MembershipOperations.UpdateProjectIdentityRoles(organizationId: root.Organization, projectId: issued.Project,
                    identityId: root.Authorities.Runtime, [new(issued.PolicySlug)]);
                var authority = env.CreateManagementAuthority(client, NativeIdentityRole.Setup, organizationId: root.Organization, projectId: issued.Project);
                var receipt = client.CreateReceipt(request);
                var result = await client.ExecuteAsync(request, authority, authority.IssueGrant(request.OperationId, request.Target),
                    receipt, timeout.Token);
                await Assert.That(result.IsSuccess).IsTrue();
                trial.Activated(new(receipt, result.Error?.Category, Cancelled: false, request.Target.SecondaryId ?? ""));
            }
            if (applied && operation.Contains(".ProjectTemplateOperations.", StringComparison.Ordinal))
            {
                var client = env.CreateManagementClient();
                using var request = ProjectOperations.CreateProject(organizationId: root.Organization,
                    new ProjectCreation(name: issued.CopySlug, slug: issued.CopySlug)
                    {
                        Template = issued.PolicySlug,
                        CreateDefaultEnvironments = false
                    });
                var authority = env.CreateManagementAuthority(client, NativeIdentityRole.Setup, root.Organization);
                var receipt = client.CreateReceipt(request);
                var result = await client.ExecuteAsync(request, authority, authority.IssueGrant(request.OperationId, request.Target),
                    receipt, timeout.Token);
                await Assert.That(result.IsSuccess && result.Value.Id == issued.CopyProject).IsTrue();
                trial.Activated(new(receipt, result.Error?.Category, Cancelled: false, request.Target.SecondaryId ?? ""));
            }
            await Witness(true);

            async ValueTask<DynamicPermissionReceipt> Original<T>(Func<ManagementRequest<T>> factory) where T : notnull
            {
                var client = env.CreateManagementClient();
                using var request = factory();
                var receipt = client.CreateReceipt(request);
                var role = boundary == "denied-authority" ? NativeIdentityRole.Denied : NativeIdentityRole.Administrative;
                var barrier = boundary == "cancellation-boundary" ? new ProjectTokenBarrier(env.Tokens(role)) : null;
                using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
                var authority = new ManagementAuthority(client.Authority, barrier ?? env.Tokens(role), organizationId: root.Organization,
                    request.Target.ProjectId);
                using var loss = boundary == "lost-response-no-replay" ? new ProjectResponseBoundary(env.Origin, cancellation) : null;
                using var scope = loss?.Enter();
                Task? entered = barrier?.Entered;
                var execution = client.ExecuteAsync(request, authority, authority.IssueGrant(request.OperationId, request.Target),
                    receipt, cancellation.Token).AsTask();
                SecretOutcome<T>? result = null; bool cancelled = false;
                try
                {
                    if (entered is not null) { await entered.WaitAsync(timeout.Token); cancellation.Cancel(); barrier!.Release(); }
                    try { result = await execution; }
                    catch (OperationCanceledException) when (cancellation.IsCancellationRequested && !timeout.IsCancellationRequested)
                    { cancelled = true; }
                    await Assert.That(loss is null || loss.Reached).IsTrue();
                    return new(receipt, result?.Error?.Category, cancelled, request.Target.SecondaryId ?? "");
                }
                finally
                {
                    cancellation.Cancel(); barrier?.Release();
                    try { result ??= await execution; } catch (OperationCanceledException) { }
                    if (result is { IsSuccess: true } completed && completed.Value is IDisposable owned) owned.Dispose();
                }
            }
            async Task Witness(bool after)
            {
                await trial.BeginAsync(after, timeout.Token);
                var attempts = new List<DynamicPermissionAttempt>();
                foreach (var row in trial.Rows(after))
                {
                    var role = row.Principal == root.Authorities.Runtime ? NativeIdentityRole.Runtime :
                        row.Principal == root.Authorities.Denied ? NativeIdentityRole.Denied : NativeIdentityRole.Observer;
                    bool bootstrap = row.Action is DynamicPermissionAction.Edit or DynamicPermissionAction.Delete or DynamicPermissionAction.Lease;
                    using var tokens = new DynamicPermissionTokens(setup: bootstrap ? env.Tokens(NativeIdentityRole.Setup) : null, measured: env.Tokens(role));
                    await using var clientConnection = new InfisicalConnection(env.Origin, tokens, new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = true });
                    await using var client = new InfisicalDynamicClient(clientConnection, new(projectSlug: row.Slug, environmentSlug: row.Environment, row.Path, row.Folder));
                    var target = client.Definition(row.Name);
                    InfisicalDynamicDefinition? definition = null;
                    if (bootstrap)
                    {
                        var result = await client.InspectDefinitionAsync(target, timeout.Token);
                        await Assert.That(result.IsSuccess && result.Value.Id == row.Definition).IsTrue();
                        definition = result.Value;
                    }
                    tokens.Seal();
                    SecretErrorCategory? status; InfisicalDynamicMutationReceipt? receipt = null;
                    Guid? leaseId = null; string? hash = null;
                    switch (row.Action)
                    {
                        case DynamicPermissionAction.Read:
                            status = (await client.InspectDefinitionAsync(target, timeout.Token)).Error?.Category; break;
                        case DynamicPermissionAction.Create:
                            var sql = trial.Issued.Sql;
                            using (var profile = new NativeSqlDefinitionProfile(sql.Engine, sql.Host, sql.Port, sql.Username,
                                sql.Password, sql.Database, creationStatement: sql.Creation, revocationStatement: sql.Revocation))
                            {
                                receipt = new(target, InfisicalDynamicOperation.CreateDefinition);
                                status = (await client.CreateDefinitionAsync(target, profile, defaultTtl: new(TimeSpan.FromSeconds(300)),
                                    maximumTtl: new(TimeSpan.FromSeconds(600)), receipt, cancellationToken: timeout.Token)).Error?.Category;
                            }
                            break;
                        case DynamicPermissionAction.Edit:
                            receipt = new(target, InfisicalDynamicOperation.UpdateDefinition);
                            status = (await client.UpdateDefinitionAsync(definition!, new(defaultTtl: new(TimeSpan.FromSeconds(240))),
                                receipt, timeout.Token)).Error?.Category; break;
                        case DynamicPermissionAction.Delete:
                            receipt = new(target, InfisicalDynamicOperation.DeleteDefinition);
                            status = (await client.DeleteDefinitionAsync(definition!, receipt, cancellationToken: timeout.Token)).Error?.Category; break;
                        default:
                            receipt = new(target, InfisicalDynamicOperation.Acquire);
                            var acquired = await client.AcquireDatabaseAsync(definition!, receipt, cancellationToken: timeout.Token);
                            status = acquired.Error?.Category;
                            using (var lease = acquired.IsSuccess ? acquired.Value : null)
                            {
                                if (lease is not null)
                                {
                                    using var copy = lease.CopyCredentials().Value;
                                    string username = copy.RevealUsername(), password = copy.RevealPassword();
                                    leaseId = lease.Reference.Id; hash = DynamicPermissionContract.MaterialHash(username, password);
                                    foreach (var sqlAction in Enum.GetValues<DynamicPermissionSqlAction>())
                                        await trial.MeasureAsync(leaseId.Value, row, username, password, sqlAction, after, timeout.Token);
                                }
                            }
                            break;
                    }
                    attempts.Add(new(row, TokenHash: tokens.MeasuredHash, tokens.SetupHash, status, receipt?.Evidence, leaseId, hash));
                }
                await trial.ObserveAsync(after, attempts.ToArray(), timeout.Token);
            }
        }
        finally { if (retained is not null) await retained.DisposeAsync(); }
        await fixture.DrainAsync();
        await Assert.That(fixture.Originals).IsEqualTo(boundary == "cancellation-boundary" ? 0 : 1);
        await Assert.That(fixture.Closes).IsEqualTo(1);
        await Assert.That(fixture.Remaining).IsEqualTo(0);
        await Assert.That(fixture.Registrations).IsEqualTo(0);
        await Assert.That(fixture.BorrowedPreserved).IsTrue();
        await Assert.That(fixture.Copies.All(b => b.All(v => v == 0))).IsTrue();
    }
}

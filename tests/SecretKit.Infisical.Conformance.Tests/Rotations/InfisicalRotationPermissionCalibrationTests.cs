using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

// Calibration invokes public SDK operations directly. Neither the effect client
// nor dispatch/witness/activation helpers participate. The independent provider
// and SQL journal still check every resulting state and authenticated action.
public sealed class InfisicalRotationPermissionCalibrationTests
{
    public static IEnumerable<(string Operation, string Variant, string Boundary)> Cases() =>
        InfisicalRotationPermissionGateTests.Cases();
    [Test]
    public Task DirectSdkSmoke() => DirectSdkSourceAndSqlCalibrateBeforeEffects(
        operation: "i.management.RoleChangeOperations.UpdateProjectRole", variant: "permission.SecretRotation.edit", boundary: "independent-effect");
    public static IEnumerable<(int Profile, int Action)> OtherProfiles() =>
        from profile in new[] { InfisicalRotationProfile.MysqlCredentials, InfisicalRotationProfile.MssqlCredentials }
        from action in Enum.GetValues<RotationPermissionAction>()
        select ((int)profile, (int)action);
    [Test]
    [MethodDataSource(nameof(OtherProfiles))]
    public Task OtherSqlSdkSourceAndBackendCalibrateBeforeEffects(int profile, int action) =>
        CalibrateAsync(operation: "i.management.RoleChangeOperations.UpdateProjectRole",
            variant: RotationPermissionContract.Variant((RotationPermissionAction)action), boundary: "independent-effect",
            (InfisicalRotationProfile)profile);
    [Test]
    [MethodDataSource(nameof(Cases))]
    public async Task DirectSdkSourceAndSqlCalibrateBeforeEffects(string operation, string variant, string boundary)
        => await CalibrateAsync(operation, variant, boundary, InfisicalRotationProfile.PostgresCredentials);
    private static async Task CalibrateAsync(string operation, string variant, string boundary, InfisicalRotationProfile profile)
    {
        await using var fixture = new InfisicalRotationPermissionFixture(profile: profile);
        var action = InfisicalRotationPermissionGateTests.Action(variant);
        using var env = fixture.Environment(action);
        var root = fixture.Root(operation, action, boundary);
        RotationPermissionTrial? retained = null;
        using var capability = SecretMaterial.FromText("rotation-capability");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        try
        {
            var trial = await RotationPermissionTrial.OpenAsync(fixture.Source.CreateClient(), root, capability,
                t => retained = t, timeout.Token);
            await Witness(false);
            await trial.ArmAsync(timeout.Token);
            var original = await RotationPermissionDirectOriginal.DispatchAsync(env, root, trial.Issued, timeout.Token);
            await trial.SettleAsync(original, timeout.Token);
            await Assert.That(trial.Outcome).IsEqualTo(boundary is "denied-authority" or "cancellation-boundary" ?
                RotationPermissionOutcome.NonApplied : RotationPermissionOutcome.Applied);
            await RotationPermissionDirectOriginal.ActivateAsync(env, root, trial, timeout.Token);
            await Witness(true);
            async Task Witness(bool after)
            {
                await trial.BeginAsync(after, timeout.Token);
                var attempts = new List<RotationPermissionAttempt>();
                foreach (var row in trial.Rows(after))
                    attempts.Add(await RotationPermissionDirectClient.ExecuteAsync(env, root, row, timeout.Token, fixture.Runtime));
                await trial.ObserveAsync(after, attempts.ToArray(), timeout.Token);
            }
        }
        finally { if (retained is not null) await retained.DisposeAsync(); }
        await Assert.That(fixture.Originals).IsEqualTo(boundary == "cancellation-boundary" ? 0 : 1);
        await InfisicalRotationPermissionEffectTests.CleanAsync(fixture);
    }
}

internal static class RotationPermissionDirectClient
{
    internal static NativeIdentityRole Role(RotationPermissionRoot root, string principal) =>
        principal == root.Authorities.Setup ? NativeIdentityRole.Setup :
        principal == root.Authorities.Runtime ? NativeIdentityRole.Runtime :
        principal == root.Authorities.Denied ? NativeIdentityRole.Denied :
        principal == root.Authorities.Administrative ? NativeIdentityRole.Administrative :
        principal == root.Authorities.Observer ? NativeIdentityRole.Observer :
        throw new NativeCaseFailureException("missing-input");
    internal static RotationPermissionConfiguration Value(SqlSecretRotationSummary s, InfisicalRotationProfile profile)
    {
        var p = s.Parameters; var r = p.PasswordRequirements;
        RotationPermissionContract.Require(r is not null && p.RotationStatement is not null, "effect-mismatch");
        return new(s.Id, Project: s.ProjectId, s.Environment, Path: s.SecretPath, Connection: s.ConnectionId, s.Name, p.Username1, p.Username2,
            UsernameKey: s.SecretsMapping.Username, PasswordKey: s.SecretsMapping.Password, Interval: s.RotationInterval, s.RotateAtUtc.Hours,
            s.RotateAtUtc.Minutes, Enabled: s.IsAutoRotationEnabled == true, HasDescription: s.Description.IsPresent,
            s.Description is { IsPresent: true, IsNull: false } description ? description.Value : null, r!.Length,
            r.Digits, r.Lowercase, r.Symbols, r.Uppercase, AllowedSymbols: r.AllowedSymbols ?? "",
            StatementHash: RotationPermissionContract.Hash(p.RotationStatement!.Reveal()), s.EnvironmentId, s.FolderId,
            profile);
    }
    internal static async ValueTask<RotationPermissionAttempt> ExecuteAsync(NativeEnvironment env,
        RotationPermissionRoot root, RotationPermissionRow row, CancellationToken token,
        RotationPermissionRuntime? runtime = null)
    {
        var tokens = new RotationPermissionTokens(env.Tokens(Role(root, row.Principal)));
        if (row.Action == RotationPermissionAction.RotateSecrets)
        {
            // Explicit native transport prerequisite, not a secret read or a
            // fabricated management trigger. Runtime receipts remain native.
            RotationPermissionContract.Require(runtime is not null &&
                (root.Kind == RotationPermissionSourceKind.ControlledFixture || runtime.Origin == env.Origin), "missing-prerequisite");
            await using var client = new InfisicalConnection(runtime!.Origin, tokens,
                new() { Transport = InfisicalTransportOptions.HostControlled(runtime.Transport) });
            var target = new SecretReference(client.Authority, row.Address);
            var authority = new InfisicalNativeAuthority(client.Authority, tokens, row.Project);
            await using var native = new InfisicalRotationClient(client, authority);
            var receipt = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
            var result = await native.RotateSecretsAsync(target, receipt, cancellationToken: token);
            return new(row, tokens.Hash, result.Error?.Category, null, receipt.Dispatch, [], Complete: true, []);
        }
        if (row.SqlProfile == InfisicalRotationProfile.MysqlCredentials)
            return await MySqlAsync(env, root, row, tokens, token);
        if (row.SqlProfile == InfisicalRotationProfile.MssqlCredentials)
            return await MsSqlAsync(env, root, row, tokens, token);
        var management = env.CreateManagementClient();
        using var statement = SecretMaterial.FromText(RotationPermissionContract.Statement);
        using var parameters = new SqlRotationParameters(row.Username1, row.Username2,
            new(length: 24, digits: 2, lowercase: 2, symbols: 2, uppercase: 2, "!@"), statement);
        var initial = RotationPermissionContract.Initial(row);
        var edited = RotationPermissionContract.Edited(initial);
        using var editedStatement = SecretMaterial.FromText(RotationPermissionContract.Statement + " -- changed");
        using var editedParameters = new SqlRotationParameters(row.Username1, row.Username2,
            new(length: 32, digits: 3, lowercase: 3, symbols: 3, uppercase: 3, "!@#"), editedStatement);
        RotationPermissionAttempt Result(SecretErrorCategory? status, ManagementReceipt? receipt,
            RotationPermissionConfiguration[] values, bool complete = true, string[]? hashes = null) =>
            new(row, tokens.Hash, status,
                row.Action is RotationPermissionAction.Read or RotationPermissionAction.ReadGeneratedCredentials ? null : receipt?.Evidence,
                null, values, complete, hashes ?? []);
        async ValueTask<(SecretOutcome<T> Outcome, ManagementReceipt? Receipt)> Send<T>(ManagementRequest<T> request) where T : notnull
        {
            var authority = new ManagementAuthority(management.Authority, tokens, organizationId: root.Organization, projectId: row.Project);
            var receipt = request.IsMutation ? management.CreateReceipt(request) : null;
            return (await management.ExecuteAsync(request, authority,
                authority.IssueGrant(request.OperationId, request.Target), receipt, token), receipt);
        }
        if (row.List)
        {
            using var request = PostgresSecretRotationOperations.List(organizationId: root.Organization, projectId: row.Project);
            var (outcome, receipt) = await Send(request);
            if (!outcome.IsSuccess) return Result(outcome.Error?.Category, receipt, []);
            using var value = outcome.Value;
            return Result(outcome.Error?.Category, receipt, value.Items.Select(item => Value(item, InfisicalRotationProfile.PostgresCredentials)).ToArray(), value.IsComplete);
        }
        if (row.Action == RotationPermissionAction.ReadGeneratedCredentials)
        {
            using var request = PostgresSecretRotationOperations.GetGeneratedCredentials(root.Organization, row.Address);
            var (outcome, receipt) = await Send(request);
            if (!outcome.IsSuccess) return Result(outcome.Error?.Category, receipt, []);
            using var value = outcome.Value;
            RotationPermissionContract.Require(value.RotationId == row.Id.ToString() && value.Items.Count == 2 &&
                value.ActiveIndex is 0 or 1, "effect-mismatch");
            return Result(outcome.Error?.Category, receipt, [], hashes: value.Items.Select(x =>
                RotationPermissionContract.MaterialHash(username: x.Username.Reveal(), password: x.Password.Reveal())).ToArray());
        }
        using var operation = row.Action switch
        {
            RotationPermissionAction.Read => PostgresSecretRotationOperations.Get(root.Organization, row.Address),
            RotationPermissionAction.Create => PostgresSecretRotationOperations.Create(root.Organization,
                new(row.Name, projectId: row.Project, row.Environment, secretPath: row.Path, connectionId: row.Connection, initial.Interval, parameters,
                    new(username: row.UsernameKey, password: row.PasswordKey), new(initial.Hours, initial.Minutes), new(initial.Description), isAutoRotationEnabled: false)),
            RotationPermissionAction.Edit => PostgresSecretRotationOperations.Update(root.Organization, row.Address,
                new(name: edited.Name, description: new(edited.Description), isAutoRotationEnabled: edited.Enabled,
                    rotationInterval: edited.Interval, parameters: editedParameters,
                    secretsMapping: new(username: edited.UsernameKey, password: edited.PasswordKey), rotateAtUtc: new(edited.Hours, edited.Minutes))),
            RotationPermissionAction.Delete => PostgresSecretRotationOperations.Delete(root.Organization, row.Address,
                new SqlRotationDeletion { DeleteSecrets = true, RevokeGeneratedCredentials = true }),
            _ => throw new NativeCaseFailureException("contract-mismatch")
        };
        var (selected, original) = await Send(operation);
        if (!selected.IsSuccess) return Result(selected.Error?.Category, original, []);
        using var summary = selected.Value;
        return Result(selected.Error?.Category, original, [Value(summary, InfisicalRotationProfile.PostgresCredentials)]);
    }
    private static async ValueTask<RotationPermissionAttempt> MySqlAsync(NativeEnvironment env,
        RotationPermissionRoot root, RotationPermissionRow row, RotationPermissionTokens tokens, CancellationToken token)
    {
        var client = env.CreateManagementClient();
        var authority = new ManagementAuthority(client.Authority, tokens, organizationId: root.Organization, projectId: row.Project);
        using var statement = SecretMaterial.FromText("ALTER USER '{{username}}'@'%' IDENTIFIED BY '{{password}}';");
        using var editedStatement = SecretMaterial.FromText("ALTER USER '{{username}}'@'%' IDENTIFIED BY '{{password}}'; -- changed");
        using var parameters = new SqlRotationParameters(row.Username1, row.Username2, new(length: 24, digits: 2, lowercase: 2, symbols: 2, uppercase: 2, "!@"), statement);
        using var editedParameters = new SqlRotationParameters(row.Username1, row.Username2, new(length: 32, digits: 3, lowercase: 3, symbols: 3, uppercase: 3, "!@#"), editedStatement);
        var initial = RotationPermissionContract.Initial(row); var edited = RotationPermissionContract.Edited(initial);
        async ValueTask<(SecretOutcome<T>, ManagementReceipt?)> Send<T>(ManagementRequest<T> request) where T : notnull
        {
            var receipt = request.IsMutation ? client.CreateReceipt(request) : null;
            return (await client.ExecuteAsync(request, authority,
                authority.IssueGrant(request.OperationId, request.Target), receipt, token), receipt);
        }
        RotationPermissionAttempt Result(SecretErrorCategory? status, ManagementReceipt? receipt,
            RotationPermissionConfiguration[] values, bool complete = true, string[]? material = null) =>
            new(row, tokens.Hash, status, receipt?.Evidence, null, values, complete, material ?? []);
        if (row.List)
        {
            using var request = MySqlSecretRotationOperations.List(organizationId: root.Organization, projectId: row.Project);
            var (result, receipt) = await Send(request);
            if (!result.IsSuccess) return Result(result.Error?.Category, receipt, []);
            using var list = result.Value;
            return Result(result.Error?.Category, receipt, list.Items.Select(item => Value(item, InfisicalRotationProfile.MysqlCredentials)).ToArray(), list.IsComplete);
        }
        if (row.Action == RotationPermissionAction.ReadGeneratedCredentials)
        {
            using var request = MySqlSecretRotationOperations.GetGeneratedCredentials(root.Organization, row.Address);
            var (result, receipt) = await Send(request);
            if (!result.IsSuccess) return Result(result.Error?.Category, receipt, []);
            using var credentials = result.Value;
            RotationPermissionContract.Require(credentials.RotationId == row.Id.ToString() &&
                credentials.Items.Count == 2 && credentials.ActiveIndex is 0 or 1, "effect-mismatch");
            return Result(result.Error?.Category, receipt, [], material: credentials.Items.Select(p =>
                RotationPermissionContract.MaterialHash(username: p.Username.Reveal(), password: p.Password.Reveal())).ToArray());
        }
        using var operation = row.Action switch
        {
            RotationPermissionAction.Read => MySqlSecretRotationOperations.Get(root.Organization, row.Address),
            RotationPermissionAction.Create => MySqlSecretRotationOperations.Create(root.Organization,
                new(row.Name, projectId: row.Project, row.Environment, secretPath: row.Path, connectionId: row.Connection, initial.Interval, parameters,
                    new(username: row.UsernameKey, password: row.PasswordKey), new(initial.Hours, initial.Minutes), new(initial.Description), isAutoRotationEnabled: false)),
            RotationPermissionAction.Edit => MySqlSecretRotationOperations.Update(root.Organization, row.Address,
                new(name: edited.Name, description: new(edited.Description), isAutoRotationEnabled: edited.Enabled,
                    rotationInterval: edited.Interval, parameters: editedParameters,
                    secretsMapping: new(username: edited.UsernameKey, password: edited.PasswordKey), rotateAtUtc: new(edited.Hours, edited.Minutes))),
            RotationPermissionAction.Delete => MySqlSecretRotationOperations.Delete(root.Organization, row.Address,
                new SqlRotationDeletion { DeleteSecrets = true, RevokeGeneratedCredentials = true }),
            _ => throw new NativeCaseFailureException("contract-mismatch")
        };
        var (selected, original) = await Send(operation);
        if (!selected.IsSuccess) return Result(selected.Error?.Category, original, []);
        using var summary = selected.Value;
        return Result(selected.Error?.Category, original, [Value(summary, InfisicalRotationProfile.MysqlCredentials)]);
    }
    private static async ValueTask<RotationPermissionAttempt> MsSqlAsync(NativeEnvironment env,
        RotationPermissionRoot root, RotationPermissionRow row, RotationPermissionTokens tokens, CancellationToken token)
    {
        var client = env.CreateManagementClient();
        var authority = new ManagementAuthority(client.Authority, tokens, organizationId: root.Organization, projectId: row.Project);
        using var statement = SecretMaterial.FromText("ALTER LOGIN [{{username}}] WITH PASSWORD = '{{password}}';");
        using var editedStatement = SecretMaterial.FromText("ALTER LOGIN [{{username}}] WITH PASSWORD = '{{password}}'; -- changed");
        using var parameters = new SqlRotationParameters(row.Username1, row.Username2, new(length: 24, digits: 2, lowercase: 2, symbols: 2, uppercase: 2, "!@"), statement);
        using var editedParameters = new SqlRotationParameters(row.Username1, row.Username2, new(length: 32, digits: 3, lowercase: 3, symbols: 3, uppercase: 3, "!@#"), editedStatement);
        var initial = RotationPermissionContract.Initial(row); var edited = RotationPermissionContract.Edited(initial);
        async ValueTask<(SecretOutcome<T>, ManagementReceipt?)> Send<T>(ManagementRequest<T> request) where T : notnull
        {
            var receipt = request.IsMutation ? client.CreateReceipt(request) : null;
            return (await client.ExecuteAsync(request, authority,
                authority.IssueGrant(request.OperationId, request.Target), receipt, token), receipt);
        }
        RotationPermissionAttempt Result(SecretErrorCategory? status, ManagementReceipt? receipt,
            RotationPermissionConfiguration[] values, bool complete = true, string[]? material = null) =>
            new(row, tokens.Hash, status, receipt?.Evidence, null, values, complete, material ?? []);
        if (row.List)
        {
            using var request = MsSqlSecretRotationOperations.List(organizationId: root.Organization, projectId: row.Project);
            var (result, receipt) = await Send(request);
            if (!result.IsSuccess) return Result(result.Error?.Category, receipt, []);
            using var list = result.Value;
            return Result(result.Error?.Category, receipt, list.Items.Select(item => Value(item, InfisicalRotationProfile.MssqlCredentials)).ToArray(), list.IsComplete);
        }
        if (row.Action == RotationPermissionAction.ReadGeneratedCredentials)
        {
            using var request = MsSqlSecretRotationOperations.GetGeneratedCredentials(root.Organization, row.Address);
            var (result, receipt) = await Send(request);
            if (!result.IsSuccess) return Result(result.Error?.Category, receipt, []);
            using var credentials = result.Value;
            RotationPermissionContract.Require(credentials.RotationId == row.Id.ToString() &&
                credentials.Items.Count == 2 && credentials.ActiveIndex is 0 or 1, "effect-mismatch");
            return Result(result.Error?.Category, receipt, [], material: credentials.Items.Select(p =>
                RotationPermissionContract.MaterialHash(username: p.Username.Reveal(), password: p.Password.Reveal())).ToArray());
        }
        using var operation = row.Action switch
        {
            RotationPermissionAction.Read => MsSqlSecretRotationOperations.Get(root.Organization, row.Address),
            RotationPermissionAction.Create => MsSqlSecretRotationOperations.Create(root.Organization,
                new(row.Name, projectId: row.Project, row.Environment, secretPath: row.Path, connectionId: row.Connection, initial.Interval, parameters,
                    new(username: row.UsernameKey, password: row.PasswordKey), new(initial.Hours, initial.Minutes), new(initial.Description), isAutoRotationEnabled: false)),
            RotationPermissionAction.Edit => MsSqlSecretRotationOperations.Update(root.Organization, row.Address,
                new(name: edited.Name, description: new(edited.Description), isAutoRotationEnabled: edited.Enabled,
                    rotationInterval: edited.Interval, parameters: editedParameters,
                    secretsMapping: new(username: edited.UsernameKey, password: edited.PasswordKey), rotateAtUtc: new(edited.Hours, edited.Minutes))),
            RotationPermissionAction.Delete => MsSqlSecretRotationOperations.Delete(root.Organization, row.Address,
                new SqlRotationDeletion { DeleteSecrets = true, RevokeGeneratedCredentials = true }),
            _ => throw new NativeCaseFailureException("contract-mismatch")
        };
        var (selected, original) = await Send(operation);
        if (!selected.IsSuccess) return Result(selected.Error?.Category, original, []);
        using var summary = selected.Value;
        return Result(selected.Error?.Category, original, [Value(summary, InfisicalRotationProfile.MssqlCredentials)]);
    }
}

internal static class RotationPermissionDirectOriginal
{
    internal static async ValueTask<RotationPermissionReceipt> DispatchAsync(NativeEnvironment env,
        RotationPermissionRoot root, RotationPermissionIssued issued, CancellationToken token)
    {
        bool create = RotationPermissionContract.Create(root.Operation);
        var action = RotationPermissionContract.Sdk(root.Action);
        if (RotationPermissionContract.Template(root.Operation))
        {
            var configuration = new ProjectTemplateConfiguration(
                [new(name: issued.PolicySlug, slug: issued.PolicySlug, [new(ProjectRoleSubject.SecretRotation, action, conditions: RotationPermissionContract.Conditions(issued.Connection)
                    .Select(c => new ProjectTemplateCondition(c.Field, ProjectTemplateStringClause.Literal(c.Field == RoleConditionField.Environment ? "witness" : c.Field == RoleConditionField.SecretPath ? "/owned" : issued.Connection))).ToArray())])],
                ProjectTemplateCollection<ProjectTemplateEnvironment>.FromValues([new(name: "Witness", slug: "witness", 1)]),
                identities: ProjectTemplateCollection<ProjectTemplateIdentity>.FromValues(
                    [new(root.Authorities.Runtime, [issued.PolicySlug])]));
            return await SendAsync(env, root, () => create ?
                ProjectTemplateOperations.CreateProjectTemplate(organizationId: root.Organization, name: issued.PolicySlug, configuration: configuration) :
                ProjectTemplateOperations.UpdateProjectTemplate(organizationId: root.Organization, issued.TemplateId, configuration: configuration), token);
        }
        ProjectRolePermission[] permissions = [new(ProjectRoleSubject.SecretRotation, action, conditions: RotationPermissionContract.Conditions(issued.Connection))];
        if (root.Operation.Contains(".RoleChangeOperations.", StringComparison.Ordinal))
        {
            var change = new ProjectRoleChange(name: issued.PolicySlug, slug: issued.PolicySlug, permissions: permissions);
            return await SendAsync(env, root, () => create ?
                RoleChangeOperations.CreateProjectRole(organizationId: root.Organization, projectId: issued.Project, change) :
                RoleChangeOperations.UpdateProjectRole(organizationId: root.Organization, projectId: issued.Project, roleId: issued.PolicyId, change), token);
        }
        var selection = new LegacyPrivilegeSelection(organizationId: root.Organization, projectId: issued.Project, projectSlug: issued.Slug,
            identityId: root.Authorities.Runtime, membershipId: issued.Membership);
        var privilege = new ProjectPrivilegeChange(permissions, PrivilegeLifetime.Permanent(), issued.PolicySlug);
        return await SendAsync(env, root, () => create ?
            IdentityPrivilegeChangeOperations.CreateProjectPrivilege(selection, privilege) :
            IdentityPrivilegeChangeOperations.UpdateProjectPrivilege(selection, issued.PolicyId, privilege), token);
    }
    internal static async ValueTask<RotationPermissionReceipt> SendAsync<T>(NativeEnvironment env,
        RotationPermissionRoot root, Func<ManagementRequest<T>> factory, CancellationToken token) where T : notnull
    {
        var client = env.CreateManagementClient();
        using var request = factory();
        var original = client.CreateReceipt(request);
        var role = root.Boundary == "denied-authority" ? NativeIdentityRole.Denied : NativeIdentityRole.Administrative;
        var selectedTokens = new RotationPermissionTokens(env.Tokens(role));
        var barrier = root.Boundary == "cancellation-boundary" ? new ProjectTokenBarrier(selectedTokens) : null;
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
        var authority = new ManagementAuthority(client.Authority, barrier ?? (IInfisicalTokenSource)selectedTokens, organizationId: root.Organization,
            request.Target.ProjectId);
        using var loss = root.Boundary == "lost-response-no-replay" ? new ProjectResponseBoundary(env.Origin, cancellation) : null;
        using var scope = loss?.Enter();
        Task? entered = barrier?.Entered; // subscribe before the sole mutation
        var execution = client.ExecuteAsync(request, authority, authority.IssueGrant(request.OperationId, request.Target),
            original, cancellation.Token).AsTask();
        SecretOutcome<T>? outcome = null; bool cancelled = false;
        try
        {
            if (entered is not null) { await entered.WaitAsync(token); cancellation.Cancel(); barrier!.Release(); }
            try { outcome = await execution; }
            catch (OperationCanceledException) when (cancellation.IsCancellationRequested && !token.IsCancellationRequested)
            { cancelled = true; }
            RotationPermissionContract.Require(loss is null || loss.Reached, "effect-mismatch");
            return new(original, outcome?.Error?.Category, cancelled, IntentHash: request.Target.SecondaryId ?? "", TokenHash: selectedTokens.Hash);
        }
        finally
        {
            cancellation.Cancel(); barrier?.Release();
            try { outcome ??= await execution; } catch (OperationCanceledException) { }
            if (outcome is { IsSuccess: true } result && result.Value is IDisposable owned) owned.Dispose();
        }
    }
    internal static async ValueTask ActivateAsync(NativeEnvironment env, RotationPermissionRoot root,
        RotationPermissionTrial trial, CancellationToken token)
    {
        if (trial.Outcome != RotationPermissionOutcome.Applied) return;
        var issued = trial.Issued; var client = env.CreateManagementClient();
        if (root.Operation.EndsWith(".CreateProjectRole", StringComparison.Ordinal))
        {
            using var request = MembershipOperations.UpdateProjectIdentityRoles(organizationId: root.Organization, projectId: issued.Project,
                identityId: root.Authorities.Runtime, [new(issued.PolicySlug)]);
            var authority = env.CreateManagementAuthority(client, NativeIdentityRole.Setup, organizationId: root.Organization, projectId: issued.Project);
            var receipt = client.CreateReceipt(request);
            var result = await client.ExecuteAsync(request, authority, authority.IssueGrant(request.OperationId, request.Target),
                receipt, token);
            RotationPermissionContract.Require(result.IsSuccess && receipt.Evidence == DispatchEvidence.Applied, "effect-mismatch");
            trial.Activated(new(receipt, result.Error?.Category, Cancelled: false, request.Target.SecondaryId ?? ""));
        }
        else if (RotationPermissionContract.Template(root.Operation))
        {
            using var request = ProjectOperations.CreateProject(organizationId: root.Organization,
                new ProjectCreation(name: issued.CopySlug, slug: issued.CopySlug)
                {
                    Template = issued.PolicySlug,
                    CreateDefaultEnvironments = false
                });
            var authority = env.CreateManagementAuthority(client, NativeIdentityRole.Setup, root.Organization);
            var receipt = client.CreateReceipt(request);
            var result = await client.ExecuteAsync(request, authority, authority.IssueGrant(request.OperationId, request.Target), receipt, token);
            RotationPermissionContract.Require(result.IsSuccess && result.Value.Id == issued.CopyProject &&
                receipt.Evidence == DispatchEvidence.Applied, "effect-mismatch");
            trial.Activated(new(receipt, result.Error?.Category, Cancelled: false, request.Target.SecondaryId ?? ""));
        }
    }
}

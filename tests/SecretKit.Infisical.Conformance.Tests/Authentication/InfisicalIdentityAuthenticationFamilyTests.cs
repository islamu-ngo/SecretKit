using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalIdentityAuthenticationFamilyTests
{
    [Test]
    [Arguments("baseline", "missing-prerequisite", 1, 0)]
    [Arguments("selected", "contract-mismatch", 1, 1)]
    [Arguments("observer", "effect-mismatch", 2, 1)]
    [Arguments("reordered", "observed", 2, 1)]
    public async Task OriginalOrganizationUserListRequiresUniqueMembershipIds(string fault, string reason,
        int observerReads, int selectedReads)
    {
        await using var backend = new Backend("user-list-" + fault);
        using var environment = Environment(backend.Origin, Scope());
        var result = await RunAsync(environment, Definition(
            operation: "OrganizationMembershipOperations.ListOrganizationMemberships", variant: "collection.bounded", caseName: "independent-effect"));

        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.EffectObserved).IsEqualTo(reason == "observed");
        await Assert.That(result.CleanupIncomplete).IsFalse();
        await Assert.That(backend.UserListObserverReads).IsEqualTo(observerReads);
        await Assert.That(backend.UserListSelectedReads).IsEqualTo(selectedReads);
        await Assert.That(backend.RequestCount).IsEqualTo(observerReads + selectedReads);
    }

    [Test]
    [Arguments("orderBy.Name", "membership-good", "observed")]
    [Arguments("orderBy.Role", "membership-good", "observed")]
    [Arguments("order.Ascending", "membership-good", "observed")]
    [Arguments("order.Descending", "membership-good", "observed")]
    [Arguments("search.omitted", "membership-good", "observed")]
    [Arguments("search.value", "membership-good", "observed")]
    [Arguments("orderBy.Role", "membership-selected-column", "contract-mismatch")]
    [Arguments("orderBy.Role", "membership-observer-column", "effect-mismatch")]
    [Arguments("order.Descending", "membership-selected-direction", "contract-mismatch")]
    [Arguments("order.Descending", "membership-observer-direction", "effect-mismatch")]
    [Arguments("orderBy.Role", "membership-uncertain-peer", "missing-prerequisite")]
    [Arguments("orderBy.Role", "membership-exact-role-disagreement", "missing-prerequisite")]
    [Arguments("orderBy.Role", "membership-no-comparator", "observer-unavailable")]
    public async Task OriginalOrganizationIdentityMembershipRequiresOwnedOrder(string variant, string mode, string reason)
    {
        await using var backend = new Backend(mode);
        using var environment = Environment(backend.Origin, Scope());
        bool controlled = mode != "membership-no-comparator";
        var result = await RunAsync(environment, Definition(
            operation: "OrganizationIdentityMembershipOperations.ListOrganizationIdentityMemberships", variant, caseName: "independent-effect"),
            controlledMembershipOrdering: controlled);

        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.EffectObserved).IsEqualTo(reason == "observed");
        bool uncertain = mode == "membership-uncertain-peer";
        bool disagreed = mode == "membership-exact-role-disagreement";
        await Assert.That(result.CleanupIncomplete).IsEqualTo(uncertain);
        await Assert.That(backend.IdentityCount).IsEqualTo(uncertain ? 2 : 1);
        await Assert.That(backend.ForeignMembershipIdentityPresent).IsTrue();
        await Assert.That(backend.UncertainMembershipIdentityMutations).IsEqualTo(0);
        if (!controlled) await Assert.That(backend.RequestCount).IsEqualTo(0);
        if (disagreed)
        {
            await Assert.That(backend.ExactMembershipRoleDisagreements).IsGreaterThan(0);
            await Assert.That(backend.DeletedMembershipIdentities.Count).IsEqualTo(2);
            await Assert.That(backend.ForeignMembershipIdentityMutations).IsEqualTo(0);
        }
        await Assert.That(backend.SelectedMembershipReads).IsEqualTo(uncertain || disagreed || !controlled ? 0 : 1);
        await Assert.That(backend.ObserverMembershipReads).IsEqualTo(
            uncertain || disagreed || !controlled || reason == "contract-mismatch" ? 0 : 1);
    }

    [Test]
    [Arguments("good", 1, 1, 1, 2, 0, 0, "observed", true)]
    [Arguments("canary-create-lost", 0, 0, 0, 0, 1, 1, "missing-prerequisite", false)]
    [Arguments("canary-create-lost-empty", 0, 0, 0, 0, 1, 0, "missing-prerequisite", false)]
    [Arguments("canary-create-rejected", 0, 0, 0, 1, 0, 0, "missing-prerequisite", true)]
    [Arguments("canary-exact-disagreement", 0, 0, 0, 0, 1, 1, "missing-prerequisite", false)]
    [Arguments("canary-policy-extra", 0, 0, 1, 1, 0, 0, "missing-prerequisite", true)]
    [Arguments("canary-policy-exact-inverted", 0, 0, 1, 1, 0, 0, "missing-prerequisite", true)]
    [Arguments("canary-policy-slug-omitted", 0, 0, 1, 1, 0, 0, "missing-prerequisite", true)]
    [Arguments("canary-policy-wrong-subject", 0, 0, 1, 1, 0, 0, "missing-prerequisite", true)]
    [Arguments("canary-policy-wrong-action", 0, 0, 1, 1, 0, 0, "missing-prerequisite", true)]
    [Arguments("canary-policy-conditioned", 0, 0, 1, 1, 0, 0, "missing-prerequisite", true)]
    [Arguments("canary-delete-still-exact", 1, 1, 1, 1, 1, 1, "cleanup-incomplete", false)]
    [Arguments("canary-delete-still-listed", 1, 1, 1, 1, 1, 1, "cleanup-incomplete", false)]
    public async Task OriginalAuthenticationCanaryRequiresOwnedProjectRole(string mode, int selectedReads, int assignments, int roleDeletes,
        int projectDeletes, int projects, int roles, string reason, bool cleanupCredit)
    {
        await using var backend = new Backend(mode);
        using NativeEnvironment environment = Environment(backend.Origin, Scope(issuers: true));
        var result = await RunAsync(environment, Definition(operation: "CloudIdentityAuthenticationOperations.GetAwsAuth",
            variant: "selector.exact", caseName: "independent-effect"));

        await Assert.That(backend.CanaryRoleCreateAttempts).IsEqualTo(1);
        await Assert.That(backend.SelectedAwsConfigurationReads).IsEqualTo(selectedReads);
        await Assert.That(backend.CanaryAssignmentAttempts).IsEqualTo(assignments);
        await Assert.That(backend.CanaryRoleDeleteAttempts).IsEqualTo(roleDeletes);
        await Assert.That(backend.ProjectDeleteAttempts).IsEqualTo(projectDeletes);
        await Assert.That(backend.ProjectCount).IsEqualTo(projects);
        await Assert.That(backend.ProjectRoleCount).IsEqualTo(roles);
        await Assert.That(backend.IdentityCount).IsEqualTo(0);
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.EffectObserved).IsEqualTo(assignments != 0);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(!cleanupCredit);
        await Assert.That(environment.PrerequisiteResults([
            new(Provider: "Infisical", Scope: "local", Prerequisite: "approved-sandbox-cleanup")]).Single().Confirmed).IsEqualTo(cleanupCredit);
        if (mode == "canary-delete-still-exact")
            await Assert.That(backend.CanaryExactReadsAfterDelete).IsEqualTo(1);
        if (mode == "canary-delete-still-listed")
        {
            await Assert.That(backend.CanaryCleanupWitnesses.SequenceEqual(["slug-concealed", "id-concealed", "inventory-present"])).IsTrue();
            await Assert.That(backend.AllowedProjectDeleteAttempts).IsEqualTo(0);
            await Assert.That(backend.DeniedProjectDeleteAttempts).IsEqualTo(1);
            await Assert.That(backend.AllowedProjectPresent).IsTrue();
            await Assert.That(backend.DeniedProjectPresent).IsFalse();
        }
    }

    [Test]
    public async Task RoleCleanupRejectsAReplacementIdUnderTheOwnedSlug()
    {
        await using var backend = new Backend("substituted-role");
        using NativeEnvironment environment = Environment(backend.Origin, Scope(issuers: true));
        var result = await RunAsync(environment, Definition(operation: "CloudIdentityAuthenticationOperations.GetAwsAuth", variant: "selector.exact", caseName: "independent-effect"));
        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete").Because(result.ReasonCode);
        await Assert.That(backend.ForeignRolePresent).IsTrue();
    }

    [Test]
    [Arguments("issue-ttl")]
    [Arguments("issue-max")]
    [Arguments("issue-limit")]
    [Arguments("issue-lifetime")]
    public async Task ConfigurationCannotHideIncorrectIssuedTokenPolicy(string mode)
    {
        await using var backend = new Backend(mode);
        using NativeEnvironment environment = Environment(backend.Origin, Scope(issuers: true));
        var result = await RunAsync(environment, Definition(operation: "CloudIdentityAuthenticationOperations.UpdateAwsAuth",
            variant: "WorkloadAuthTokenPolicy.accessTokenTTL.value", caseName: "independent-effect"));
        await Assert.That(result.ReasonCode).IsEqualTo("effect-mismatch").Because(result.ReasonCode);
        await Assert.That(backend.IdentityCount + backend.ProjectCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("denied-revocation")]
    [Arguments("denied-replacement")]
    [Arguments("allowed-revocation")]
    public async Task ProofExchangesPreservePreexistingTokenState(string mode)
    {
        await using var backend = new Backend(mode);
        using NativeEnvironment environment = Environment(backend.Origin, Scope(issuers: true));
        var result = await RunAsync(environment, Definition(operation: "CloudIdentityAuthenticationOperations.GetAwsAuth", variant: "selector.exact", caseName: "independent-effect"));
        await Assert.That(result.ReasonCode).IsEqualTo(mode == "allowed-revocation" ?
            "effect-mismatch" : "missing-prerequisite").Because(result.ReasonCode);
        await Assert.That(backend.ExistingTokenStateWasChanged).IsTrue();
        await Assert.That(backend.IdentityCount + backend.ProjectCount).IsEqualTo(0);
    }

    private const string Org = "00000000-0000-0000-0000-000000000001";
    private const string Admin = "00000000-0000-0000-0000-000000000002";
    private const string Observer = "00000000-0000-0000-0000-000000000003";
    private const string Runtime = "00000000-0000-0000-0000-000000000004";
    private const string Date = "2026-10-12T00:00:00.000Z";

    [Test]
    public async Task SetupIdentityPublicFactoriesRoundTrip()
    {
        await using var backend = new Backend("good");
        using NativeEnvironment environment = Environment(backend.Origin, Scope());
        ManagementClient client = environment.CreateManagementClient();
        using var request = IdentityOperations.CreateOrganizationIdentity(organizationId: Org, name: "sk-auth-" + Guid.NewGuid().ToString("N"), role: "member");
        ManagementAuthority authority = environment.CreateManagementAuthority(client, NativeIdentityRole.Setup, Org);
        SecretOutcome<IdentitySummary> result = await client.ExecuteAsync(request, authority,
            authority.IssueGrant(request.OperationId, request.Target), client.CreateReceipt(request));
        await Assert.That(result.IsSuccess).IsTrue();
        using var remove = IdentityOperations.DeleteOrganizationIdentity(organizationId: Org, identityId: result.Value.Id);
        SecretOutcome<IdentitySummary> deleted = await client.ExecuteAsync(remove, authority,
            authority.IssueGrant(remove.OperationId, remove.Target), client.CreateReceipt(remove));
        await Assert.That(deleted.IsSuccess).IsTrue();
        ManagementClient observer = environment.CreateManagementClient();
        ManagementAuthority observerAuthority = environment.CreateManagementAuthority(observer, NativeIdentityRole.Observer, Org);
        using var read = IdentityOperations.GetOrganizationIdentity(organizationId: Org, identityId: result.Value.Id);
        SecretOutcome<IdentitySummary> remaining = await observer.ExecuteAsync(read, observerAuthority,
            observerAuthority.IssueGrant(read.OperationId, read.Target));
        using var list = IdentityOperations.ListOrganizationIdentities(Org);
        SecretOutcome<ManagementPage<IdentitySummary>> inventory = await observer.ExecuteAsync(list, observerAuthority,
            observerAuthority.IssueGrant(list.OperationId, list.Target));
        var target = new AbsenceTarget<IdentitySummary>(result.Value.Id, result.Value.Name, itemId: i => i.Id, itemName: i => i.Name);
        await Assert.That(AbsenceWitness.Holds(remaining, inventory, target)).IsTrue();
    }

    [Test]
    public async Task ExactAdmissionBindingsCannotPassWithoutInputsOrPrimaryContracts()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        using JsonDocument inventory = JsonDocument.Parse(await File.ReadAllTextAsync(
            Path.Combine(root, "docs/internal/releases/admission/infisical.json")));
        NativeCaseDefinition[] expected = inventory.RootElement.GetProperty("operations").EnumerateArray()
            .Where(o => InfisicalIdentityAuthenticationFamilies.Owns(o.GetProperty("id").GetString()!))
            .SelectMany(o => o.GetProperty("variants").EnumerateArray().SelectMany(v =>
                o.GetProperty("requiredCases").EnumerateArray().Select(c => new NativeCaseDefinition(
                    new()
                    {
                        Provider = "Infisical",
                        Operation = o.GetProperty("id").GetString()!,
                        Variant = v.GetString()!,
                        Scope = "local",
                        Case = c.GetString()!
                    },
                    o.GetProperty("member").GetString()!)))).ToArray();
        await Assert.That(expected.Length).IsEqualTo(4184);
        await Assert.That(expected.Select(d => d.Key.Operation).Distinct().Count()).IsEqualTo(68);
        await Assert.That(expected.Select(d => (d.Key.Operation, d.Key.Variant)).Distinct().Count()).IsEqualTo(849);
        await Assert.That(expected.All(InfisicalIdentityAuthenticationFamilies.Valid)).IsTrue();
        await Assert.That(expected.Count(d => InfisicalIdentityAuthenticationFamilies.UnavailableReason(d) is null)).IsEqualTo(3337);
        await Assert.That(expected.Count(d => InfisicalIdentityAuthenticationFamilies.UnavailableReason(d) is not null)).IsEqualTo(847);
        await Assert.That(expected.Where(d => InfisicalIdentityAuthenticationFamilies.UnavailableReason(d) is null)
            .Select(d => d.Key.Operation).Distinct().Count()).IsEqualTo(65);
        await Assert.That(expected.Where(d => InfisicalIdentityAuthenticationFamilies.UnavailableReason(d) is null)
            .Select(d => (d.Key.Operation, d.Key.Variant)).Distinct().Count()).IsEqualTo(682);
        using NativeEnvironment environment = Environment(new Uri("http://127.0.0.1:1/"), null);
        var registry = new NativeCaseRegistry();
        InfisicalIdentityAuthenticationFamilies.Register(registry, environment, expected);
        IReadOnlyList<NativeCaseResult> results = await NativeCaseRunner.RunAsync(registry, expected, CancellationToken.None);
        await Assert.That(results.All(r => !r.Passed && r.ReasonCode is "missing-input" or "observer-unavailable")).IsTrue();
        await Assert.That(results.Count(r => r.ReasonCode == "observer-unavailable")).IsEqualTo(
            expected.Count(d => InfisicalIdentityAuthenticationFamilies.UnavailableReason(d) is not null));
        Console.WriteLine($"Identity-auth ledger: {expected.Count(d => InfisicalIdentityAuthenticationFamilies.UnavailableReason(d) is null)} implemented cases, " +
            $"{expected.Count(d => InfisicalIdentityAuthenticationFamilies.UnavailableReason(d) is not null)} unavailable cases.");
        foreach (var group in expected.Where(d => InfisicalIdentityAuthenticationFamilies.UnavailableReason(d) is not null)
            .GroupBy(InfisicalIdentityAuthenticationFamilies.UnavailableReason))
            Console.WriteLine($"Identity-auth unavailable: {group.Key}: {group.Count()} cases.");
    }

    [Test]
    [Arguments("member")]
    [Arguments("variant")]
    [Arguments("case")]
    [Arguments("provider")]
    [Arguments("scope")]
    public async Task BindingTamperingFailsBeforeSetup(string field)
    {
        NativeCaseDefinition good = Definition(operation: "IdentityAuthenticationOperations.CreateToken", variant: "name.value", caseName: "selected-contract");
        NativeCaseDefinition bad = good with
        {
            Member = field == "member" ? good.Member + ".wrong" : good.Member,
            Key = good.Key with
            {
                Variant = field == "variant" ? "invented" : good.Key.Variant,
                Case = field == "case" ? "invented" : good.Key.Case,
                Provider = field == "provider" ? "wrong" : good.Key.Provider,
                Scope = field == "scope" ? "unselected" : good.Key.Scope
            }
        };
        await using var backend = new Backend("good");
        using NativeEnvironment environment = Environment(backend.Origin, new JsonObject());
        NativeCaseResult result = await RunAsync(environment, bad);
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo(field == "scope" ? "missing-input" : "contract-mismatch");
        await Assert.That(backend.RequestCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("CloudIdentityAuthenticationOperations.AttachAwsAuth")]
    [Arguments("ExternalIdentityAuthenticationOperations.AttachOciAuth")]
    [Arguments("WorkloadIdentityAuthenticationOperations.AttachJwtAuth")]
    public async Task MissingIssuerCannotReachSetup(string operation)
    {
        await using var backend = new Backend("good");
        NativeCaseDefinition definition = Definition(operation, variant: "response.known-fields", caseName: "independent-effect");
        using NativeEnvironment environment = Environment(backend.Origin, Scope());
        NativeCaseResult result = await RunAsync(environment, definition);
        await Assert.That(result.ReasonCode).IsEqualTo("missing-input");
        await Assert.That(backend.RequestCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("selected-contract")]
    [Arguments("independent-effect")]
    [Arguments("denied-authority")]
    [Arguments("cancellation-boundary")]
    [Arguments("lost-response-no-replay")]
    public async Task ConfigurationBoundariesObserveFreshResourcesAndNeverReplay(string caseName)
    {
        await using var backend = new Backend("good");
        NativeCaseDefinition definition = Definition(operation: "IdentityAuthenticationOperations.AttachTokenAuth", variant: "response.known-fields", caseName);
        using NativeEnvironment environment = Environment(backend.Origin, Scope());
        NativeCaseResult result = await RunAsync(environment, definition);
        await Assert.That(result.ReasonCode).IsEqualTo("observed");
        await Assert.That(result.Passed).IsTrue();
        await Assert.That(backend.AdministrativeConfigurations).IsEqualTo(caseName is "denied-authority" or "cancellation-boundary" ? 0 : 1);
        await Assert.That(backend.IdentityCount).IsEqualTo(0);
        await Assert.That(backend.ProjectCount).IsEqualTo(0);
        await Assert.That(backend.SetupNames.Distinct().Count()).IsEqualTo(backend.SetupNames.Count);
        var administratorEvidence = environment.PrerequisiteResults([
            new(Provider: "Infisical", Scope: "local", Prerequisite: "selected-administrative-identity"),
            new(Provider: "Infisical", Scope: "local", Prerequisite: "scoped-administrative-rights")]);
        await Assert.That(administratorEvidence.Where(p => p.Confirmed).Select(p => p.Prerequisite).ToArray()).IsEmpty();
    }

    [Test]
    [Arguments("good", 1, 1, 0, "observed", true, false)]
    [Arguments("seed-uncertain-persisted", 0, 0, 1, "missing-prerequisite", false, true)]
    [Arguments("seed-uncertain-empty", 0, 0, 0, "missing-prerequisite", false, true)]
    [Arguments("seed-rejected", 0, 0, 0, "missing-prerequisite", false, false)]
    [Arguments("seed-hidden-inventory", 1, 0, 1, "cleanup-incomplete", true, true)]
    [Arguments("seed-exact-drift", 1, 0, 1, "cleanup-incomplete", true, true)]
    [Arguments("seed-setup-exact-drift", 0, 1, 0, "missing-prerequisite", false, false)]
    public async Task OriginalWorkloadRequiresAcknowledgedIdentityOwnership(string mode, int selected, int deletes,
        int remaining, string reason, bool observed, bool incomplete)
    {
        await using var backend = new Backend(mode);
        using NativeEnvironment environment = Environment(backend.Origin, Scope(issuers: true));
        var result = await RunAsync(environment, Definition(operation: "WorkloadIdentityAuthenticationOperations.AttachJwtAuth",
            variant: "response.known-fields", caseName: "independent-effect"));
        await Assert.That(backend.IdentityCreateAttempts).IsEqualTo(1);
        await Assert.That(backend.ExplicitMemberSetupCreates).IsEqualTo(1);
        await Assert.That(backend.IdentityPatchAttempts).IsEqualTo(0);
        await Assert.That(backend.IdentityDeleteAttempts).IsEqualTo(deletes);
        await Assert.That(backend.SelectedJwtConfigurationAttempts).IsEqualTo(selected);
        await Assert.That(backend.SetupExactIdentityDisagreements).IsEqualTo(mode == "seed-setup-exact-drift" ? 1 : 0);
        await Assert.That(backend.IdentityCount).IsEqualTo(remaining);
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(result.EffectObserved).IsEqualTo(observed);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(incomplete);
        await Assert.That(environment.PrerequisiteResults([
            new(Provider: "Infisical", Scope: "local", Prerequisite: "approved-sandbox-cleanup")]).Single().Confirmed)
            .IsEqualTo(mode is "good" or "seed-rejected" or "seed-setup-exact-drift");
    }

    [Test]
    [Arguments("good")]
    [Arguments("uncertain")]
    [Arguments("conflicting")]
    public async Task OriginalIdentityAuthenticationRequiresCorroboratedDeniedProject(string fault)
    {
        await using var backend = new Backend("contrast-" + fault);
        using NativeEnvironment environment = Environment(backend.Origin, Scope());
        var result = await RunAsync(environment, Definition(operation: "IdentityAuthenticationOperations.AttachTokenAuth",
            variant: "response.known-fields", caseName: "independent-effect"));
        bool healthy = fault == "good";
        await Assert.That(backend.ProjectCreates).IsEqualTo(2);
        await Assert.That(backend.DisputedProjectWrites).IsEqualTo(0);
        await Assert.That(backend.ProjectDeletes).IsEqualTo(healthy ? 2 : 1);
        await Assert.That(backend.ProjectCount).IsEqualTo(healthy ? 0 : 1);
        await Assert.That(backend.IdentityCount).IsEqualTo(0);
        await Assert.That(backend.AdministrativeConfigurations).IsEqualTo(healthy ? 1 : 0);
        await Assert.That(result.ReasonCode).IsEqualTo(healthy ? "observed" : "missing-prerequisite");
        await Assert.That(result.EffectObserved).IsEqualTo(healthy);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(!healthy);
    }

    [Test]
    [Arguments("drift", "effect-mismatch")]
    [Arguments("cleanup", "cleanup-incomplete")]
    [Arguments("wrong-coordinate", "contract-mismatch")]
    [Arguments("overgrant", "effect-mismatch")]
    public async Task AcknowledgementCannotHideWrongStateAccessOrCleanup(string mode, string reason)
    {
        await using var backend = new Backend(mode);
        NativeCaseDefinition definition = Definition(operation: "IdentityAuthenticationOperations.AttachTokenAuth", variant: "response.known-fields", caseName: "independent-effect");
        using NativeEnvironment environment = Environment(backend.Origin, Scope());
        NativeCaseResult result = await RunAsync(environment, definition);
        await Assert.That(result.Passed).IsFalse();
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(backend.AdministrativeConfigurations).IsEqualTo(1);
    }

    [Test]
    public async Task FeasibleTypedOperationsUseIndependentStateAndIssuedConsumers()
    {
        string[] cases = ["selected-contract", "denied-authority", "cancellation-boundary", "independent-effect", "lost-response-no-replay"];
        int passed = 0;
        foreach ((string operation, IdentityAuthBinding binding) in InfisicalIdentityAuthenticationFamilies.Bindings)
        {
            string variant = binding.Variants.Contains("response.known-fields", StringComparer.Ordinal) ?
                "response.known-fields" : binding.Variants[0];
            foreach (string caseName in binding.Mutation ? cases : cases[..^1])
            {
                var definition = new NativeCaseDefinition(new()
                {
                    Provider = "Infisical",
                    Operation = operation,
                    Variant = variant,
                    Scope = "local",
                    Case = caseName
                }, binding.Member);
                if (InfisicalIdentityAuthenticationFamilies.UnavailableReason(definition) is not null) continue;
                bool ordering = operation == "i.management.OrganizationIdentityMembershipOperations.ListOrganizationIdentityMemberships";
                await using var backend = new Backend(ordering ? "membership-good" : "good");
                await using InfisicalManagementTlsControl? tls = operation.Contains("TlsCert", StringComparison.Ordinal) ?
                    new(backend.IssueTls) : null;
                backend.TlsControl = tls;
                using NativeEnvironment environment = Environment(backend.Origin, tls is null ? Scope(issuers: true) :
                    InfisicalManagementTlsTests.Scope(tls, variant));
                NativeCaseResult result = await RunAsync(environment, definition, tls is null ? null : (_, handler) =>
                {
                    InfisicalManagementTlsTests.TrustControl(handler, tls);
                    return new(tls.Origin, handler);
                }, controlledMembershipOrdering: ordering);
                if (!result.Passed) throw new InvalidOperationException(operation + "|" + variant + "|" + caseName + ":" + result.ReasonCode +
                    "; fixture-events=" + string.Join(",", backend.Events));
                await Assert.That(backend.IdentityCount).IsEqualTo(ordering ? 1 : 0);
                await Assert.That(backend.ProjectCount).IsEqualTo(0);
                passed++;
            }
        }
        await Assert.That(passed).IsGreaterThan(200);
    }

    [Test]
    [Arguments("TokenAuthConfigurationInput.accessTokenTTL.omitted")]
    [Arguments("TokenAuthConfigurationInput.accessTokenMaxTTL.omitted")]
    [Arguments("TokenAuthConfigurationInput.accessTokenNumUsesLimit.omitted")]
    [Arguments("tokenTTL.zero")]
    [Arguments("tokenMaxTTL.zero")]
    public async Task TokenPolicyVariantsPreserveOmissionAndNativeZero(string variant)
    {
        foreach (string method in new[] { "AttachTokenAuth", "UpdateTokenAuth" })
        {
            await using var backend = new Backend("good");
            using NativeEnvironment environment = Environment(backend.Origin, Scope());
            NativeCaseResult result = await RunAsync(environment, Definition(operation: "IdentityAuthenticationOperations." + method,
                variant, caseName: "independent-effect"));
            await Assert.That(result.Passed).IsTrue();
        }
    }

    [Test]
    [Arguments("AttachAzureAuth", "AzureAuthConfigurationInput.tenantId.omitted.rejected", "cancellation-boundary", false, 0)]
    [Arguments("AttachAzureAuth", "AzureAuthConfigurationInput.tenantId.omitted.rejected", "lost-response-no-replay", false, 0)]
    [Arguments("AttachAzureAuth", "AzureAuthConfigurationInput.resource.omitted.rejected", "cancellation-boundary", false, 0)]
    [Arguments("AttachAzureAuth", "AzureAuthConfigurationInput.resource.omitted.rejected", "lost-response-no-replay", false, 0)]
    [Arguments("AttachGcpAuth", "GcpAuthConfigurationInput.type.omitted.rejected", "cancellation-boundary", false, 0)]
    [Arguments("AttachGcpAuth", "GcpAuthConfigurationInput.type.omitted.rejected", "lost-response-no-replay", false, 0)]
    [Arguments("AttachAzureAuth", "AzureAuthConfigurationInput.tenantId.omitted.rejected", "independent-effect", true, 0)]
    [Arguments("AttachAzureAuth", "AzureAuthConfigurationInput.resource.omitted.rejected", "independent-effect", true, 0)]
    [Arguments("AttachGcpAuth", "GcpAuthConfigurationInput.type.omitted.rejected", "independent-effect", true, 0)]
    [Arguments("AttachAzureAuth", "response.known-fields", "cancellation-boundary", true, 0)]
    [Arguments("AttachGcpAuth", "response.known-fields", "lost-response-no-replay", true, 1)]
    public async Task CloudAttachInterruptionRequiresConstructibleRequest(
        string operation, string variant, string caseName, bool observed, int attaches)
    {
        await using var backend = new Backend("good");
        NativeCaseDefinition definition = Definition(operation: "CloudIdentityAuthenticationOperations." + operation, variant, caseName);
        using NativeEnvironment environment = Environment(backend.Origin, Scope(issuers: true));

        NativeCaseResult result = await RunAsync(environment, definition);

        await Assert.That(result.ReasonCode).IsEqualTo(observed ? "observed" : "observer-unavailable");
        await Assert.That(result.Passed).IsEqualTo(observed);
        await Assert.That(result.EffectObserved).IsEqualTo(observed);
        if (!observed)
            await Assert.That(backend.RequestCount).IsEqualTo(0);
        await Assert.That(backend.SetupNames.Count).IsEqualTo(observed ? 1 : 0);
        await Assert.That(backend.AdministrativeConfigurations).IsEqualTo(attaches);
        await Assert.That(environment.PrerequisiteResults([
            new(Provider: "Infisical", Scope: "local", Prerequisite: "approved-sandbox-cleanup")]).Single().Confirmed).IsEqualTo(observed);
        await Assert.That(result.CleanupIncomplete).IsFalse();
        await Assert.That(backend.IdentityCount).IsEqualTo(0);
    }

    [Test]
    [Arguments("trustDomain.omitted.rejected", "cancellation-boundary", false, 0)]
    [Arguments("trustDomain.omitted.rejected", "lost-response-no-replay", false, 0)]
    [Arguments("allowedSpiffeIds.omitted.rejected", "cancellation-boundary", false, 0)]
    [Arguments("allowedSpiffeIds.omitted.rejected", "lost-response-no-replay", false, 0)]
    [Arguments("allowedAudiences.omitted.rejected", "cancellation-boundary", false, 0)]
    [Arguments("allowedAudiences.omitted.rejected", "lost-response-no-replay", false, 0)]
    [Arguments("trustBundleDistribution.omitted.rejected", "cancellation-boundary", false, 0)]
    [Arguments("trustBundleDistribution.omitted.rejected", "lost-response-no-replay", false, 0)]
    [Arguments("trustDomain.omitted.rejected", "independent-effect", true, 0)]
    [Arguments("allowedSpiffeIds.omitted.rejected", "independent-effect", true, 0)]
    [Arguments("allowedAudiences.omitted.rejected", "independent-effect", true, 0)]
    [Arguments("trustBundleDistribution.omitted.rejected", "independent-effect", true, 0)]
    [Arguments("response.known-fields", "cancellation-boundary", true, 0)]
    [Arguments("response.known-fields", "lost-response-no-replay", true, 1)]
    public async Task SpiffeAttachInterruptionRequiresConstructibleRequest(
        string variant, string caseName, bool observed, int attaches)
    {
        string registeredVariant = variant.EndsWith(".rejected", StringComparison.Ordinal) ?
            "SpiffeAuthConfigurationInput." + variant : variant;
        await AssertAttachInterruptionAsync(operation: "ExternalIdentityAuthenticationOperations.AttachSpiffeAuth",
            variant: registeredVariant, caseName, observed, attaches);
    }

    [Test]
    [Arguments("KubernetesAuthConfigurationInput.allowedNames.omitted.rejected", "cancellation-boundary", false, 0)]
    [Arguments("KubernetesAuthConfigurationInput.allowedNames.omitted.rejected", "lost-response-no-replay", false, 0)]
    [Arguments("KubernetesAuthConfigurationInput.allowedNamespaces.omitted.rejected", "cancellation-boundary", false, 0)]
    [Arguments("KubernetesAuthConfigurationInput.allowedNamespaces.omitted.rejected", "lost-response-no-replay", false, 0)]
    [Arguments("KubernetesAuthConfigurationInput.clearTokenReviewerJwt.true.rejected", "cancellation-boundary", false, 0)]
    [Arguments("KubernetesAuthConfigurationInput.clearTokenReviewerJwt.true.rejected", "lost-response-no-replay", false, 0)]
    [Arguments("KubernetesAuthConfigurationInput.allowedNames.omitted.rejected", "independent-effect", true, 0)]
    [Arguments("KubernetesAuthConfigurationInput.allowedNamespaces.omitted.rejected", "independent-effect", true, 0)]
    [Arguments("KubernetesAuthConfigurationInput.clearTokenReviewerJwt.true.rejected", "independent-effect", true, 0)]
    [Arguments("response.known-fields", "cancellation-boundary", true, 0)]
    [Arguments("response.known-fields", "lost-response-no-replay", true, 1)]
    public async Task KubernetesAttachInterruptionRequiresConstructibleRequest(
        string variant, string caseName, bool observed, int attaches)
    {
        await AssertAttachInterruptionAsync(operation: "WorkloadIdentityAuthenticationOperations.AttachKubernetesAuth",
            variant, caseName, observed, attaches);
    }

    private static async Task AssertAttachInterruptionAsync(
        string operation, string variant, string caseName, bool observed, int attaches)
    {
        await using var backend = new Backend("good");
        NativeCaseDefinition definition = Definition(operation, variant, caseName);
        using NativeEnvironment environment = Environment(backend.Origin, Scope(issuers: true));

        NativeCaseResult result = await RunAsync(environment, definition);

        await Assert.That(result.ReasonCode).IsEqualTo(observed ? "observed" : "observer-unavailable");
        await Assert.That(result.Passed).IsEqualTo(observed);
        await Assert.That(result.EffectObserved).IsEqualTo(observed);
        if (!observed)
            await Assert.That(backend.RequestCount).IsEqualTo(0);
        await Assert.That(backend.SetupNames.Count).IsEqualTo(observed ? 1 : 0);
        await Assert.That(backend.AdministrativeConfigurations).IsEqualTo(attaches);
        await Assert.That(environment.PrerequisiteResults([
            new(Provider: "Infisical", Scope: "local", Prerequisite: "approved-sandbox-cleanup")]).Single().Confirmed).IsEqualTo(observed);
        await Assert.That(result.CleanupIncomplete).IsFalse();
        await Assert.That(backend.IdentityCount).IsEqualTo(0);
    }

    [Test]
    public async Task ExplicitRejectedAttachmentsCannotDispatchAndHaveObservedAbsence()
    {
        int verified = 0;
        int unavailable = 0;
        foreach ((string operation, IdentityAuthBinding binding) in InfisicalIdentityAuthenticationFamilies.Bindings)
            foreach (string variant in binding.Variants.Where(v => v.EndsWith(".rejected", StringComparison.Ordinal)))
                foreach (string caseName in new[] { "selected-contract", "denied-authority", "cancellation-boundary",
                    "independent-effect", "lost-response-no-replay" })
                {
                    await using var backend = new Backend("good");
                    using NativeEnvironment environment = Environment(backend.Origin, Scope());
                    NativeCaseResult result = await RunAsync(environment,
                        new(new()
                        {
                            Provider = "Infisical",
                            Operation = operation,
                            Variant = variant,
                            Scope = "local",
                            Case = caseName
                        }, binding.Member));
                    bool requiresHttpInterruption = caseName is "cancellation-boundary" or "lost-response-no-replay";
                    await Assert.That(result.Passed).IsEqualTo(!requiresHttpInterruption);
                    await Assert.That(result.EffectObserved).IsEqualTo(!requiresHttpInterruption);
                    await Assert.That(result.ReasonCode).IsEqualTo(requiresHttpInterruption ?
                        "observer-unavailable" : "observed");
                    if (requiresHttpInterruption)
                    {
                        await Assert.That(backend.RequestCount).IsEqualTo(0);
                        unavailable++;
                    }
                    await Assert.That(backend.AdministrativeConfigurations).IsEqualTo(0);
                    await Assert.That(backend.IdentityCount).IsEqualTo(0);
                    verified++;
                }
        await Assert.That(verified).IsEqualTo(50);
        await Assert.That(unavailable).IsEqualTo(20);
    }

    internal static NativeCaseDefinition Definition(string operation, string variant, string caseName) =>
        new(new()
        {
            Provider = "Infisical",
            Operation = "i.management." + operation,
            Variant = variant,
            Scope = "local",
            Case = caseName
        },
            InfisicalIdentityAuthenticationFamilies.Bindings["i.management." + operation].Member);

    private static async Task<NativeCaseResult> RunAsync(NativeEnvironment environment, NativeCaseDefinition definition,
        Func<Uri, SocketsHttpHandler, TlsCertificateProofChannel>? tlsChannel = null, bool controlledMembershipOrdering = false)
    {
        var registry = new NativeCaseRegistry();
        InfisicalIdentityAuthenticationFamilies.Register(registry, environment, [definition], tlsChannel,
            controlledMembershipOrdering: controlledMembershipOrdering);
        return (await NativeCaseRunner.RunAsync(registry, [definition], CancellationToken.None)).Single();
    }

    internal static NativeEnvironment Environment(Uri origin, JsonObject? scope)
    {
        var families = new JsonObject();
        if (scope is not null)
            foreach (string family in new[] { "IdentityAuthentication", "CloudIdentityAuthentication", "ExternalIdentityAuthentication",
                "WorkloadIdentityAuthentication", "OrganizationIdentityMemberships", "OrganizationMemberships" })
                families["C08-IM-" + family] = new JsonObject { ["scopes"] = new JsonObject { ["local"] = scope.DeepClone() } };
        using JsonDocument settings = JsonDocument.Parse(new JsonObject
        {
            ["origin"] = origin.ToString(),
            ["allowLoopbackDevelopmentHttp"] = true,
            ["setup"] = "setup",
            ["runtime"] = "runtime",
            ["denied"] = "denied",
            ["administrative"] = "administrative",
            ["observer"] = "observer",
            ["families"] = families
        }.ToJsonString());
        return NativeEnvironment.Create(settings.RootElement);
    }

    internal static JsonObject Scope(bool issuers = false)
    {
        var input = new JsonObject
        {
            ["organizationId"] = Org,
            ["administrativeIdentityId"] = Admin,
            ["observerIdentityId"] = Observer,
            ["runtimeIdentityId"] = Runtime,
            ["observerUserId"] = Observer,
            ["observerUsername"] = "observer",
            ["apiRevision"] = "AuthV1IdentitiesV1SecretsV4",
            ["organizationSlug"] = "owned",
            ["defaultTokenTTL"] = "300",
            ["defaultTokenMaxTTL"] = "1200",
            ["defaultTokenUses"] = "1000",
            ["defaultTokenPeriod"] = "0",
            ["defaultLockoutThreshold"] = "5",
            ["defaultLockoutDurationSeconds"] = "86400",
            ["defaultLockoutCounterResetSeconds"] = "3600"
        };
        if (!issuers) return input;
        var fixtures = new JsonObject();
        foreach (string strategy in new[] { "aws", "azure", "gcp", "alicloud", "jwt", "oidc", "kubernetes", "ldap", "oci", "spiffe" })
        {
            var configuration = new JsonObject
            {
                ["allowedArns"] = "owned-arn",
                ["allowedPrincipalArns"] = "owned-principal",
                ["allowedAccountIds"] = "owned-account",
                ["stsEndpoint"] = "https://issuer.invalid/",
                ["tenantId"] = "owned-tenant",
                ["resource"] = "owned-resource",
                ["allowedServicePrincipalIds"] = "owned-service",
                ["allowedServiceAccounts"] = "owned-service",
                ["allowedProjects"] = "owned-project",
                ["allowedZones"] = "owned-zone",
                ["jwksUrl"] = "https://issuer.invalid/jwks",
                ["publicKey"] = "owned-public-key",
                ["secondPublicKey"] = "second-owned-public-key",
                ["jwksCaCert"] = "owned-ca",
                ["boundIssuer"] = "owned-issuer",
                ["boundAudiences"] = "owned-audience",
                ["boundSubject"] = "owned-subject",
                ["oidcDiscoveryUrl"] = "https://issuer.invalid/discovery",
                ["caCert"] = "owned-ca",
                ["allowedNames"] = "owned-service",
                ["allowedNamespaces"] = "owned-namespace",
                ["allowedAudience"] = "owned-audience",
                ["kubernetesHost"] = "https://issuer.invalid/",
                ["gatewayId"] = Admin,
                ["gatewayPoolId"] = Observer,
                ["tenancyOcid"] = "owned-tenancy",
                ["allowedUsernames"] = "owned-user",
                ["url"] = "ldaps://issuer.invalid/",
                ["bindDN"] = "owned-bind",
                ["bindPass"] = "owned-bind-password",
                ["searchBase"] = "owned-base",
                ["searchFilter"] = "(uid={{username}})",
                ["templateId"] = Admin,
                ["trustDomain"] = "issuer.invalid",
                ["allowedSpiffeIds"] = "spiffe://issuer.invalid/owned",
                ["allowedAudiences"] = "owned-audience",
                ["bundle"] = "owned-bundle",
                ["endpointUrl"] = "https://issuer.invalid/bundle",
                ["defaultTTL"] = "300",
                ["defaultMaxTTL"] = "1200",
                ["defaultUses"] = "1000"
            };
            foreach (string field in configuration.Select(f => f.Key).ToArray())
                configuration["default-" + field] = configuration[field]!.DeepClone();
            JsonObject Proof(bool denied) => new()
            {
                ["jwt"] = denied ? "denied" : "allowed",
                ["iamRequestBody"] = denied ? "denied" : "allowed",
                ["iamRequestHeaders"] = "owned-headers",
                ["accessKeyId"] = "owned-access",
                ["signature"] = denied ? "denied" : "allowed",
                ["signatureNonce"] = "owned-nonce",
                ["timestamp"] = Date,
                ["version"] = "owned-version",
                ["username"] = "owned-user",
                ["password"] = denied ? "denied" : "allowed",
                ["userOcid"] = "owned-user",
                ["authorization"] = denied ? "denied" : "allowed",
                ["host"] = "issuer.invalid",
                ["date"] = Date
            };
            fixtures[strategy] = new JsonObject { ["configuration"] = configuration, ["allowed"] = Proof(false), ["denied"] = Proof(true) };
        }
        input["issuers"] = fixtures;
        return input;
    }

    // A local stateful HTTP authority is offline characterization, never an issuer
    // fixture or evidence about a live provider. Values never leave loopback.
    internal sealed class Backend : IAsyncDisposable
    {
        private readonly PermissionFixtureHttpServer server;
        private readonly string mode;
        private readonly Dictionary<string, JsonObject> identities = [];
        private readonly Dictionary<string, JsonObject> projects = [];
        private readonly Dictionary<(string Project, string Id), JsonObject> roles = [];
        private const string ForeignRoleId = "00000000-0000-0000-0000-000000000099";
        internal bool ForeignRolePresent { get { lock (identities) return roles.Keys.Any(k => k.Id == ForeignRoleId); } }
        private readonly Dictionary<(string Identity, string Strategy), JsonObject> configurations = [];
        private readonly Dictionary<string, JsonObject> credentials = [];
        private readonly Dictionary<string, JsonObject> tokens = [];
        private readonly Dictionary<string, string> materials = [];
        private readonly Dictionary<(string Project, string Principal), string> members = [];
        private readonly Dictionary<(string Project, string Key), JsonObject> secrets = [];
        private readonly HashSet<(string Identity, string Strategy)> lockouts = [];
        private int requests, administrativeConfigurations;
        internal Uri Origin => server.Origin;
        internal int RequestCount => requests;
        internal int AdministrativeConfigurations => administrativeConfigurations;
        internal int IdentityCreateAttempts { get; private set; }
        internal int ExplicitMemberSetupCreates { get; private set; }
        internal int IdentityPatchAttempts { get; private set; }
        internal int IdentityDeleteAttempts { get; private set; }
        internal int SelectedJwtConfigurationAttempts { get; private set; }
        internal int SetupExactIdentityDisagreements { get; private set; }
        internal int IdentityCount => identities.Count;
        internal int UserListObserverReads { get; private set; }
        internal int UserListSelectedReads { get; private set; }
        internal bool ForeignMembershipIdentityPresent => identities.ContainsKey(ForeignRoleId);
        internal int SelectedMembershipReads { get; private set; }
        internal int ObserverMembershipReads { get; private set; }
        internal int UncertainMembershipIdentityMutations { get; private set; }
        internal int ExactMembershipRoleDisagreements { get; private set; }
        internal int ForeignMembershipIdentityMutations { get; private set; }
        internal HashSet<string> DeletedMembershipIdentities { get; } = [];
        private string? uncertainMembershipIdentity;
        private readonly Dictionary<string, string> membershipRoles = [];
        internal int ProjectCount => projects.Count;
        internal int ProjectCreates { get; private set; }
        internal int ProjectDeletes { get; private set; }
        internal int ProjectDeleteAttempts { get; private set; }
        internal int CanaryRoleCreateAttempts { get; private set; }
        internal int CanaryRoleDeleteAttempts { get; private set; }
        internal int CanaryAssignmentAttempts { get; private set; }
        internal int CanaryExactReadsAfterDelete { get; private set; }
        internal int SelectedAwsConfigurationReads { get; private set; }
        internal List<string> CanaryCleanupWitnesses { get; } = [];
        internal int AllowedProjectDeleteAttempts { get; private set; }
        internal int DeniedProjectDeleteAttempts { get; private set; }
        internal bool AllowedProjectPresent => canaryRole is { } role && projects.ContainsKey(role.Project);
        internal bool DeniedProjectPresent => deniedProjectId is not null && projects.ContainsKey(deniedProjectId);
        private (string Project, string Id, string Slug)? canaryRole;
        private string? deniedProjectId;
        internal int ProjectRoleCount => roles.Count;
        internal int DisputedProjectWrites { get; private set; }
        private string? disputedProject;
        private const string ConflictingProjectId = "00000000-0000-0000-0000-000000000098";
        internal int TlsTokenCount => tokens.Values.Count(t => Text(t, "authMethod") == "tls-cert-auth");
        internal bool ExistingTokenStateWasChanged { get; private set; }
        internal List<string> SetupNames { get; } = [];
        internal List<string> Events { get; } = [];
        internal InfisicalManagementTlsControl? TlsControl { get; set; }

        internal JsonObject IssueTls(string identity, JsonObject configuration)
            => IssueProofToken(identity, strategy: "tls-cert", configuration);

        internal JsonObject IssueProofToken(string identity, string strategy, JsonObject configuration)
        {
            lock (identities)
            {
                (JsonObject _, string material) = Issue(identity, strategy, configuration);
                return new JsonObject
                {
                    ["accessToken"] = material,
                    ["tokenType"] = "Bearer",
                    ["expiresIn"] = configuration["accessTokenTTL"]!.DeepClone(),
                    ["accessTokenMaxTTL"] = configuration["accessTokenMaxTTL"]!.DeepClone()
                };
            }
        }

        internal void RetireProofTokens(IEnumerable<string> captured)
        {
            lock (identities)
                foreach (string material in captured)
                    if (materials.Remove(key: material, value: out string? id)) tokens.Remove(id);
        }

        internal Backend(string mode)
        {
            this.mode = mode;
            if (mode.StartsWith("membership-", StringComparison.Ordinal))
            {
                var foreign = Base(ForeignRoleId);
                foreign["orgId"] = Org;
                foreign["name"] = "unrelated-fixture";
                foreign["hasDeleteProtection"] = false;
                foreign["authMethods"] = new JsonArray();
                identities.Add(ForeignRoleId, foreign);
            }
            server = new(Dispatch, static _ => { });
        }

        private (int Status, object Body) Dispatch(string method, Uri uri, string bearer, JsonElement json, byte[] _)
        {
            // The server lends the document only for this call; configuration state may outlive it.
            JsonObject body = JsonObject.Create(json.Clone())!;
            lock (identities)
            {
                requests++;
                (int status, JsonNode response) = Respond(method, uri, body, bearer);
                string[] path = uri.AbsolutePath.Trim('/').Split('/');
                Events.Add(method + ":" + path[2] + ":" + path.Length + ":" + status);
                return (status, response);
            }
        }

        private (int, JsonNode) Respond(string method, Uri uri, JsonObject body, string bearer)
        {
            string[] path = uri.AbsolutePath.Trim('/').Split('/');
            if (method == "POST" && path is ["api", "v1", "projects", _, "roles"]) CanaryRoleCreateAttempts++;
            if (method == "DELETE" && path is ["api", "v1", "projects", _, "roles", _]) CanaryRoleDeleteAttempts++;
            if (method == "DELETE" && path is ["api", "v1", "projects", var deletedProject])
            {
                ProjectDeleteAttempts++;
                if (deletedProject == canaryRole?.Project) AllowedProjectDeleteAttempts++;
                if (deletedProject == deniedProjectId) DeniedProjectDeleteAttempts++;
            }
            if (bearer == "administrative" && method == "GET" &&
                path is ["api", "v1", "auth", "aws-auth", "identities", _]) SelectedAwsConfigurationReads++;
            if (method == "POST" && path is ["api", "v1", "projects", _, "memberships", "identities", _] &&
                body["role"] is not null) CanaryAssignmentAttempts++;
            if (method == "POST" && path is ["api", "v1", "identities"])
            {
                IdentityCreateAttempts++;
                if (bearer == "setup" && body["role"]?.GetValue<string>() == "member") ExplicitMemberSetupCreates++;
            }
            if (path is ["api", "v1", "identities", _])
            {
                if (method == "PATCH") IdentityPatchAttempts++;
                if (method == "DELETE") IdentityDeleteAttempts++;
            }
            if (bearer == "administrative" && method == "POST" &&
                path is ["api", "v1", "auth", "jwt-auth", "identities", _]) SelectedJwtConfigurationAttempts++;
            if (disputedProject is not null && method != "GET" && path is [_, _, "projects", var target, ..] &&
                (target == disputedProject || target == ConflictingProjectId)) DisputedProjectWrites++;
            string query(string name) => uri.Query.TrimStart('?').Split('&').Select(p => p.Split('=', 2))
                .Where(p => p[0] == name).Select(p => Uri.UnescapeDataString(p[1])).FirstOrDefault() ?? "";
            if (bearer == "denied") return (403, new JsonObject());
            if (path.Length >= 4 && path[2] == "auth") return Authentication(method, path, body, bearer);
            if (path[2] == "identities")
            {
                if (path.Length == 3 && method == "GET")
                {
                    if (mode == "seed-hidden-inventory" && SelectedJwtConfigurationAttempts != 0 && bearer == "observer")
                        return (200, new JsonObject { ["identities"] = new JsonArray(), ["totalCount"] = 0 });
                    return (200, new JsonObject
                    {
                        ["identities"] = new JsonArray(identities.Values.Select(IdentityMembership).ToArray()),
                        ["totalCount"] = identities.Count
                    });
                }
                if (method == "POST")
                {
                    if (mode == "seed-rejected") return (403, new JsonObject());
                    if (mode == "seed-uncertain-empty") return (503, new JsonObject());
                    string id = Guid.NewGuid().ToString();
                    JsonObject identity = Base(id);
                    identity["orgId"] = Org; identity["name"] = body["name"]!.DeepClone();
                    identity["hasDeleteProtection"] = false; identity["authMethods"] = new JsonArray();
                    identity["activeLockoutAuthMethods"] = new JsonArray(); identity["metadata"] = new JsonArray();
                    identities[id] = identity;
                    SetupNames.Add(Text(identity, "name"));
                    if (mode == "seed-uncertain-persisted") return (503, new JsonObject());
                    if (mode.StartsWith("membership-", StringComparison.Ordinal))
                        membershipRoles[id] = Text(body, "role");
                    if (mode == "membership-uncertain-peer" && SetupNames.Count == 2)
                    {
                        uncertainMembershipIdentity = id;
                        return (200, new JsonObject());
                    }
                    JsonObject created = (JsonObject)identity.DeepClone();
                    created.Remove("activeLockoutAuthMethods");
                    return (200, Wrap("identity", created));
                }
                string selected = path[^1];
                if (selected == ForeignRoleId && method is "PATCH" or "DELETE")
                    ForeignMembershipIdentityMutations++;
                if (uncertainMembershipIdentity == selected && method is "PATCH" or "DELETE")
                    UncertainMembershipIdentityMutations++;
                if (!identities.TryGetValue(selected, out JsonObject? found)) return (404, new JsonObject());
                if (method == "PATCH" && mode.StartsWith("membership-", StringComparison.Ordinal))
                {
                    var updated = found.DeepClone().AsObject();
                    updated.Remove("authMethods");
                    updated.Remove("activeLockoutAuthMethods");
                    return (200, Wrap("identity", updated));
                }
                if (method == "DELETE")
                {
                    if (mode == "cleanup") return (500, new JsonObject());
                    identities.Remove(selected);
                    if (mode.StartsWith("membership-", StringComparison.Ordinal))
                        DeletedMembershipIdentities.Add(selected);
                    TlsControl?.DeleteOwner(selected);
                    foreach (string tokenId in tokens.Where(t => Text(t.Value, "identityId") == selected &&
                        Text(t.Value, "authMethod") == "tls-cert-auth").Select(t => t.Key).ToArray())
                    {
                        tokens.Remove(tokenId);
                        foreach (string material in materials.Where(m => m.Value == tokenId).Select(m => m.Key).ToArray())
                            materials.Remove(material);
                    }
                    foreach (var k in configurations.Keys.Where(k => k.Identity == selected).ToArray()) configurations.Remove(k);
                    JsonObject deleted = (JsonObject)found.DeepClone();
                    deleted.Remove("authMethods"); deleted.Remove("metadata"); deleted.Remove("activeLockoutAuthMethods");
                    return (200, Wrap("identity", deleted));
                }
                found["authMethods"] = new JsonArray(configurations.Keys.Where(k => k.Identity == selected)
                    .Select(k => (JsonNode?)JsonValue.Create(k.Strategy + "-auth")).ToArray());
                if (TlsControl?.Contains(selected) == true)
                    found["authMethods"]!.AsArray().Add("tls-cert-auth");
                found["activeLockoutAuthMethods"] = new JsonArray(lockouts.Where(k => k.Identity == selected)
                    .Select(k => (JsonNode?)JsonValue.Create(k.Strategy + "-auth")).ToArray());
                var exact = IdentityMembership(found, detailed: true);
                if (mode == "seed-setup-exact-drift" && method == "GET" && bearer == "observer" &&
                    SelectedJwtConfigurationAttempts == 0 && SetupExactIdentityDisagreements == 0)
                {
                    SetupExactIdentityDisagreements++;
                    exact["name"] = "different-fixture-identity";
                }
                if (mode == "seed-exact-drift" && SelectedJwtConfigurationAttempts != 0 && bearer == "observer")
                    exact["name"] = "different-fixture-identity";
                if (membershipRoles.TryGetValue(key: selected, value: out string? persistedRole))
                {
                    if (mode == "membership-exact-role-disagreement" && persistedRole == "fixture-z")
                    {
                        exact["role"] = "member";
                        ExactMembershipRoleDisagreements++;
                    }
                    else exact["role"] = persistedRole;
                }
                return (200, new JsonObject { ["identity"] = exact });
            }
            if (path[2] == "organizations")
            {
                if (path[^1] == "identity-memberships")
                {
                    if (bearer == "administrative") SelectedMembershipReads++;
                    if (bearer == "observer") ObserverMembershipReads++;
                    JsonObject[] rows = identities.Values.Where(i => query("search").Length == 0 ||
                        Text(i, "name").Contains(query("search"), StringComparison.Ordinal)).Select(i =>
                    {
                        JsonObject row = Base(Guid.NewGuid().ToString());
                        row["orgId"] = Org; row["identityId"] = Text(i, "id");
                        row["role"] = membershipRoles.GetValueOrDefault(key: Text(i, "id"), defaultValue: "member");
                        row["identity"] = new JsonObject
                        {
                            ["orgId"] = Org,
                            ["id"] = Text(i, "id"),
                            ["name"] = Text(i, "name"),
                            ["authMethods"] = i["authMethods"]!.DeepClone()
                        };
                        return row;
                    }).ToArray();
                    if (mode.StartsWith("membership-", StringComparison.Ordinal))
                    {
                        string phase = bearer == "administrative" ? "selected" : "observer";
                        bool byRole = query("orderBy") == "role" && mode != $"membership-{phase}-column";
                        bool descending = query("orderDirection") == "desc" && mode != $"membership-{phase}-direction";
                        rows = rows.OrderBy(row => byRole ? Text(row, "role") :
                            Text(row["identity"]!.AsObject(), "name"), StringComparer.Ordinal).ToArray();
                        if (descending) Array.Reverse(rows);
                    }
                    return (200, new JsonObject { ["identityMemberships"] = new JsonArray(rows), ["totalCount"] = rows.Length });
                }
                if (method == "GET" && path[^1] == "memberships" && mode.StartsWith("user-list-", StringComparison.Ordinal))
                {
                    if (bearer == "observer") UserListObserverReads++;
                    if (bearer == "administrative") UserListSelectedReads++;
                    JsonObject Row(string id, string user, string name) => new()
                    {
                        ["id"] = id,
                        ["orgId"] = Org,
                        ["role"] = "member",
                        ["userId"] = user,
                        ["isActive"] = true,
                        ["user"] = new JsonObject { ["id"] = user, ["username"] = name }
                    };
                    var a = Row(id: Observer, user: Observer, name: "observer");
                    var b = Row(id: Runtime, user: Runtime, name: "other-user");
                    bool baseline = bearer == "observer" && UserListObserverReads == 1;
                    JsonArray users = (mode, baseline, bearer) switch
                    {
                        // Duplicate the ID alone so exactly one row still matches the selected user.
                        ("user-list-baseline", true, _) => new(a, Row(id: Observer, user: Runtime, name: "other-user")),
                        ("user-list-selected", _, "administrative") or ("user-list-observer", false, "observer") =>
                            new(a, a.DeepClone()),
                        ("user-list-reordered", false, _) => new(b, a),
                        _ => new(a, b)
                    };
                    return (200, new JsonObject { ["users"] = users });
                }
                return (200, new JsonObject
                {
                    ["users"] = new JsonArray(new JsonObject
                    {
                        ["id"] = Observer,
                        ["orgId"] = Org,
                        ["role"] = "member",
                        ["userId"] = Observer,
                        ["isActive"] = true,
                        ["user"] = new JsonObject { ["id"] = Observer, ["username"] = "observer" }
                    })
                });
            }
            bool hideFromScope = mode == "canary-delete-still-exact" && CanaryRoleDeleteAttempts > 0;
            bool stillListed = mode == "canary-delete-still-listed" && CanaryRoleDeleteAttempts > 0;
            if (method == "GET" && path is ["api", "v1", "projects", "roles", var roleId])
            {
                if (hideFromScope) CanaryExactReadsAfterDelete++;
                if (stillListed && bearer == "observer" && roleId == canaryRole?.Id)
                {
                    CanaryCleanupWitnesses.Add("id-concealed");
                    return (404, new JsonObject());
                }
                var exact = roles.SingleOrDefault(r => r.Key.Id == roleId && projects.ContainsKey(r.Key.Project)).Value;
                if (exact is null) return (404, new JsonObject());
                var reply = exact.DeepClone().AsObject();
                if (mode == "canary-exact-disagreement") reply["name"] = "different-fixture-role";
                switch (mode)
                {
                    case "canary-policy-exact-inverted":
                        reply["permissions"]![0]!["inverted"] = true;
                        break;
                    case "canary-policy-wrong-subject":
                        reply["permissions"]![0]!["subject"] = "secret-folders";
                        break;
                    case "canary-policy-wrong-action":
                        reply["permissions"]![0]!["action"] = "edit";
                        break;
                    case "canary-policy-conditioned":
                        reply["permissions"]![0]!["conditions"] = new JsonObject { ["secretName"] = "other-witness" };
                        break;
                }
                return (200, Wrap("role", reply));
            }
            if (path[2] == "projects")
            {
                if (method == "GET" && path.Length == 3)
                {
                    string type = query("type");
                    JsonNode[] rows = projects.Values.Where(p => type.Length == 0 || Text(p, "type") == type)
                        .Select(p => p.DeepClone()).ToArray();
                    return (200, new JsonObject { ["projects"] = new JsonArray(rows), ["totalCount"] = rows.Length });
                }
                if (method == "POST" && path.Length == 3)
                {
                    string id = Guid.NewGuid().ToString();
                    JsonObject project = Base(id);
                    project["_id"] = id; project["orgId"] = Org; project["name"] = body["projectName"]!.DeepClone();
                    project["slug"] = body["slug"]!.DeepClone(); project["type"] = "secret-manager"; project["hasDeleteProtection"] = false;
                    project["environments"] = new JsonArray(); project["deletedEnvironments"] = new JsonArray();
                    projects[id] = project;
                    if (++ProjectCreates == 2 && mode is "contrast-uncertain" or "contrast-conflicting")
                    {
                        disputedProject = id;
                        if (mode == "contrast-uncertain") return (503, new JsonObject());
                        var conflicting = project.DeepClone().AsObject();
                        conflicting["id"] = ConflictingProjectId;
                        conflicting["_id"] = ConflictingProjectId;
                        return (200, Wrap("project", conflicting));
                    }
                    if (ProjectCreates == 2 && mode == "canary-delete-still-listed") deniedProjectId = id;
                    return (200, Wrap("project", project));
                }
                string idOrSlug = path[3] == "slug" ? path[4] : path[3];
                JsonObject? found = path[3] == "slug" ? projects.Values.SingleOrDefault(p => Text(p, "slug") == idOrSlug) :
                    projects.GetValueOrDefault(idOrSlug);
                if (found is null) return (404, new JsonObject());
                string projectId = Text(found, "id");
                if (path.Length > 4 && path[4] == "roles")
                {
                    if (method == "GET" && path.Length == 5)
                    {
                        JsonObject[] rows = roles.Where(r => r.Key.Project == projectId && !hideFromScope).Select(r =>
                        {
                            JsonObject row = r.Value.DeepClone().AsObject();
                            row.Remove("permissions");
                            return row;
                        }).ToArray();
                        if (stillListed && bearer == "observer" && canaryRole is { } owned && projectId == owned.Project &&
                            rows.Any(row => Text(row, "id") == owned.Id || Text(row, "slug") == owned.Slug))
                            CanaryCleanupWitnesses.Add("inventory-present");
                        return (200, new JsonObject { ["roles"] = new JsonArray(rows) });
                    }
                    if (method == "POST")
                    {
                        if (mode == "canary-create-lost-empty") return (503, new JsonObject());
                        if (mode == "canary-create-rejected") return (403, new JsonObject());
                        JsonObject role = Base(Guid.NewGuid().ToString());
                        foreach (var f in body) role[f.Key] = f.Value?.DeepClone();
                        role["projectId"] = projectId;
                        roles[(projectId, Text(role, "id"))] = role;
                        if (mode == "canary-delete-still-listed") canaryRole = (projectId, Text(role, "id"), Text(role, "slug"));
                        if (mode == "canary-create-lost") return (503, new JsonObject());
                        if (mode == "substituted-role")
                        {
                            var foreign = role.DeepClone().AsObject();
                            foreign["id"] = ForeignRoleId; foreign["slug"] = "unrelated";
                            roles[(projectId, ForeignRoleId)] = foreign;
                        }
                        if (mode == "canary-policy-extra")
                        {
                            var acknowledgement = Wrap("role", role);
                            role["permissions"]!.AsArray().Add(new JsonObject { ["subject"] = "secrets", ["action"] = "edit" });
                            return (200, acknowledgement);
                        }
                        return (200, Wrap("role", role));
                    }
                    if (hideFromScope && path[5] == "slug") return (404, new JsonObject());
                    if (stillListed && bearer == "observer" && method == "GET" && canaryRole is { } ownedRole &&
                        projectId == ownedRole.Project && path is [_, _, _, _, "roles", "slug", var slug] && slug == ownedRole.Slug)
                    {
                        CanaryCleanupWitnesses.Add("slug-concealed");
                        return (404, new JsonObject());
                    }
                    JsonObject? selectedRole = path[5] == "slug" ?
                        roles.Where(r => r.Key.Project == projectId && Text(r.Value, "slug") == path[6]).Select(r => r.Value).SingleOrDefault() :
                        roles.GetValueOrDefault((projectId, path[5]));
                    if (selectedRole is null) return (404, new JsonObject());
                    if (mode == "substituted-role" && path[5] == "slug" && CanaryAssignmentAttempts > 0)
                    {
                        if (!roles.ContainsKey((projectId, ForeignRoleId))) return (404, new JsonObject());
                        var foreign = selectedRole.DeepClone().AsObject();
                        foreign["id"] = ForeignRoleId;
                        return (200, Wrap("role", foreign));
                    }
                    if (method == "DELETE" && !hideFromScope && !stillListed) roles.Remove((projectId, Text(selectedRole, "id")));
                    if (mode == "canary-policy-slug-omitted" && method == "GET" && path[5] == "slug")
                    {
                        var reply = selectedRole.DeepClone().AsObject();
                        reply.Remove("permissions");
                        return (200, Wrap("role", reply));
                    }
                    return (200, Wrap("role", selectedRole));
                }
                if (path.Length > 4 && path[4] == "memberships")
                {
                    members[(projectId, path[^1])] = body["role"]?.GetValue<string>() ??
                        body["roles"]![0]!["role"]!.GetValue<string>();
                    JsonObject member = Base(Guid.NewGuid().ToString());
                    member["identityId"] = path[^1]; member["projectId"] = projectId;
                    return (200, Wrap("identityMembership", member));
                }
                if (path.Length > 4 && path[4] == "environments")
                {
                    JsonObject env = Base(Guid.NewGuid().ToString());
                    env["projectId"] = projectId; env["name"] = body["name"]!.DeepClone(); env["slug"] = body["slug"]!.DeepClone();
                    env["position"] = 1;
                    return (200, new JsonObject { ["projectId"] = projectId, ["environment"] = env });
                }
                if (method == "DELETE")
                {
                    if (projects.Remove(projectId)) ProjectDeletes++;
                    JsonObject deleted = (JsonObject)found.DeepClone();
                    deleted.Remove("_id"); deleted.Remove("environments"); deleted.Remove("deletedEnvironments");
                    return (200, Wrap("project", deleted));
                }
                return path[3] == "slug" ? (200, found.DeepClone()) : (200, Wrap("project", found));
            }
            if (path[2] == "secrets")
            {
                string project = method == "POST" ? Text(body, "projectId") : query("projectId");
                string secretKey = path[^1];
                string principal = materials.TryGetValue(key: bearer, value: out string? tokenId) ? Text(tokens[tokenId], "identityId") : "";
                bool issued = principal.Length != 0;
                bool AllowedByRole()
                {
                    if (!members.TryGetValue((project, principal), out string? role)) return false;
                    if (role is "viewer" or "admin") return true;
                    JsonObject? selectedRole = roles.Where(r => r.Key.Project == project &&
                        Text(r.Value, "slug") == role).Select(r => r.Value).SingleOrDefault();
                    return selectedRole?["permissions"]?.AsArray().Any(rule => rule?["subject"]?.GetValue<string>() == "secrets" &&
                        (rule["action"] is JsonArray actions ? actions.Any(a => a?.GetValue<string>() == "read") :
                            rule["action"]?.GetValue<string>() == "read")) == true;
                }
                bool allowed = bearer is "setup" or "observer" ||
                    issued && tokens[materials[bearer]]["isAccessTokenRevoked"]!.GetValue<bool>() == false &&
                    (AllowedByRole() || mode == "overgrant");
                if (!allowed) return (403, new JsonObject());
                if (method == "POST")
                {
                    string id = Guid.NewGuid().ToString();
                    JsonObject created = Base(id);
                    created["_id"] = id;
                    created["secretKey"] = secretKey;
                    created["secretValue"] = Text(body, "secretValue");
                    created["secretComment"] = body["secretComment"]?.DeepClone() ?? JsonValue.Create("");
                    created["secretValueHidden"] = false;
                    created["version"] = 1;
                    created["type"] = "shared";
                    created["workspace"] = project;
                    created["environment"] = Text(body, "environment");
                    created["secretPath"] = Text(body, "secretPath");
                    secrets[(project, secretKey)] = created;
                }
                return secrets.TryGetValue((project, secretKey), out JsonObject? secret)
                    ? (200, Wrap("secret", secret)) : (404, new JsonObject());
            }
            return (404, new JsonObject());
        }

        private (int, JsonNode) Authentication(string method, string[] path, JsonObject body, string bearer)
        {
            string strategy = path[3][..^"-auth".Length];
            if (strategy == "tls-cert" && TlsControl is not null)
            {
                if (bearer == "administrative" && method != "GET") administrativeConfigurations++;
                string identity = path[^1];
                var result = TlsControl.Configuration(method, identity, body, bearer);
                return method == "GET" && result.Item1 == 404 && identities.ContainsKey(identity)
                    ? (400, result.Item2) : result;
            }
            string Envelope() => "identity" + (strategy == "tls-cert" ? "TlsCert" : strategy == "alicloud" ? "AliCloud" :
                char.ToUpperInvariant(strategy[0]) + strategy[1..]) + "Auth";
            if (path[^1] == "login")
            {
                string? identity = body["identityId"]?.GetValue<string>();
                JsonObject? credential = null;
                if (strategy == "universal")
                {
                    identity = configurations.Where(c => c.Key.Strategy == strategy &&
                        Text(c.Value, "clientId") == Text(body, "clientId")).Select(c => c.Key.Identity).SingleOrDefault();
                    credential = credentials.Values.FirstOrDefault(c => Text(c, "identity") == identity &&
                        Text(c, "material") == Text(body, "clientSecret") && !c["isClientSecretRevoked"]!.GetValue<bool>());
                }
                bool correct = strategy == "universal" ? credential is not null :
                    new[] { "jwt", "iamRequestBody", "Signature", "password" }.Any(k => body[k]?.GetValue<string>() == "allowed") ||
                    body["headers"]?["authorization"]?.GetValue<string>() == "allowed";
                if (identity is null || !configurations.TryGetValue((identity, strategy), out JsonObject? config) ||
                    lockouts.Contains((identity, strategy))) return (403, new JsonObject());
                if (!correct)
                {
                    if (mode == "denied-revocation") RevokeExistingTokens(identity);
                    if (mode == "denied-replacement")
                    {
                        var previous = tokens.FirstOrDefault(t => Text(t.Value, "identityId") == identity);
                        if (previous.Value is not null)
                        {
                            var replacement = previous.Value.DeepClone().AsObject();
                            string replacementId = Guid.NewGuid().ToString();
                            replacement["id"] = replacementId;
                            tokens.Remove(previous.Key);
                            tokens[replacementId] = replacement;
                            ExistingTokenStateWasChanged = true;
                        }
                    }
                    if (config["lockoutEnabled"]?.GetValue<bool>() == true && config["lockoutThreshold"]?.GetValue<double>() == 1)
                        lockouts.Add((identity, strategy));
                    return (403, new JsonObject());
                }
                if (mode == "allowed-revocation") RevokeExistingTokens(identity);
                (JsonObject row, string material) = Issue(identity, strategy, config);
                bool selectedPolicy = config["accessTokenTTL"]!.GetValue<double>() == 600;
                if (selectedPolicy && mode == "issue-ttl") row["accessTokenTTL"] = 1;
                if (selectedPolicy && mode == "issue-max") row["accessTokenMaxTTL"] = 1;
                if (selectedPolicy && mode == "issue-limit") row["accessTokenNumUsesLimit"] = 1;
                return (200, new JsonObject
                {
                    ["accessToken"] = material,
                    ["tokenType"] = "Bearer",
                    ["expiresIn"] = selectedPolicy && mode == "issue-lifetime" ? JsonValue.Create(1) : config["accessTokenTTL"]!.DeepClone(),
                    ["accessTokenMaxTTL"] = config["accessTokenMaxTTL"]!.DeepClone()
                });
            }
            if (strategy == "token" && path[4] == "tokens")
            {
                string id = path[5];
                if (!tokens.TryGetValue(id, out JsonObject? found)) return (404, new JsonObject());
                if (path[^1] == "revoke") { found["isAccessTokenRevoked"] = true; return (200, new JsonObject { ["message"] = "revoked" }); }
                if (method == "PATCH" && body["name"] is not null) found["name"] = body["name"]!.DeepClone();
                return (200, Wrap("token", found));
            }
            string selected = path[5];
            if (path.Length > 6 && path[6] == "clear-lockouts")
            {
                bool deleted = lockouts.Remove((selected, strategy));
                return (200, new JsonObject { ["deleted"] = deleted ? 1 : 0 });
            }
            if (path.Length > 6 && path[6] == "tokens")
            {
                if (method == "GET") return (200, new JsonObject
                { ["tokens"] = new JsonArray(tokens.Values.Where(t => Text(t, "identityId") == selected).Select(t => t.DeepClone()).ToArray()) });
                if (!configurations.TryGetValue((selected, strategy), out JsonObject? config)) return (403, new JsonObject());
                (JsonObject row, string material) = Issue(identity: selected, strategy, config);
                row["name"] = body["name"]?.DeepClone();
                return (200, new JsonObject
                {
                    ["tokenData"] = row.DeepClone(),
                    ["accessToken"] = material,
                    ["tokenType"] = "Bearer",
                    ["expiresIn"] = config["accessTokenTTL"]!.DeepClone(),
                    ["accessTokenMaxTTL"] = config["accessTokenMaxTTL"]!.DeepClone()
                });
            }
            if (path.Length > 6 && path[6] == "client-secrets")
            {
                if (path.Length == 7 && method == "GET") return (200, new JsonObject
                { ["clientSecretData"] = new JsonArray(credentials.Values.Where(c => Text(c, "identity") == selected).Select(Credential).ToArray()) });
                if (path.Length == 7)
                {
                    if (!configurations.TryGetValue((selected, strategy), out JsonObject? config)) return (403, new JsonObject());
                    string id = Guid.NewGuid().ToString();
                    JsonObject credential = Base(id);
                    credential["identity"] = selected; credential["material"] = Guid.NewGuid().ToString("N");
                    credential["identityUAId"] = Text(config, "id"); credential["description"] = body["description"]?.DeepClone() ?? JsonValue.Create("");
                    credential["clientSecretPrefix"] = "fixture"; credential["clientSecretNumUses"] = 0;
                    credential["clientSecretNumUsesLimit"] = body["numUsesLimit"]?.DeepClone() ?? JsonValue.Create(1000);
                    credential["clientSecretTTL"] = body["ttl"]?.DeepClone() ?? JsonValue.Create(3600);
                    credential["isClientSecretRevoked"] = false;
                    credentials[id] = credential;
                    return (200, new JsonObject { ["clientSecretData"] = Credential(credential), ["clientSecret"] = Text(credential, "material") });
                }
                if (!credentials.TryGetValue(path[7], out JsonObject? existing)) return (404, new JsonObject());
                if (path[^1] == "revoke") existing["isClientSecretRevoked"] = true;
                return (200, new JsonObject { ["clientSecretData"] = Credential(existing) });
            }
            if (method == "POST")
            {
                JsonObject config = Base(Guid.NewGuid().ToString());
                config["identityId"] = selected; config["accessTokenTTL"] = 300; config["accessTokenMaxTTL"] = 1200;
                config["accessTokenNumUsesLimit"] = 1000;
                if (strategy is "universal" or "token" or "aws" or "azure" or "gcp" or "ldap" or "oci" or "jwt") config["accessTokenPeriod"] = 0;
                if (strategy == "universal")
                {
                    config["clientId"] = Guid.NewGuid().ToString("N"); config["lockoutEnabled"] = false;
                    config["lockoutThreshold"] = 5; config["lockoutDurationSeconds"] = 86400; config["lockoutCounterResetSeconds"] = 3600;
                }
                if (strategy is "aws" or "gcp" or "alicloud" or "oci") config["type"] = strategy == "gcp" ? "iam" : strategy;
                if (strategy == "jwt") config["publicKeys"] = new JsonArray();
                foreach (var field in body) config[field.Key] = field.Value?.DeepClone();
                if (strategy == "ldap") config.Remove("bindPass");
                configurations[(selected, strategy)] = config;
            }
            if (!configurations.TryGetValue((selected, strategy), out JsonObject? configuration))
                return (method == "GET" && identities.ContainsKey(selected) ? 400 : 404, new JsonObject());
            if (method == "PATCH") foreach (var field in body) configuration[field.Key] = field.Value?.DeepClone();
            if (bearer == "administrative" && method != "GET") administrativeConfigurations++;
            JsonObject response = (JsonObject)configuration.DeepClone();
            if (strategy == "ldap" && method != "GET") { response.Remove("bindDN"); response.Remove("ldapCaCertificate"); }
            if (strategy == "ldap" && method == "GET") response["bindDN"] = "owned-bind";
            if (mode == "wrong-coordinate" && bearer == "administrative") response["identityId"] = Admin;
            if (mode == "drift" && bearer == "observer") response["accessTokenTTL"] = 999;
            if (method == "DELETE")
            {
                configurations.Remove((selected, strategy));
                if (strategy is "jwt" or "oidc" or "kubernetes")
                    foreach (string field in new[] { "caCert", "jwksCaCert", "publicKeys", "tokenReviewerJwt" }) response.Remove(field);
            }
            return (200, new JsonObject { [Envelope()] = response });
        }

        private void RevokeExistingTokens(string identity)
        {
            foreach (var token in tokens.Values.Where(t => Text(t, "identityId") == identity &&
                t["isAccessTokenRevoked"]?.GetValue<bool>() == false))
            {
                token["isAccessTokenRevoked"] = true;
                ExistingTokenStateWasChanged = true;
            }
        }

        private (JsonObject, string) Issue(string identity, string strategy, JsonObject config)
        {
            string id = Guid.NewGuid().ToString(), material = "issued-" + Guid.NewGuid().ToString("N");
            JsonObject row = Base(id);
            row["identityId"] = identity; row["authMethod"] = strategy + "-auth"; row["isAccessTokenRevoked"] = false;
            foreach (string field in new[] { "accessTokenTTL", "accessTokenMaxTTL", "accessTokenNumUsesLimit", "accessTokenPeriod" })
                if (config[field] is not null) row[field] = config[field]!.DeepClone();
            row["accessTokenNumUses"] = 0;
            tokens[id] = row; materials[material] = id;
            return (row, material);
        }

        private static JsonNode Credential(JsonObject credential)
        {
            JsonObject copy = (JsonObject)credential.DeepClone();
            copy.Remove("identity"); copy.Remove("material");
            return copy;
        }
        private static JsonNode IdentityMembership(JsonObject identity) => IdentityMembership(identity, detailed: false);
        private static JsonNode IdentityMembership(JsonObject identity, bool detailed)
        {
            JsonObject row = Base(Text(identity, "id"));
            row["identityId"] = Text(identity, "id"); row["orgId"] = Org; row["role"] = "member";
            var nested = new JsonObject
            {
                ["id"] = Text(identity, "id"),
                ["name"] = Text(identity, "name"),
                ["authMethods"] = identity["authMethods"]!.DeepClone(),
                ["hasDeleteProtection"] = false
            };
            if (detailed)
            {
                nested["orgId"] = Org;
                nested["activeLockoutAuthMethods"] = identity["activeLockoutAuthMethods"]!.DeepClone();
                row["metadata"] = new JsonArray();
            }
            row["identity"] = nested;
            return row;
        }
        private static JsonObject Base(string id) => new() { ["id"] = id, ["createdAt"] = Date, ["updatedAt"] = Date };
        private static string Text(JsonObject value, string field) => value[field]!.GetValue<string>();
        private static JsonObject Wrap(string name, JsonObject value) => new() { [name] = value.DeepClone() };
        public ValueTask DisposeAsync() => server.DisposeAsync();
    }
}

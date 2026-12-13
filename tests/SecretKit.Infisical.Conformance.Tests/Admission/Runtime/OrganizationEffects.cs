using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal static class OrganizationEffects
{
    internal static void Register(NativeCaseRegistry registry, NativeEnvironment env,
        IReadOnlyList<NativeCaseDefinition> expected)
    {
        InfisicalImportPolicyFamilies.Add(registry, env, expected, "i.runtime.InfisicalClient.CreateEnvironmentAsync",
            "SecretKit.Infisical.InfisicalPolicyClient.CreateEnvironmentAsync(SecretKit.Core.SecretReference,System.String,SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Core.MutationReceipt,System.Nullable<System.Double>,System.Threading.CancellationToken)",
            ["position.omitted", "position.value"], true,
            (d, p, t) => EnvironmentAsync(env, d, p, t));
        InfisicalImportPolicyFamilies.Add(registry, env, expected, "i.runtime.InfisicalClient.CreateFolderAsync",
            "SecretKit.Infisical.InfisicalPolicyClient.CreateFolderAsync(SecretKit.Core.SecretReference,SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Core.MutationReceipt,System.String,System.Threading.CancellationToken)",
            ["description.omitted", "description.value"], true,
            (d, p, t) => FolderAsync(env, d, p, t));
        InfisicalImportPolicyFamilies.Add(registry, env, expected, "i.runtime.InfisicalClient.CreateTagAsync",
            "SecretKit.Infisical.InfisicalPolicyClient.CreateTagAsync(SecretKit.Core.SecretReference,System.String,SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)",
            ["input.target-color"], true,
            (d, p, t) => TagAsync(env, d, p, t));
        InfisicalImportPolicyFamilies.Add(registry, env, expected, "i.runtime.InfisicalClient.DeleteEnvironmentAsync",
            "SecretKit.Infisical.InfisicalPolicyClient.DeleteEnvironmentAsync(SecretKit.Core.SecretReference,SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Core.MutationReceipt,System.Boolean,System.Threading.CancellationToken)",
            ["hardDelete.false", "hardDelete.true"], true,
            (d, p, t) => EnvironmentAsync(env, d, p, t));
        InfisicalImportPolicyFamilies.Add(registry, env, expected, "i.runtime.InfisicalClient.DeleteFolderAsync",
            "SecretKit.Infisical.InfisicalPolicyClient.DeleteFolderAsync(SecretKit.Core.SecretReference,SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Core.MutationReceipt,System.Boolean,System.Threading.CancellationToken)",
            ["forceDelete.false", "forceDelete.true", "selector.id", "selector.name"], true,
            (d, p, t) => FolderAsync(env, d, p, t));
        InfisicalImportPolicyFamilies.Add(registry, env, expected, "i.runtime.InfisicalClient.DeleteTagAsync",
            "SecretKit.Infisical.InfisicalPolicyClient.DeleteTagAsync(SecretKit.Core.SecretReference,SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)",
            ["input.target"], true,
            (d, p, t) => TagAsync(env, d, p, t));
        InfisicalImportPolicyFamilies.Add(registry, env, expected, "i.runtime.InfisicalClient.GetEnvironmentAsync",
            "SecretKit.Infisical.InfisicalInventoryClient.GetEnvironmentAsync(SecretKit.Core.SecretReference,System.Threading.CancellationToken)",
            ["selector.Id", "selector.Slug"], false,
            (d, p, t) => EnvironmentAsync(env, d, p, t));
        InfisicalImportPolicyFamilies.Add(registry, env, expected, "i.runtime.InfisicalClient.GetFolderAsync",
            "SecretKit.Infisical.InfisicalInventoryClient.GetFolderAsync(SecretKit.Core.SecretReference,System.Threading.CancellationToken)",
            ["selector.exact"], false,
            (d, p, t) => FolderAsync(env, d, p, t));
        InfisicalImportPolicyFamilies.Add(registry, env, expected, "i.runtime.InfisicalClient.GetTagAsync",
            "SecretKit.Infisical.InfisicalInventoryClient.GetTagAsync(SecretKit.Core.SecretReference,System.Threading.CancellationToken)",
            ["selector.Id", "selector.Slug"], false,
            (d, p, t) => TagAsync(env, d, p, t));
        InfisicalImportPolicyFamilies.Add(registry, env, expected, "i.runtime.InfisicalClient.ListFoldersAsync",
            "SecretKit.Infisical.InfisicalInventoryClient.ListFoldersAsync(SecretKit.Core.SecretReference,System.Int32,System.Boolean,System.Nullable<System.DateTimeOffset>,System.Threading.CancellationToken)",
            ["recursive.false", "recursive.true", "lastSecretModified.omitted", "lastSecretModified.value"], false,
            (d, p, t) => FolderAsync(env, d, p, t));
        InfisicalImportPolicyFamilies.Add(registry, env, expected, "i.runtime.InfisicalClient.ListTagsAsync",
            "SecretKit.Infisical.InfisicalInventoryClient.ListTagsAsync(SecretKit.Core.SecretReference,System.Int32,System.Threading.CancellationToken)",
            ["collection.bounded"], false,
            (d, p, t) => TagAsync(env, d, p, t));
        InfisicalImportPolicyFamilies.Add(registry, env, expected, "i.runtime.InfisicalClient.MoveFolderAsync",
            "SecretKit.Infisical.InfisicalPolicyClient.MoveFolderAsync(SecretKit.Core.SecretReference,SecretKit.Infisical.InfisicalFolderAddress,SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)",
            ["input.target-destination"], true,
            (d, p, t) => FolderAsync(env, d, p, t));
        InfisicalImportPolicyFamilies.Add(registry, env, expected, "i.runtime.InfisicalClient.RestoreEnvironmentAsync",
            "SecretKit.Infisical.InfisicalPolicyClient.RestoreEnvironmentAsync(SecretKit.Core.SecretReference,SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)",
            ["input.target"], true,
            (d, p, t) => EnvironmentAsync(env, d, p, t));
        InfisicalImportPolicyFamilies.Add(registry, env, expected, "i.runtime.InfisicalClient.UpdateEnvironmentAsync",
            "SecretKit.Infisical.InfisicalPolicyClient.UpdateEnvironmentAsync(SecretKit.Core.SecretReference,SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Core.MutationReceipt,System.String,System.String,System.Nullable<System.Double>,System.Threading.CancellationToken)",
            ["name.omitted", "name.value", "slug.omitted", "slug.value", "position.omitted", "position.value"], true,
            (d, p, t) => EnvironmentAsync(env, d, p, t));
        InfisicalImportPolicyFamilies.Add(registry, env, expected, "i.runtime.InfisicalClient.UpdateFolderAsync",
            "SecretKit.Infisical.InfisicalPolicyClient.UpdateFolderAsync(SecretKit.Core.SecretReference,SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Core.MutationReceipt,System.String,System.Boolean,System.Threading.CancellationToken)",
            ["description.omitted", "description.value", "clearDescription.false", "clearDescription.true"], true,
            (d, p, t) => FolderAsync(env, d, p, t));
        InfisicalImportPolicyFamilies.Add(registry, env, expected, "i.runtime.InfisicalClient.UpdateFoldersAsync",
            "SecretKit.Infisical.InfisicalPolicyClient.UpdateFoldersAsync(SecretKit.Core.SecretReference,System.Collections.Generic.IReadOnlyList<SecretKit.Infisical.InfisicalFolderUpdate>,SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)",
            ["description.omitted", "description.null", "description.value", "result.all-selected", "result.partial"], true,
            (d, p, t) => FolderAsync(env, d, p, t));
        InfisicalImportPolicyFamilies.Add(registry, env, expected, "i.runtime.InfisicalClient.UpdateTagAsync",
            "SecretKit.Infisical.InfisicalPolicyClient.UpdateTagAsync(SecretKit.Core.SecretReference,System.String,System.String,SecretKit.Infisical.InfisicalNativeAuthority,SecretKit.Core.MutationReceipt,System.Threading.CancellationToken)",
            ["input.target-slug-color"], true,
            (d, p, t) => TagAsync(env, d, p, t));
    }

    internal sealed record OrganizationInput(StaticFixtureInput Fixture, string? Description,
        bool ClearDescription, double? Position, string? Name, bool RenameSlug, bool ForceDelete,
        bool HardDelete, bool Recursive, DateTimeOffset? LastSecretModified, int MaximumItems,
        bool ExpectedApplied, bool PartialBatch, bool[]? BatchApplied = null, string? OrganizationId = null)
    {
        public override string ToString() => "[OrganizationInput]";
    }

    private static OrganizationInput Input(NativeEnvironment env, NativeCaseDefinition d, NativeCaseProbe p)
    {
        OrganizationInput i = InfisicalStaticFamilies.Input<OrganizationInput>(env, "C08-IR-Organization", d);
        if (i.Fixture is null || i.Fixture.Seeds is null)
            throw new NativeCaseFailureException("missing-input");
        string v = d.Key.Variant;
        p.Contract(i.MaximumItems is >= 1 and <= 1000 &&
            (!InfisicalImportPolicyFamilies.Denied(d) || !i.ExpectedApplied) &&
            (InfisicalImportPolicyFamilies.Interrupted(d) || InfisicalImportPolicyFamilies.Denied(d) ||
                i.ExpectedApplied), NativeFailure.MissingInput);
        foreach ((string field, bool supplied) in new[] { ("description", i.Description is not null),
            ("position", i.Position is not null), ("name", i.Name is not null),
            ("slug", i.RenameSlug), ("lastSecretModified", i.LastSecretModified is not null) })
        {
            p.Contract(v != field + ".omitted" || !supplied, NativeFailure.MissingInput);
            p.Contract(v != field + ".value" || supplied, NativeFailure.MissingInput);
        }
        p.Contract(v != "description.null" || i.ClearDescription, NativeFailure.MissingInput);
        foreach ((string field, bool value) in new[] { ("clearDescription", i.ClearDescription),
            ("forceDelete", i.ForceDelete), ("hardDelete", i.HardDelete), ("recursive", i.Recursive) })
            p.Contract(v != field + ".true" || value, NativeFailure.MissingInput);
        foreach ((string field, bool value) in new[] { ("clearDescription", i.ClearDescription),
            ("forceDelete", i.ForceDelete), ("hardDelete", i.HardDelete), ("recursive", i.Recursive) })
            p.Contract(v != field + ".false" || !value, NativeFailure.MissingInput);
        p.Contract(v != "result.partial" || i.PartialBatch, NativeFailure.MissingInput);
        p.Contract(v != "result.all-selected" || !i.PartialBatch, NativeFailure.MissingInput);
        p.Contract(!i.PartialBatch || i.BatchApplied is { Length: 2 }, NativeFailure.MissingInput);
        // Environment absence is witnessed through the project's complete environment inventory.
        p.Contract(!d.Key.Operation.Contains("Environment", StringComparison.Ordinal) ||
            !string.IsNullOrWhiteSpace(i.OrganizationId), NativeFailure.MissingInput);
        return i;
    }

    private static async ValueTask EnvironmentAsync(NativeEnvironment env, NativeCaseDefinition d,
        NativeCaseProbe p, CancellationToken token)
    {
        OrganizationInput i = Input(env, d, p);
        await using var f = new StaticOwnedFixture(env, i.Fixture, p, d.Key.Scope);
        await f.InitializeAsync(token);
        string slug = "sk-" + Guid.NewGuid().ToString("N");
        string renamed = "sk-" + Guid.NewGuid().ToString("N");
        string? id = null;
        InfisicalEnvironment? verified = null;
        bool create = d.Key.Operation.EndsWith(".CreateEnvironmentAsync", StringComparison.Ordinal);
        bool get = d.Key.Operation.EndsWith(".GetEnvironmentAsync", StringComparison.Ordinal);
        bool update = d.Key.Operation.EndsWith(".UpdateEnvironmentAsync", StringComparison.Ordinal);
        bool delete = d.Key.Operation.EndsWith(".DeleteEnvironmentAsync", StringComparison.Ordinal);
        bool restore = !create && !get && !update && !delete;
        SecretReference Target(InfisicalConnection c, bool bySlug = false) => new(c.Authority,
            new InfisicalEnvironmentAddress(i.Fixture.ProjectId, bySlug || id is null ? slug : id,
                bySlug || id is null ? InfisicalOrganizationSelector.Slug : InfisicalOrganizationSelector.Id));
        InfisicalNativeAuthority Authority(InfisicalConnection c, NativeIdentityRole role) =>
            new(c.Authority, env.Tokens(role), i.Fixture.ProjectId);
        // The runtime API has no environment inventory: the observer's project read lists every live and
        // soft-deleted environment, so absence needs a concealed exact read and an omission from both.
        async ValueTask<SecretOutcome<ProjectSummary>> ProjectAsync(CancellationToken t)
        {
            ManagementClient management = env.CreateManagementClient();
            ManagementAuthority authority = env.CreateManagementAuthority(management, NativeIdentityRole.Observer,
                i.OrganizationId!, i.Fixture.ProjectId);
            using var request = ProjectOperations.GetProject(i.OrganizationId!, i.Fixture.ProjectId);
            return await management.ExecuteAsync(request, authority,
                authority.IssueGrant(request.OperationId, new ManagementTarget(i.OrganizationId!, i.Fixture.ProjectId)),
                cancellationToken: t);
        }
        bool Related(string environmentId, string environmentSlug) =>
            environmentId == id || environmentSlug == slug || i.RenameSlug && environmentSlug == renamed;
        bool MatchesLive(SecretOutcome<InfisicalEnvironment> read, string expectedSlug, string expectedName,
            double? position) =>
            read.IsSuccess && (id is null || read.Value.Id == id) && read.Value.ProjectId == i.Fixture.ProjectId &&
            read.Value.Slug == expectedSlug && read.Value.Name == expectedName &&
            (position is null || read.Value.Position == position) &&
            read.Value.SoftDeletedAt is null && read.Value.DeleteAfter is null;
        async ValueTask<EnvironmentConcealedState> ConcealedStateAsync(
            SecretOutcome<InfisicalEnvironment> exact, CancellationToken t)
        {
            if (!AbsenceWitness.Concealed(exact)) return EnvironmentConcealedState.Unverified;
            SecretOutcome<ProjectSummary> project = await ProjectAsync(t);
            if (!project.IsSuccess || project.Value.Id != i.Fixture.ProjectId ||
                project.Value.Environments is not { IsPresent: true, IsNull: false } ||
                project.Value.DeletedEnvironments is not { IsPresent: true, IsNull: false } ||
                project.Value.Environments.Value.Any(e => Related(e.Id, e.Slug)))
                return EnvironmentConcealedState.Unverified;

            var deleted = project.Value.DeletedEnvironments.Value.Where(e => Related(e.Id, e.Slug)).ToArray();
            if (deleted.Length == 0) return EnvironmentConcealedState.Absent;
            return deleted.Length == 1 && verified is not null && deleted[0].Id == id &&
                deleted[0].Name == verified.Name && deleted[0].Slug == verified.Slug &&
                !string.IsNullOrWhiteSpace(deleted[0].SoftDeletedAt) && !string.IsNullOrWhiteSpace(deleted[0].DeleteAfter)
                ? EnvironmentConcealedState.SoftDeleted : EnvironmentConcealedState.Unverified;
        }
        try
        {
            if (!create)
            {
                SecretReference seed = Target(f.Setup);
                var receipt = f.Setup.CreateReceipt(seed);
                SecretOutcome<InfisicalEnvironment> result = await new InfisicalPolicyClient(f.Setup).CreateEnvironmentAsync(seed,
                    "seed", Authority(f.Setup, NativeIdentityRole.Setup), receipt, 1, token);
                p.Contract(result.IsSuccess && receipt.Evidence == DispatchEvidence.Applied, NativeFailure.MissingPrerequisite);
                id = result.Value.Id;
                SecretOutcome<InfisicalEnvironment> initial = await new InfisicalInventoryClient(f.Observer).GetEnvironmentAsync(Target(f.Observer), token);
                p.Contract(MatchesLive(initial, slug, "seed", 1), NativeFailure.ObserverUnavailable);
                verified = initial.Value;
                if (!get && !update && !delete)
                {
                    SecretReference soft = Target(f.Setup);
                    var softReceipt = f.Setup.CreateReceipt(soft);
                    var softResult = await new InfisicalPolicyClient(f.Setup).DeleteEnvironmentAsync(soft,
                        Authority(f.Setup, NativeIdentityRole.Setup), softReceipt, cancellationToken: token);
                    p.Contract(softResult.IsSuccess && softReceipt.Evidence == DispatchEvidence.Applied,
                        NativeFailure.MissingPrerequisite);
                    var softObserved = await new InfisicalInventoryClient(f.Observer).GetEnvironmentAsync(Target(f.Observer), token);
                    p.Contract(await ConcealedStateAsync(softObserved, token) == EnvironmentConcealedState.SoftDeleted,
                        NativeFailure.ObserverUnavailable);
                }
            }
            bool denied = InfisicalImportPolicyFamilies.Denied(d);
            InfisicalConnection c = denied ? f.Denied : f.Runtime;
            bool bySlug = get && d.Key.Variant == "selector.Slug";
            SecretReference target = Target(c, bySlug);
            var receiptMain = c.CreateReceipt(target);
            string path = "/api/v1/projects/" + Uri.EscapeDataString(i.Fixture.ProjectId) + "/environments" +
                (create ? "" : bySlug ? "/slug/" + slug : "/" + id) +
                (!create && !get && !update && !delete ? "/restore" : "");
            StaticDispatch<InfisicalEnvironment> dispatch = await InfisicalImportPolicyFamilies.DispatchAsync(env,
                d, p, path, get ? "GET" : create || !update && !delete ? "POST" : update ? "PATCH" : "DELETE",
                ct => create ? new InfisicalPolicyClient(c).CreateEnvironmentAsync(target, i.Name ?? "created",
                    Authority(c, denied ? NativeIdentityRole.Denied : NativeIdentityRole.Runtime), receiptMain, i.Position, ct) :
                    get ? new InfisicalInventoryClient(c).GetEnvironmentAsync(target, ct) :
                    update ? new InfisicalPolicyClient(c).UpdateEnvironmentAsync(target, Authority(c, denied ? NativeIdentityRole.Denied : NativeIdentityRole.Runtime),
                        receiptMain, i.Name, i.RenameSlug ? renamed : null, i.Position, ct) :
                    delete ? new InfisicalPolicyClient(c).DeleteEnvironmentAsync(target, Authority(c, denied ? NativeIdentityRole.Denied : NativeIdentityRole.Runtime),
                        receiptMain, i.HardDelete, ct) :
                    new InfisicalPolicyClient(c).RestoreEnvironmentAsync(target, Authority(c, denied ? NativeIdentityRole.Denied : NativeIdentityRole.Runtime),
                        receiptMain, ct), token);
            InfisicalEnvironment? acknowledged = null;
            if (create && receiptMain.Evidence == DispatchEvidence.Applied && dispatch.Outcome is { IsSuccess: true } created)
            {
                acknowledged = created.Value;
                id = acknowledged.Id;
            }
            InfisicalImportPolicyFamilies.Result(dispatch, get ? null : receiptMain,
                denied ? SecretErrorCategory.Denied : null,
                InfisicalImportPolicyFamilies.Interrupted(d) ? DispatchEvidence.PossiblyDispatched :
                    denied ? DispatchEvidence.Rejected : DispatchEvidence.Applied, p);
            string expectedSlug = update && i.ExpectedApplied && i.RenameSlug ? renamed : slug;
            var observerTarget = new SecretReference(f.Observer.Authority, new InfisicalEnvironmentAddress(
                i.Fixture.ProjectId, id ?? expectedSlug, id is null ?
                    InfisicalOrganizationSelector.Slug : InfisicalOrganizationSelector.Id));
            var observed = await new InfisicalInventoryClient(f.Observer).GetEnvironmentAsync(observerTarget, token);
            bool absent = create && !i.ExpectedApplied || delete && i.HardDelete && i.ExpectedApplied;
            bool softDeleted = delete && !i.HardDelete && i.ExpectedApplied ||
                !create && !get && !update && !delete && !i.ExpectedApplied;
            string expectedName = i.ExpectedApplied && (create || update) ?
                i.Name ?? (create ? "created" : "seed") : "seed";
            // Restore chooses a native position; the acknowledgement is checked against the independent read below.
            double? expectedPosition = restore ? null : create && i.ExpectedApplied ? i.Position :
                i.ExpectedApplied && update ? i.Position ?? 1 : 1;
            bool live = !absent && !softDeleted && MatchesLive(observed, expectedSlug, expectedName, expectedPosition);
            // Slug-only observation may prove an effect, but cannot confer cleanup ownership.
            if (live && (verified is not null || acknowledged is not null && acknowledged.Position == observed.Value.Position))
                verified = observed.Value;
            bool matched = absent ? await ConcealedStateAsync(observed, token) == EnvironmentConcealedState.Absent :
                softDeleted ? await ConcealedStateAsync(observed, token) == EnvironmentConcealedState.SoftDeleted : live;
            p.Effect(matched ? NativeObservation.Matched : NativeObservation.Mismatched);
            if ((get || restore) && dispatch.Outcome is { IsSuccess: true } read)
                p.Contract(observed.IsSuccess && read.Value.Id == observed.Value.Id &&
                    read.Value.Slug == observed.Value.Slug && read.Value.Name == observed.Value.Name &&
                    read.Value.Position == observed.Value.Position, NativeFailure.ContractMismatch);
            if (create && dispatch.Outcome is { IsSuccess: true } createdResult)
                p.Contract(observed.IsSuccess && createdResult.Value.Position == observed.Value.Position,
                    NativeFailure.ContractMismatch);
        }
        finally
        {
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            bool clean = false;
            try
            {
                var found = await new InfisicalInventoryClient(f.Observer).GetEnvironmentAsync(Target(f.Observer), cleanup.Token);
                var state = await ConcealedStateAsync(found, cleanup.Token);
                clean = state == EnvironmentConcealedState.Absent;
                if (id is not null && verified is not null &&
                    (MatchesLive(found, verified.Slug, verified.Name, verified.Position) ||
                        state == EnvironmentConcealedState.SoftDeleted))
                {
                    var owned = Target(f.Administrative);
                    var r = f.Administrative.CreateReceipt(owned);
                    var removed = await new InfisicalPolicyClient(f.Administrative).DeleteEnvironmentAsync(owned,
                        Authority(f.Administrative, NativeIdentityRole.Administrative), r, true, cleanup.Token);
                    var gone = await new InfisicalInventoryClient(f.Observer).GetEnvironmentAsync(Target(f.Observer), cleanup.Token);
                    clean = (removed.IsSuccess || AbsenceWitness.Concealed(removed)) &&
                        await ConcealedStateAsync(gone, cleanup.Token) == EnvironmentConcealedState.Absent;
                }
            }
            catch (Exception) { /* Unverified cleanup must not replace the primary failure. */ }
            if (!clean)
            {
                env.ConfirmPrerequisite(d.Key.Scope, "approved-sandbox-cleanup", NativeObservation.Mismatched);
                p.MarkCleanupIncomplete();
            }
        }
    }

    private enum EnvironmentConcealedState { Unverified, Absent, SoftDeleted }

    private static async ValueTask TagAsync(NativeEnvironment env, NativeCaseDefinition d,
        NativeCaseProbe p, CancellationToken token)
    {
        OrganizationInput i = Input(env, d, p);
        await using var f = new StaticOwnedFixture(env, i.Fixture, p, d.Key.Scope);
        await f.InitializeAsync(token);
        string slug = "sk-" + Guid.NewGuid().ToString("N"), renamed = "sk-" + Guid.NewGuid().ToString("N");
        string? id = null;
        string color = "#123456";
        bool create = d.Key.Operation.EndsWith(".CreateTagAsync", StringComparison.Ordinal);
        bool update = d.Key.Operation.EndsWith(".UpdateTagAsync", StringComparison.Ordinal);
        bool delete = d.Key.Operation.EndsWith(".DeleteTagAsync", StringComparison.Ordinal);
        bool list = d.Key.Operation.EndsWith(".ListTagsAsync", StringComparison.Ordinal);
        var observer = new InfisicalInventoryClient(f.Observer);
        bool verified = false;
        bool Matches(SecretOutcome<InfisicalTag> read, string expectedSlug, string expectedColor) =>
            id is not null && read.IsSuccess && read.Value.Id == id &&
            read.Value.Slug == expectedSlug && read.Value.Color == expectedColor;
        SecretReference Target(InfisicalConnection c, bool bySlug = false, bool collection = false) =>
            new(c.Authority, new InfisicalTagAddress(i.Fixture.ProjectId, collection ? null : bySlug || id is null ? slug : id,
                bySlug || id is null ? InfisicalOrganizationSelector.Slug : InfisicalOrganizationSelector.Id));
        InfisicalNativeAuthority Authority(InfisicalConnection c, NativeIdentityRole role) =>
            new(c.Authority, env.Tokens(role), i.Fixture.ProjectId);
        async ValueTask<bool> TagAbsentAsync(SecretOutcome<InfisicalTag> exact, CancellationToken t)
        {
            if (!AbsenceWitness.Concealed(exact)) return false;
            var inventory = await observer.ListTagsAsync(Target(f.Observer, collection: true), cancellationToken: t);
            return AbsenceWitness.Omits(inventory, new(id, slug, tag => tag.Id, tag => tag.Slug)) &&
                (!update || AbsenceWitness.Omits(inventory, new(null, renamed, tag => tag.Id, tag => tag.Slug)));
        }
        try
        {
            if (!create)
            {
                var seed = Target(f.Setup);
                var r = f.Setup.CreateReceipt(seed);
                var result = await new InfisicalPolicyClient(f.Setup).CreateTagAsync(seed, color, Authority(f.Setup, NativeIdentityRole.Setup), r, token);
                p.Contract(result.IsSuccess && r.Evidence == DispatchEvidence.Applied, NativeFailure.MissingPrerequisite);
                id = result.Value.Id;
                var initial = await observer.GetTagAsync(Target(f.Observer), token);
                verified = Matches(initial, slug, color);
                p.Contract(verified, NativeFailure.ObserverUnavailable);
            }
            bool denied = InfisicalImportPolicyFamilies.Denied(d);
            InfisicalConnection c = denied ? f.Denied : f.Runtime;
            bool bySlug = d.Key.Variant == "selector.Slug";
            var target = Target(c, bySlug, list);
            var receipt = c.CreateReceipt(target);
            string path = "/api/v1/projects/" + Uri.EscapeDataString(i.Fixture.ProjectId) + "/tags" +
                (create || list ? "" : bySlug ? "/slug/" + slug : "/" + id);
            if (list)
            {
                var dispatch = await InfisicalImportPolicyFamilies.DispatchAsync(env, d, p, path, "GET",
                    ct => new InfisicalInventoryClient(c).ListTagsAsync(target, i.MaximumItems, ct), token);
                InfisicalImportPolicyFamilies.Result(dispatch, null,
                    denied ? SecretErrorCategory.Denied : null, default, p);
                if (dispatch.Outcome is { IsSuccess: true } result)
                    p.Contract(result.Value.IsComplete &&
                        result.Value.Items.Select(t => t.Id).Distinct().Count() == result.Value.Items.Count &&
                        result.Value.Items.Count(t => t.Id == id && t.Slug == slug && t.Color == color) == 1,
                        NativeFailure.ObserverUnavailable);
            }
            else
            {
                var dispatch = await InfisicalImportPolicyFamilies.DispatchAsync(env, d, p, path,
                    create ? "POST" : update ? "PATCH" : delete ? "DELETE" : "GET",
                    ct => create ? new InfisicalPolicyClient(c).CreateTagAsync(target, color,
                        Authority(c, denied ? NativeIdentityRole.Denied : NativeIdentityRole.Runtime), receipt, ct) :
                        update ? new InfisicalPolicyClient(c).UpdateTagAsync(target, renamed, "#654321",
                            Authority(c, denied ? NativeIdentityRole.Denied : NativeIdentityRole.Runtime), receipt, ct) :
                        delete ? new InfisicalPolicyClient(c).DeleteTagAsync(target, Authority(c, denied ? NativeIdentityRole.Denied : NativeIdentityRole.Runtime), receipt, ct) :
                        new InfisicalInventoryClient(c).GetTagAsync(target, ct), token);
                InfisicalImportPolicyFamilies.Result(dispatch, create || update || delete ? receipt : null,
                    denied ? SecretErrorCategory.Denied : null,
                    InfisicalImportPolicyFamilies.Interrupted(d) ? DispatchEvidence.PossiblyDispatched :
                        denied ? DispatchEvidence.Rejected : DispatchEvidence.Applied, p);
                if (create && receipt.Evidence == DispatchEvidence.Applied && dispatch.Outcome is { IsSuccess: true } result)
                    id = result.Value.Id;
                if (!create && !update && !delete && dispatch.Outcome is { IsSuccess: true } read)
                    p.Contract(read.Value.Id == id && read.Value.Slug == slug && read.Value.Color == color,
                        NativeFailure.ContractMismatch);
            }
            var observed = await observer.GetTagAsync(Target(f.Observer), token);
            bool absent = create && !i.ExpectedApplied || delete && i.ExpectedApplied;
            bool matches = !absent && Matches(observed, update && i.ExpectedApplied ? renamed : slug,
                update && i.ExpectedApplied ? "#654321" : color);
            verified |= matches;
            p.Effect((absent ? await TagAbsentAsync(observed, token) : matches)
                ? NativeObservation.Matched : NativeObservation.Mismatched);
        }
        finally
        {
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            bool clean = false;
            try
            {
                var found = await observer.GetTagAsync(Target(f.Observer), cleanup.Token);
                if (verified && (Matches(found, slug, color) || update && Matches(found, renamed, "#654321")))
                {
                    var owned = Target(f.Administrative);
                    var removed = await new InfisicalPolicyClient(f.Administrative).DeleteTagAsync(owned,
                        Authority(f.Administrative, NativeIdentityRole.Administrative), f.Administrative.CreateReceipt(owned), cleanup.Token);
                    var gone = await observer.GetTagAsync(Target(f.Observer), cleanup.Token);
                    clean = (removed.IsSuccess || AbsenceWitness.Concealed(removed)) &&
                        await TagAbsentAsync(gone, cleanup.Token);
                }
                else clean = await TagAbsentAsync(found, cleanup.Token);
            }
            catch (Exception) { /* Unverified cleanup must not replace the primary failure. */ }
            if (!clean)
            {
                env.ConfirmPrerequisite(d.Key.Scope, "approved-sandbox-cleanup", NativeObservation.Mismatched);
                p.MarkCleanupIncomplete();
            }
        }
    }

    private static async ValueTask FolderAsync(NativeEnvironment env, NativeCaseDefinition d,
        NativeCaseProbe p, CancellationToken token)
    {
        OrganizationInput i = Input(env, d, p);
        await using var f = new StaticOwnedFixture(env, i.Fixture, p, d.Key.Scope);
        try
        {
            await f.InitializeAsync(token);
            await ExerciseFolderAsync(env, d, p, f, i, token);
        }
        catch
        {
            // Parent teardown is recursive. A failed child check cannot authorize it.
            f.RetainForRecovery();
            throw;
        }
    }

    private static async ValueTask ExerciseFolderAsync(NativeEnvironment env, NativeCaseDefinition d,
        NativeCaseProbe p, StaticOwnedFixture f, OrganizationInput i, CancellationToken token)
    {
        bool create = d.Key.Operation.EndsWith(".CreateFolderAsync", StringComparison.Ordinal);
        bool get = d.Key.Operation.EndsWith(".GetFolderAsync", StringComparison.Ordinal);
        bool list = d.Key.Operation.EndsWith(".ListFoldersAsync", StringComparison.Ordinal);
        bool batch = d.Key.Operation.EndsWith(".UpdateFoldersAsync", StringComparison.Ordinal);
        bool move = d.Key.Operation.EndsWith(".MoveFolderAsync", StringComparison.Ordinal);
        bool delete = d.Key.Operation.EndsWith(".DeleteFolderAsync", StringComparison.Ordinal);
        string name = "sk-" + Guid.NewGuid().ToString("N"), renamed = "sk-" + Guid.NewGuid().ToString("N");
        string? id = null;
        string destination = f.Folder;
        string destinationId = f.FolderId;
        SecretReference Target(InfisicalConnection c, string? selectedId, string? selectedName, string? parent = null) =>
            new(c.Authority, new InfisicalFolderAddress(i.Fixture.ProjectId, i.Fixture.Environment,
                i.Fixture.EnvironmentId, parent ?? f.Folder, selectedId, selectedName));
        var observer = new InfisicalInventoryClient(f.Observer);
        async ValueTask RequireChildrenAsync(string parent, InfisicalNativeList<InfisicalFolder>? direct,
            params (string Id, string Name)[] expected)
        {
            // Listing uses a path, while teardown addresses the original parent ID.
            string parentId = parent == f.Folder ? f.FolderId : destinationId;
            string parentName = parent[(parent.LastIndexOf('/') + 1)..];
            var root = await observer.GetFolderAsync(Target(f.Observer, parentId, parentName, i.Fixture.OwnedNamespace), token);
            p.Contract(root.IsSuccess && root.Value.Path == parent, NativeFailure.ObserverUnavailable);
            var scope = Target(f.Observer, null, null, parent);
            if (direct is null)
            {
                var listing = await observer.ListFoldersAsync(scope, cancellationToken: token);
                p.Contract(listing.IsSuccess, NativeFailure.ObserverUnavailable);
                direct = listing.Value;
            }
            var tree = await observer.ListFoldersAsync(scope, recursive: true, cancellationToken: token);
            p.Contract(tree.IsSuccess && Matches(direct) && Matches(tree.Value), NativeFailure.ObserverUnavailable);

            bool Matches(InfisicalNativeList<InfisicalFolder> listing) =>
                listing.IsComplete && listing.Items.Count == expected.Length &&
                expected.All(child => listing.Items.Count(row => row.Id == child.Id && row.Name == child.Name &&
                    (row.ParentId is null || row.ParentId == parentId) && row.Path == parent + "/" + child.Name) == 1);
        }

        if (!create)
        {
            var seed = Target(f.Setup, null, name);
            var r = f.Setup.CreateReceipt(seed);
            var result = await new InfisicalPolicyClient(f.Setup).CreateFolderAsync(seed, f.Authority(f.Setup, NativeIdentityRole.Setup), r, "seed", token);
            p.Contract(result.IsSuccess && r.Evidence == DispatchEvidence.Applied, NativeFailure.MissingPrerequisite);
            id = result.Value.Id;
            var initial = await observer.GetFolderAsync(Target(f.Observer, id, name), token);
            p.Contract(initial.IsSuccess && initial.Value.Description == "seed", NativeFailure.ObserverUnavailable);
            if (list && i.LastSecretModified is not null)
            {
                p.Contract(i.LastSecretModified < DateTimeOffset.UtcNow, NativeFailure.MissingInput);
                await f.SeedAsync("MODIFIED", Guid.NewGuid().ToString("N"), f.Folder + "/" + name, token);
            }
        }
        if (move) (destination, destinationId) = await f.AddFolderAsync(token);
        bool denied = InfisicalImportPolicyFamilies.Denied(d);
        InfisicalConnection c = denied ? f.Denied : f.Runtime;
        NativeIdentityRole role = denied ? NativeIdentityRole.Denied : NativeIdentityRole.Runtime;
        var authority = move ? new InfisicalNativeAuthority(c.Authority, env.Tokens(role), i.Fixture.ProjectId) :
            f.Authority(c, role);
        var target = Target(c, list || batch || create || d.Key.Variant == "selector.name" ? null : id,
            list || batch ? null : create || delete ? name : get || move ? null : renamed);
        var receipt = c.CreateReceipt(target);
        string path = "/api/v2/folders" + (list || create ? "" : batch ? "/batch" : move ? "/move" :
            "/" + (d.Key.Variant == "selector.name" ? name : id));
        (string Id, string Name)? other = null;
        if (delete) await RequireChildrenAsync(f.Folder, null, (id!, name));
        if (batch)
        {
            // Two independently owned children make partial versus complete observable.
            string secondName = "sk-" + Guid.NewGuid().ToString("N");
            var secondTarget = Target(f.Setup, null, secondName);
            var secondReceipt = f.Setup.CreateReceipt(secondTarget);
            var second = await new InfisicalPolicyClient(f.Setup).CreateFolderAsync(secondTarget,
                f.Authority(f.Setup, NativeIdentityRole.Setup), secondReceipt, "seed", token);
            p.Contract(second.IsSuccess && secondReceipt.Evidence == DispatchEvidence.Applied &&
                second.Value.Id != id, NativeFailure.MissingPrerequisite);
            await RequireChildrenAsync(f.Folder, null, (id!, name), (second.Value.Id, secondName));
            var dispatch = await InfisicalImportPolicyFamilies.DispatchAsync(env, d, p, path, "PATCH",
                ct => new InfisicalPolicyClient(c).UpdateFoldersAsync(target,
                    [new(id!, renamed, i.Description, i.ClearDescription),
                        new(second.Value.Id, secondName + "-new", i.Description, i.ClearDescription)], authority, receipt, ct), token);
            InfisicalImportPolicyFamilies.Result(dispatch, receipt, denied ? SecretErrorCategory.Denied : null,
                InfisicalImportPolicyFamilies.Interrupted(d) || i.PartialBatch && !denied ? DispatchEvidence.PossiblyDispatched :
                    denied ? DispatchEvidence.Rejected : DispatchEvidence.Applied, p);
            if (dispatch.Outcome is { IsSuccess: true } result)
                p.Contract(result.Value.IsComplete == !i.PartialBatch, NativeFailure.ContractMismatch);
            // The response cannot decide unreturned effects. Independently read
            // every selected child against the selected, explicit expected state.
            var secondObserved = await observer.GetFolderAsync(Target(f.Observer, second.Value.Id, null), token);
            p.Contract(secondObserved.IsSuccess, NativeFailure.ObserverUnavailable);
            bool secondApplied = i.PartialBatch ? i.BatchApplied![1] : i.ExpectedApplied;
            other = (second.Value.Id, secondApplied ? secondName + "-new" : secondName);
            p.Effect(secondObserved.Value.Name == other.Value.Name &&
                secondObserved.Value.Description == (secondApplied ? i.ClearDescription ? null : i.Description ?? "seed" : "seed") ?
                    NativeObservation.Matched : NativeObservation.Mismatched);
        }
        else if (move)
        {
            var dispatch = await InfisicalImportPolicyFamilies.DispatchAsync(env, d, p, path, "POST",
                ct => new InfisicalPolicyClient(c).MoveFolderAsync(target, new(i.Fixture.ProjectId, i.Fixture.Environment,
                    i.Fixture.EnvironmentId, destination), authority, receipt, ct), token);
            InfisicalImportPolicyFamilies.Result(dispatch, receipt, denied ? SecretErrorCategory.Denied : null,
                InfisicalImportPolicyFamilies.Interrupted(d) ? DispatchEvidence.PossiblyDispatched :
                    denied ? DispatchEvidence.Rejected : DispatchEvidence.Applied, p);
        }
        else if (list)
        {
            var dispatch = await InfisicalImportPolicyFamilies.DispatchAsync(env, d, p, path, "GET",
                ct => new InfisicalInventoryClient(c).ListFoldersAsync(target, i.MaximumItems, i.Recursive, i.LastSecretModified, ct), token);
            InfisicalImportPolicyFamilies.Result(dispatch, null, denied ? SecretErrorCategory.Denied : null, default, p);
            if (dispatch.Outcome is { IsSuccess: true } result)
                p.Contract(result.Value.IsComplete &&
                    result.Value.Items.Select(folder => folder.Id).Distinct().Count() == result.Value.Items.Count &&
                    result.Value.Items.Count(folder => folder.Id == id && folder.Name == name) == 1,
                    NativeFailure.ObserverUnavailable);
        }
        else
        {
            var dispatch = await InfisicalImportPolicyFamilies.DispatchAsync(env, d, p, path,
                create ? "POST" : get ? "GET" : delete ? "DELETE" : "PATCH",
                ct => create ? new InfisicalPolicyClient(c).CreateFolderAsync(target, authority, receipt, i.Description, ct) :
                    get ? new InfisicalInventoryClient(c).GetFolderAsync(target, ct) : delete ?
                    new InfisicalPolicyClient(c).DeleteFolderAsync(target, authority, receipt, i.ForceDelete, ct) :
                    new InfisicalPolicyClient(c).UpdateFolderAsync(target, authority, receipt, i.Description, i.ClearDescription, ct), token);
            InfisicalImportPolicyFamilies.Result(dispatch, get ? null : receipt, denied ? SecretErrorCategory.Denied : null,
                InfisicalImportPolicyFamilies.Interrupted(d) ? DispatchEvidence.PossiblyDispatched :
                    denied ? DispatchEvidence.Rejected : DispatchEvidence.Applied, p);
            if (create && dispatch.Outcome is { IsSuccess: true } result) id = result.Value.Id;
            if (delete && dispatch.Outcome is { IsSuccess: true } removed)
                p.Contract(removed.Value.Id == id, NativeFailure.ContractMismatch);
            if (get && dispatch.Outcome is { IsSuccess: true } read)
                p.Contract(read.Value.Id == id && read.Value.Name == name && read.Value.Description == "seed",
                    NativeFailure.ContractMismatch);
        }
        // A lost create has no acknowledged ID. Cancellation and partial batches can still apply later.
        if (receipt.Evidence == DispatchEvidence.PossiblyDispatched &&
            (create || !i.ExpectedApplied || d.Key.Case == "cancellation-boundary" || batch && i.PartialBatch))
            f.RetainForRecovery();
        string parent = move && i.ExpectedApplied ? destination : f.Folder;
        var collection = await observer.ListFoldersAsync(Target(f.Observer, null, null, parent), cancellationToken: token);
        p.Contract(collection.IsSuccess && collection.Value.IsComplete, NativeFailure.ObserverUnavailable);
        if (delete && i.ExpectedApplied)
        {
            var exact = await observer.GetFolderAsync(Target(f.Observer, id, null), token);
            p.Effect(AbsenceWitness.Holds(exact, collection, new AbsenceTarget<InfisicalFolder>(
                id, name, folder => folder.Id, folder => folder.Name))
                ? NativeObservation.Matched : NativeObservation.Mismatched);
            await RequireChildrenAsync(parent, collection.Value);
            return;
        }
        InfisicalFolder? observed = collection.Value.Items.SingleOrDefault(folder => id is null ? folder.Name == name : folder.Id == id);
        bool absent = create && !i.ExpectedApplied;
        bool firstApplied = batch && i.PartialBatch ? i.BatchApplied![0] : i.ExpectedApplied;
        string expectedName = !create && !get && !list && !delete && !move && firstApplied ? renamed : name;
        string? expectedDescription = create ? i.Description : !get && !list && !delete && !move && firstApplied ?
            i.ClearDescription ? null : i.Description ?? "seed" : "seed";
        p.Effect(absent ? observed is null ? NativeObservation.Matched : NativeObservation.Mismatched :
            observed is not null && observed.Name == expectedName && observed.Description == expectedDescription ?
                NativeObservation.Matched : NativeObservation.Mismatched);
        if (move) await RequireChildrenAsync(i.ExpectedApplied ? f.Folder : destination, null);
        if (absent) await RequireChildrenAsync(parent, collection.Value);
        else if (other is { } sibling) await RequireChildrenAsync(parent, collection.Value, (id!, expectedName), sibling);
        else if (id is not null) await RequireChildrenAsync(parent, collection.Value, (id, expectedName));
    }
}

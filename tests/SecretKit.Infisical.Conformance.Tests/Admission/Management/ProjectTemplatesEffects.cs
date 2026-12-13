using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal static class ProjectTemplatesEffects
{
    internal static string? UnavailableReason(NativeCaseDefinition definition)
    {
        string v = definition.Key.Variant;
        if (v.StartsWith("type.", StringComparison.Ordinal) && v is not ("type.SecretManager" or "type.omitted"))
            return "non-secret-project-instantiation-contract-unavailable";
        if (v == "configuration.omitted") return "default-template-permission-policy-unestablished";
        if (v is "ProjectTemplateConfiguration.users.value" or "ProjectTemplateConfiguration.groups.value" or
            "ProjectTemplateConfiguration.projectManagedIdentities.value")
            return "template-principal-credential-observer-unavailable";
        // The typed model permits metadata only for DynamicSecrets/Certificates,
        // not static Secrets. A static-value canary would exercise an invalid branch.
        if (v is "permissions.metadata.elemMatch" or "condition.metadata.elemMatch")
            return "dynamic-or-certificate-metadata-observer-unavailable";
        if (v.StartsWith("permission.", StringComparison.Ordinal) &&
            v is not ("permission.Secrets.read" or "permission.Secrets.readValue" or "permission.Secrets.describeSecret" or
                "permission.Secrets.create" or "permission.Secrets.edit" or "permission.Secrets.delete"))
        {
            string subject = v.Split('.')[1];
            return subject switch
            {
                "AppConnections" or "SecretSyncs" => "removed-connector-observer-unavailable",
                "Insights" or "Webhooks" or "ApprovalRequests" or "ApprovalRequestGrants" or
                    "SecretApprovalRequest" or "SecretApproval" or "SecretRollback" => "unestablished-capability-observer-unavailable",
                _ => "subject-specific-downstream-fixture-unavailable"
            };
        }
        return null;
    }

    internal static ValueTask<ProjectTemplateSummary> SeedAsync(ProjectFamilyContext c,
        ProjectTemplateConfiguration configuration, CancellationToken token) =>
        new TemplateOwnership(c, ProjectFamilyContext.FreshName()).SeedAsync(configuration, token);

    private sealed class TemplateOwnership
    {
        private enum State { Unverified, Absent, Owned }

        private readonly ProjectFamilyContext context;
        private readonly string name;
        private readonly string? renamed;
        private ManagementReceipt? receipt;
        private ManagementReceipt? selectedDeletion;
        internal string? Id { get; private set; }

        internal TemplateOwnership(ProjectFamilyContext context, string name, string? renamed = null)
        {
            (this.context, this.name, this.renamed) = (context, name, renamed);
            context.Cleanup(CleanAsync);
        }

        internal void Capture(ManagementReceipt value) => receipt = value;
        internal void CaptureDeletion(ManagementReceipt value) => selectedDeletion = value;

        internal bool Acknowledge(ProjectTemplateSummary template)
        {
            if (receipt?.Evidence != DispatchEvidence.Applied || template.Name != name ||
                string.IsNullOrWhiteSpace(template.Id)) return false;
            Id = template.Id;
            return true;
        }

        internal async ValueTask<ProjectTemplateSummary> SeedAsync(ProjectTemplateConfiguration configuration,
            CancellationToken token)
        {
            var seed = await context.NeedAsync(() => ProjectTemplateOperations.CreateProjectTemplate(
                context.OrganizationId, name, configuration: configuration), NativeIdentityRole.Setup, token, Capture);
            context.Probe.Contract(Acknowledge(seed) &&
                await VerifyAsync(absent: false, row => row.Name == name, token), NativeFailure.MissingPrerequisite);
            return seed;
        }

        // One original create owns both aliases. A name match cannot supply a missing acknowledgement.
        internal async ValueTask<bool> VerifyAsync(bool absent, Func<ProjectTemplateSummary, bool>? match,
            CancellationToken token) =>
            await InspectAsync(match, token) == (absent ? State.Absent : State.Owned);

        private async ValueTask<State> InspectAsync(Func<ProjectTemplateSummary, bool>? match, CancellationToken token)
        {
            var inventory = await context.ExecuteAsync(() => ProjectTemplateOperations.ListProjectTemplates(
                context.OrganizationId), NativeIdentityRole.Observer, token);
            if (!inventory.IsSuccess || !inventory.Value.IsComplete ||
                inventory.Value.Items.Select(t => t.Id).Distinct().Count() != inventory.Value.Items.Count)
                return State.Unverified;
            var rows = inventory.Value.Items.Where(t => t.Id == Id || t.Name == name || t.Name == renamed).ToArray();
            if (Id is not { } id)
                return receipt?.Evidence is DispatchEvidence.Rejected or DispatchEvidence.NotDispatched &&
                    rows.Length == 0 ? State.Absent : State.Unverified;
            var exact = await context.ExecuteAsync(() => ProjectTemplateOperations.GetProjectTemplate(
                context.OrganizationId, id), NativeIdentityRole.Observer, token);
            if (rows.Length == 0 && AbsenceWitness.Concealed(exact)) return State.Absent;
            return rows.Length == 1 && rows[0].Id == id && (rows[0].Name == name || rows[0].Name == renamed) &&
                exact.IsSuccess && exact.Value.Id == id && exact.Value.Name == rows[0].Name &&
                (match is null || match(rows[0]) && match(exact.Value)) ? State.Owned : State.Unverified;
        }

        private async ValueTask<bool> CleanAsync(CancellationToken token)
        {
            State state = await InspectAsync(null, token);
            if (state == State.Absent) return true;
            if (state != State.Owned || Id is not { } id ||
                selectedDeletion is { Evidence: not (DispatchEvidence.Rejected or DispatchEvidence.NotDispatched) })
                return false;
            var deleted = await context.ExecuteAsync(() => ProjectTemplateOperations.DeleteProjectTemplate(
                context.OrganizationId, id), NativeIdentityRole.Setup, token);
            return deleted.IsSuccess && deleted.Value.Id == id && await VerifyAsync(absent: true, null, token);
        }
    }

    internal static async ValueTask ExecuteAsync(ProjectFamilyContext c, CancellationToken token)
    {
        string name = ProjectFamilyContext.FreshName(), role = ProjectFamilyContext.FreshName();
        string runtime = c.Required("runtimeIdentityId");
        string v = c.Variant;
        bool create = c.Operation == "CreateProjectTemplate", update = c.Operation == "UpdateProjectTemplate";
        bool remove = c.Operation == "DeleteProjectTemplate";
        bool omittedRoles = v is "ProjectTemplateConfiguration.roles.omitted" or "roles.empty";
        bool unrestricted = omittedRoles || v == "permissions.conditions.empty";
        bool emptyIn = v == "permissions.in.empty";
        bool identitiesOmitted = v is "ProjectTemplateConfiguration.identities.omitted" or "identities.null";
        bool metadataOnly = v == "permission.Secrets.describeSecret";
        ProjectRoleAction action = v switch
        {
            "permission.Secrets.describeSecret" => ProjectRoleAction.DescribeSecret,
            "permission.Secrets.readValue" => ProjectRoleAction.ReadValue,
            "permission.Secrets.create" => ProjectRoleAction.Create,
            "permission.Secrets.edit" => ProjectRoleAction.Edit,
            "permission.Secrets.delete" => ProjectRoleAction.Delete,
            _ => ProjectRoleAction.Read
        };
        bool mutationPermission = action is ProjectRoleAction.Create or ProjectRoleAction.Edit or ProjectRoleAction.Delete;
        bool tagsIn = v is "permissions.secretTags.in" or "condition.secretTags.in";
        bool tagsAll = v is "permissions.secretTags.all" or "condition.secretTags.all";
        ProjectTemplateStringClause clause = v switch
        {
            "permissions.eq" => ProjectTemplateStringClause.Compare(equal: "witness"),
            "permissions.ne" => ProjectTemplateStringClause.Compare(notEqual: "outside"),
            "permissions.in.empty" => ProjectTemplateStringClause.Compare(included: []),
            "permissions.in.values" => ProjectTemplateStringClause.Compare(included: ["witness"]),
            "permissions.glob" => ProjectTemplateStringClause.Compare(glob: "wit*"),
            _ => ProjectTemplateStringClause.Literal("witness")
        };
        ProjectTemplateCondition[]? conditions = tagsIn || tagsAll ? null :
            unrestricted ? [] : [new(RoleConditionField.Environment, clause)];
        ProjectTemplateSecretTags? tags = tagsIn ? new(included: ["admitted"]) :
            tagsAll ? new(all: ["admitted", "second"]) : null;
        ProjectTemplatePermission permission = v == "permissions.action.array" ?
            ProjectTemplatePermission.WithActions(ProjectRoleSubject.Secrets, new[] { action }, conditions: conditions, secretTags: tags) :
            new(ProjectRoleSubject.Secrets, action, conditions: conditions, secretTags: tags);
        ProjectTemplateRole[]? roles = omittedRoles ? v == "roles.empty" ? [] : null : [new(role, role, [permission])];
        string assignedRole = omittedRoles ? "viewer" : role;
        ProjectTemplateCollection<ProjectTemplateEnvironment>? environments = v switch
        {
            "ProjectTemplateConfiguration.environments.omitted" => null,
            "environments.null" => ProjectTemplateCollection<ProjectTemplateEnvironment>.Null(),
            "environments.empty" => ProjectTemplateCollection<ProjectTemplateEnvironment>.FromValues([]),
            _ => ProjectTemplateCollection<ProjectTemplateEnvironment>.FromValues(
                [new("Witness", "witness", 1), new("Outside", "outside", 2)])
        };
        ProjectTemplateCollection<ProjectTemplateIdentity>? identities = identitiesOmitted ?
            v == "identities.null" ? ProjectTemplateCollection<ProjectTemplateIdentity>.Null() : null :
            ProjectTemplateCollection<ProjectTemplateIdentity>.FromValues([new(runtime, [assignedRole])]);
        var configuration = new ProjectTemplateConfiguration(roles, environments,
            users: v == "users.null" ? ProjectTemplateCollection<ProjectTemplateUser>.Null() : null,
            groups: v == "groups.null" ? ProjectTemplateCollection<ProjectTemplateGroup>.Null() : null,
            identities: identities,
            projectManagedIdentities: v == "projectManagedIdentities.null" ?
                ProjectTemplateCollection<ProjectTemplateManagedIdentity>.Null() : null);
        bool configurationUpdate = update && v is not ("name.omitted" or "name.value" or
            "description.omitted" or "description.value");
        bool baselineIdentitiesEmpty = v == "ProjectTemplateConfiguration.identities.omitted";
        // A distinguishable, independently exercised policy prevents a metadata-only
        // PATCH from certifying an unchanged configuration.
        ProjectTemplateConfiguration seedConfiguration = configurationUpdate ? new(
                [new(role, role, [new(ProjectRoleSubject.Secrets, ProjectRoleAction.Read,
                    conditions: [new(RoleConditionField.Environment, ProjectTemplateStringClause.Literal("baseline"))])])],
                ProjectTemplateCollection<ProjectTemplateEnvironment>.FromValues(
                    [new("Baseline", "baseline", 1), new("Outside", "outside", 2)]),
                users: ProjectTemplateCollection<ProjectTemplateUser>.FromValues([]),
                groups: ProjectTemplateCollection<ProjectTemplateGroup>.FromValues([]),
                identities: ProjectTemplateCollection<ProjectTemplateIdentity>.FromValues(
                    baselineIdentitiesEmpty ? [] : [new(runtime, [role])]),
                projectManagedIdentities: ProjectTemplateCollection<ProjectTemplateManagedIdentity>.FromValues([])) :
            configuration;
        string? nextName = update && v != "name.omitted" ? name : null;
        var owned = new TemplateOwnership(c, create ? name : ProjectFamilyContext.FreshName(), nextName);
        ProjectTemplateSummary? before = create ? null : await owned.SeedAsync(seedConfiguration, token);
        string id = before?.Id ?? "";
        string? description = v == "description.value" ? ProjectFamilyContext.FreshName() :
            update && v == "name.omitted" ? "witness" : null;
        ProjectTemplateConfiguration? change = update && v is "name.omitted" or "name.value" or
            "description.omitted" or "description.value" ? null : configuration;

        bool Match(ProjectTemplateSummary summary, bool applied) =>
            (create || summary.Id == id) &&
            summary.Name == (create ? name : applied && update ? nextName ?? before!.Name : before!.Name) &&
            (!applied || description is null || summary.Description == description) &&
            (configurationUpdate && !applied ?
                summary.Roles.Any(r => r.Slug == role && r.Permissions.Any(p => p.Action.Values.Contains("read"))) &&
                    summary.Environments is { Count: 2 } &&
                    summary.Identities?.Count == (baselineIdentitiesEmpty ? 0 : 1) :
            (v != "roles.empty" || summary.Roles.Count == 0) &&
            (v != "environments.empty" || summary.Environments is { Count: 0 }) &&
            (v != "environments.null" || summary.Environments is null) &&
            (v != "users.null" || (applied ? summary.Users is null : summary.Users is { Count: 0 })) &&
            (v != "groups.null" || (applied ? summary.Groups is null : summary.Groups is { Count: 0 })) &&
            (v != "identities.null" || (applied ? summary.Identities is null : summary.Identities is { Count: 0 })) &&
            (v != "projectManagedIdentities.null" || (applied ? summary.ProjectManagedIdentities is null : summary.ProjectManagedIdentities is { Count: 0 })) &&
            (omittedRoles || summary.Roles.Any(r => r.Slug == role &&
                r.Permissions.Any(p => p.Action.IsScalar == (v != "permissions.action.array") &&
                    p.Conditions.IsPresent && p.Action.Values.Contains(action switch
                    {
                        ProjectRoleAction.DescribeSecret => "describeSecret",
                        ProjectRoleAction.ReadValue => "readValue",
                        ProjectRoleAction.Create => "create",
                        ProjectRoleAction.Edit => "edit",
                        ProjectRoleAction.Delete => "delete",
                        _ => "read"
                    })))));

        ProjectCanary? retained = null, retainedOutside = null;
        async ValueTask<bool> CorroborateAsync(string slug, ProjectSummary project,
            ProjectFamilyContext.ProjectCreateOwnership ownership, CancellationToken ct)
        {
            if (project.Name != slug) return false;
            SecretOutcome<ProjectSummary> found = await c.ExecuteAsync(
                () => ProjectOperations.GetProjectBySlug(c.OrganizationId, slug), NativeIdentityRole.Setup, ct);
            return found.IsSuccess && found.Value.Id == project.Id && ownership.Acknowledge(project);
        }
        async ValueTask<bool> Observe(bool applied, CancellationToken ct)
        {
            bool baseline = configurationUpdate && !applied;
            if (create && applied && owned.Id is null) throw new NativeCaseFailureException("observer-unavailable");
            if (create && !applied) return await owned.VerifyAsync(absent: true, null, ct);
            if (remove && applied)
            {
                if (!await owned.VerifyAsync(absent: true, null, ct)) return false;
                // The template is absent; a fresh creation naming it must not apply
                // the removed policy. No existing project is claimed to lose access.
                string rejectedSlug = ProjectFamilyContext.FreshName();
                var rejectionOwnership = c.OwnProjectCreate(rejectedSlug, NativeIdentityRole.Setup);
                SecretOutcome<ProjectSummary> rejected = await c.ExecuteAsync(
                    () => ProjectOperations.CreateProject(c.OrganizationId,
                        new ProjectCreation(name: rejectedSlug, slug: rejectedSlug) { Template = before!.Id }), NativeIdentityRole.Setup, ct, rejectionOwnership.Capture);
                if (rejected.IsSuccess)
                {
                    // This disproves rejection, but corroborated ownership still permits cleanup.
                    await CorroborateAsync(rejectedSlug, rejected.Value, rejectionOwnership, ct);
                    return false;
                }
                if (!rejectionOwnership.DefinitivelyNotCreated ||
                    !(AbsenceWitness.Concealed(rejected) || rejected.Error?.Category == SecretErrorCategory.Invalid))
                    return false;
                SecretOutcome<ProjectSummary> absent = await c.ExecuteAsync(
                    () => ProjectOperations.GetProjectBySlug(c.OrganizationId, rejectedSlug), NativeIdentityRole.Observer, ct);
                return await c.AbsentAsync(absent, () => ProjectOperations.ListProjects(c.OrganizationId),
                        new AbsenceTarget<ProjectSummary>(null, rejectedSlug, p => p.Id, p => p.Slug), ct) &&
                    retained is not null && retainedOutside is not null &&
                    await retained.ReadAsync(NativeIdentityRole.Runtime, true, ct) &&
                    await retainedOutside.ReadAsync(NativeIdentityRole.Runtime, false, ct);
            }
            if (!await owned.VerifyAsync(absent: false, t => Match(t, applied), ct)) return false;
            string projectName = ProjectFamilyContext.FreshName();
            var witnessOwnership = c.OwnProjectCreate(projectName, NativeIdentityRole.Setup);
            ProjectSummary project = await c.NeedAsync(() => ProjectOperations.CreateProject(c.OrganizationId,
                new ProjectCreation(name: projectName, slug: projectName)
                {
                    CreateDefaultEnvironments = false,
                    Template = owned.Id
                }),
                NativeIdentityRole.Setup, ct, witnessOwnership.Capture);
            c.Probe.Contract(await CorroborateAsync(projectName, project, witnessOwnership, ct),
                NativeFailure.MissingPrerequisite);
            await c.AddObserversAsync(project.Id, ct);
            ProjectSummary state = await c.NeedAsync(() => ProjectOperations.GetProject(c.OrganizationId, project.Id),
                NativeIdentityRole.Observer, ct);
            if (!state.Environments.IsPresent || state.Environments.IsNull) return false;
            bool hasWitness = state.Environments.Value.Any(e => e.Slug == "witness");
            bool hasOutside = state.Environments.Value.Any(e => e.Slug == "outside");
            if (baseline && (!state.Environments.Value.Any(e => e.Slug == "baseline") || hasWitness)) return false;
            if (!baseline && v is "environments.empty" && state.Environments.Value.Count != 0) return false;
            if (!baseline && v is not ("ProjectTemplateConfiguration.environments.omitted" or "environments.null" or "environments.empty") &&
                (!hasWitness || !hasOutside)) return false;
            if (baseline && baselineIdentitiesEmpty || !baseline && identitiesOmitted)
            {
                SecretOutcome<ProjectIdentityMembershipSummary> absent = await c.ExecuteAsync(
                    () => MembershipOperations.GetProjectIdentityMembership(c.OrganizationId, project.Id, runtime),
                    NativeIdentityRole.Observer, ct);
                if (!await c.AbsentAsync(absent,
                    () => ProjectMembershipOperations.ListProjectIdentityMemberships(c.OrganizationId, project.Id, limit: 100),
                    new AbsenceTarget<ProjectIdentityMembershipSummary>(null, runtime, m => m.Id, m => m.IdentityId), ct))
                    return false;
                await c.NeedAsync(() => MembershipOperations.AddProjectIdentityWithRoleSelection(c.OrganizationId, project.Id, runtime,
                    new MembershipRoleSelection(roles: [new(baseline ? role : assignedRole)])), NativeIdentityRole.Setup, ct);
            }
            string[]? allowedTags = null, outsideTags = null;
            if (!baseline && (tagsIn || tagsAll))
            {
                ProjectTag first = await c.NeedAsync(() => ProjectOperations.CreateTag(c.OrganizationId, project.Id,
                    "admitted", "#123456"), NativeIdentityRole.Setup, ct);
                if (tagsAll)
                {
                    ProjectTag second = await c.NeedAsync(() => ProjectOperations.CreateTag(c.OrganizationId, project.Id,
                        "second", "#654321"), NativeIdentityRole.Setup, ct);
                    allowedTags = [first.Id, second.Id];
                    outsideTags = [first.Id];
                }
                else { allowedTags = [first.Id]; outsideTags = []; }
            }
            var allowed = await ProjectCanary.CreateAsync(c, project.Id, baseline ? "baseline" : "witness", ct,
                !baseline && !hasWitness, allowedTags);
            var outside = await ProjectCanary.CreateAsync(c, project.Id, "outside", ct, !hasOutside, outsideTags);
            if (remove) { retained = allowed; retainedOutside = outside; }
            bool effect = baseline ? await allowed.ReadAsync(NativeIdentityRole.Runtime, true, ct) &&
                await outside.ReadAsync(NativeIdentityRole.Runtime, false, ct) &&
                await allowed.ReadAsync(NativeIdentityRole.Denied, false, ct) :
                mutationPermission ? await allowed.ChangeAsync(action, true, ct) &&
                    await outside.ChangeAsync(action, false, ct) : metadataOnly ?
                await allowed.InspectAsync(NativeIdentityRole.Runtime, true, ct) &&
                    await allowed.ReadAsync(NativeIdentityRole.Runtime, false, ct) :
                await allowed.ReadAsync(NativeIdentityRole.Runtime, !emptyIn, ct);
            if (!baseline && !mutationPermission) effect &= await outside.ReadAsync(NativeIdentityRole.Runtime, unrestricted, ct) &&
                await allowed.ReadAsync(NativeIdentityRole.Denied, false, ct);
            if (effect)
            {
                c.Environment.ConfirmPrerequisite(c.Definition.Key.Scope,
                    "intended-principal-permission-observer", NativeObservation.Matched);
                c.Environment.ConfirmPrerequisite(c.Definition.Key.Scope, "permission-policy-entitlement", NativeObservation.Matched);
            }
            return effect;
        }
        if (remove || configurationUpdate)
            c.Probe.Contract(await Observe(false, token), NativeFailure.MissingPrerequisite);
        if (c.Operation == "ListProjectTemplates")
            await c.CaseAsync(() => ProjectTemplateOperations.ListProjectTemplates(c.OrganizationId,
                v == "type.omitted" ? null : ProjectTemplateType.SecretManager),
                page => page.IsComplete && page.Items.Select(t => t.Id).Distinct().Count() == page.Items.Count &&
                    page.Items.Count(t => t.Name == before!.Name) == 1 &&
                    page.Items.Any(t => Match(t, false)), Observe, token);
        else
        {
            Func<ManagementRequest<ProjectTemplateSummary>> factory = c.Operation switch
            {
                "CreateProjectTemplate" => () => ProjectTemplateOperations.CreateProjectTemplate(c.OrganizationId,
                    name, description: description, configuration: configuration),
                "UpdateProjectTemplate" => () => ProjectTemplateOperations.UpdateProjectTemplate(c.OrganizationId,
                    id, nextName, description, change),
                "GetProjectTemplate" => () => ProjectTemplateOperations.GetProjectTemplate(c.OrganizationId, id),
                "DeleteProjectTemplate" => () => ProjectTemplateOperations.DeleteProjectTemplate(c.OrganizationId, id),
                _ => throw new NativeCaseFailureException("contract-mismatch")
            };
            await c.CaseAsync(factory, t => Match(t, true) && (!create || owned.Acknowledge(t)), Observe, token,
                captureReceipt: create ? owned.Capture : remove ? owned.CaptureDeletion : null);
        }
    }
}

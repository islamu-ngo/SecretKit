using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed partial class InfisicalProjectFamilyTests
{
    [Test]
    [Arguments("selected-contract", "good")]
    [Arguments("independent-effect", "good")]
    [Arguments("lost-response-no-replay", "good")]
    [Arguments("denied-authority", "good")]
    [Arguments("cancellation-boundary", "good")]
    [Arguments("independent-effect", "project-create-malformed")]
    [Arguments("independent-effect", "project-create-foreign-id")]
    [Arguments("independent-effect", "project-create-unavailable")]
    [Arguments("setup", "project-create-malformed")]
    [Arguments("setup", "project-create-foreign-id")]
    [Arguments("setup", "project-create-unavailable")]
    public async Task ProjectCreationEnrolsObserverFromCreatorAndCleansWithoutReplay(string caseName, string mode)
    {
        await using var backend = new Backend(mode);
        using NativeEnvironment environment = Environment(backend.Origin);

        bool setup = caseName == "setup";
        NativeCaseResult result = await RunAsync(environment, setup ?
            Definition(operation: "ProjectOperations.CreateTag", variant: "input.organizationId-projectId-slug-color") :
            Definition(operation: "ProjectOperations.CreateProject",
                variant: caseName == "lost-response-no-replay" ? "deleteProtection.true" : "createDefaultEnvironments.false", caseName));

        bool noCreate = caseName is "denied-authority" or "cancellation-boundary";
        bool lost = caseName == "lost-response-no-replay";
        bool acknowledged = mode == "good" && !noCreate && !lost;
        bool uncertain = !acknowledged && !noCreate;
        bool persisted = uncertain && mode != "project-create-unavailable";
        bool foreign = mode == "project-create-foreign-id";
        await Assert.That(backend.ProjectCreateDispatches).IsEqualTo(caseName == "cancellation-boundary" ? 0 : 1);
        await Assert.That(backend.AdministrativeTagCreates).IsEqualTo(0);
        await Assert.That(backend.ProjectEnrollmentDispatches).IsEqualTo(acknowledged ? 1 : 0);
        await Assert.That(backend.ProjectProtectionClears).IsEqualTo(0);
        await Assert.That(backend.ProjectDeleteDispatches).IsEqualTo(acknowledged ? 1 : 0);
        await Assert.That(backend.ProjectObserverEnrollments).IsEqualTo(acknowledged ? 1 : 0);
        await Assert.That(backend.ProjectCount).IsEqualTo((persisted ? 1 : 0) + (foreign ? 1 : 0));
        if (foreign) await Assert.That(backend.ForeignProjectProtected).IsTrue();
        await Assert.That(result.ReasonCode).IsEqualTo(setup ? "missing-prerequisite" :
            lost ? "observer-unavailable" : uncertain ? "contract-mismatch" : "observed");
        await Assert.That(result.Passed).IsEqualTo(!uncertain);
        await Assert.That(result.EffectObserved).IsEqualTo(!uncertain);
        await Assert.That(result.CleanupIncomplete).IsEqualTo(uncertain);
        await Assert.That(environment.PrerequisiteResults([
            new(Provider: "Infisical", Scope: "local", Prerequisite: "approved-sandbox-cleanup")]).Single().Confirmed).IsEqualTo(!uncertain);
        await Assert.That(environment.PrerequisiteResults([
            new(Provider: "Infisical", Scope: "local", Prerequisite: "selected-administrative-identity"),
            new(Provider: "Infisical", Scope: "local", Prerequisite: "scoped-administrative-rights"),
            new(Provider: "Infisical", Scope: "local", Prerequisite: "separate-observer-identity"),
            new(Provider: "Infisical", Scope: "local", Prerequisite: "selected-runtime-identity")]).All(p => !p.Confirmed)).IsTrue();
    }

    [Test]
    public async Task ProjectFixtureRequiresCreatorAuthorityAndExplicitObserverMembership()
    {
        await using var backend = new Backend("good");
        using NativeEnvironment environment = Environment(backend.Origin);
        var probe = new NativeCaseProbe();
        var context = new ProjectFamilyContext(environment, "Projects",
            Definition(operation: "ProjectOperations.CreateProject", variant: "createDefaultEnvironments.false"), probe);
        string slug = ProjectFamilyContext.FreshName();
        var ownership = context.OwnProjectCreate(slug, NativeIdentityRole.Administrative);
        ProjectSummary created = await context.NeedAsync(() => ProjectOperations.CreateProject(organizationId: Org,
            new ProjectCreation(name: slug, slug) { DeleteProtection = true, CreateDefaultEnvironments = false }),
            NativeIdentityRole.Administrative, CancellationToken.None, ownership.Capture);
        ProjectSummary corroborated = await context.NeedAsync(() => ProjectOperations.GetProjectBySlug(organizationId: Org, projectSlug: slug),
            NativeIdentityRole.Administrative, CancellationToken.None);
        await Assert.That(corroborated.Id).IsEqualTo(created.Id);
        await Assert.That(ownership.Acknowledge(created)).IsTrue();
        var hidden = await context.ExecuteAsync(() => ProjectOperations.GetProject(organizationId: Org, projectId: created.Id),
            NativeIdentityRole.Observer, CancellationToken.None);
        await Assert.That(hidden.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        var inventory = await context.NeedAsync(() => ProjectOperations.ListProjects(Org),
            NativeIdentityRole.Observer, CancellationToken.None);
        await Assert.That(inventory.IsComplete && inventory.Items.All(p => p.Id != created.Id && p.Slug != slug)).IsTrue();
        var forbiddenClear = await context.ExecuteAsync(
            () => ProjectOperations.UpdateProject(organizationId: Org, projectId: created.Id,
                new ProjectUpdate { DeleteProtection = false }),
            NativeIdentityRole.Setup, CancellationToken.None);
        var forbiddenDelete = await context.ExecuteAsync(() => ProjectOperations.DeleteProject(organizationId: Org, projectId: created.Id),
            NativeIdentityRole.Setup, CancellationToken.None);
        await Assert.That(forbiddenClear.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That(forbiddenDelete.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);

        await context.AddObserversAsync(created.Id, CancellationToken.None, NativeIdentityRole.Administrative);
        ProjectSummary visible = await context.NeedAsync(() => ProjectOperations.GetProject(organizationId: Org, projectId: created.Id),
            NativeIdentityRole.Observer, CancellationToken.None);
        await Assert.That(visible.Id == created.Id && visible.Slug == slug).IsTrue();
        await context.CleanupAsync();

        await Assert.That(backend.ProjectCount).IsEqualTo(0);
        await Assert.That(backend.ProjectObserverEnrollments).IsEqualTo(1);
        var absent = await context.ExecuteAsync(() => ProjectOperations.GetProject(organizationId: Org, projectId: created.Id),
            NativeIdentityRole.Observer, CancellationToken.None);
        await Assert.That(AbsenceWitness.Concealed(absent)).IsTrue();
    }

    [Test]
    [Arguments("project-absence-denied")]
    [Arguments("project-absence-id")]
    [Arguments("project-absence-slug")]
    [Arguments("project-incomplete-inventory")]
    public async Task ProjectCleanupRequiresExactAbsenceAndCompleteObserverOmission(string mode)
    {
        await using var backend = new Backend(mode);
        using NativeEnvironment environment = Environment(backend.Origin);

        NativeCaseResult result = await RunAsync(environment, Definition(operation: "ProjectOperations.CreateProject",
            variant: "createDefaultEnvironments.false"));

        await Assert.That(result.ReasonCode).IsEqualTo("cleanup-incomplete");
        await Assert.That(result.CleanupIncomplete).IsTrue();
        await Assert.That(backend.ProjectCount).IsEqualTo(0);
    }
}

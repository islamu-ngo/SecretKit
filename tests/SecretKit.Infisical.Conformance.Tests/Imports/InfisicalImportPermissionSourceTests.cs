using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalImportPermissionSourceTests
{
    [Test]
    [Arguments(0)]
    [Arguments(1)]
    public async Task OnlySelectedTokenIsUsedAndDenialCannotRetry(int deny)
    {
        var selected = new Tokens("selected", deny == 0 ? null : SecretErrorCategory.Denied);
        var source = new ImportPermissionTokens(selected);
        var result = await source.GetTokenAsync(CancellationToken.None);
        if (result.IsSuccess) result.Value.Dispose();
        await Assert.That(result.Error?.Category).IsEqualTo(deny == 0 ? null : SecretErrorCategory.Denied);
        await Rejected(() => source.GetTokenAsync(CancellationToken.None).AsTask());
        await Assert.That(selected.Calls).IsEqualTo(1);
    }
    [Test]
    public async Task ConcurrentDispatchCannotIssueAnotherCredential()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var source = new ImportPermissionTokens(new HeldTokens(entered, release));
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Task signal = entered.Task;
        var pending = source.GetTokenAsync(deadline.Token).AsTask();
        try { await signal.WaitAsync(deadline.Token); await Rejected(() => source.GetTokenAsync(deadline.Token).AsTask()); }
        finally { release.TrySetResult(); }
        using var token = (await pending).Value;
    }
    [Test]
    public async Task PrivateSourceRequiresOriginalRootAndClosedStepOrder()
    {
        await using var fixture = new InfisicalImportPermissionFixture();
        var source = fixture.Source.CreateClient();
        var root = fixture.Root(ImportPermissionContract.Operations[0], ImportPermissionAction.Read, "independent-effect");
        using var capability = SecretMaterial.FromText("import-capability");
        await source.StepAsync(root, ImportPermissionStep.Reserve, capability, CancellationToken.None);
        await Rejected(() => source.StepAsync(root with { Nonce = "wrong" }, ImportPermissionStep.Open, null, CancellationToken.None).AsTask());
        await Rejected(() => source.StepAsync(root, ImportPermissionStep.Arm, null, CancellationToken.None).AsTask());
        await source.StepAsync(root, ImportPermissionStep.Close, null, CancellationToken.None);
        await Rejected(() => source.StepAsync(root, ImportPermissionStep.Open, null, CancellationToken.None).AsTask());
        await InfisicalImportPermissionEffectTests.Clean(fixture);
    }
    private static async Task Rejected(Func<Task> action)
    {
        bool failed = false;
        try { await action(); } catch (NativeCaseFailureException) { failed = true; }
        await Assert.That(failed).IsTrue();
    }
    [Test]
    public async Task ClosedOriginalRootFencesLateSdkWorkAndForeignAffinityNeverIssuesTokens()
    {
        await using var fixture = new InfisicalImportPermissionFixture();
        using var env = fixture.Environment();
        using var cap = SecretMaterial.FromText("import-capability");
        var root = fixture.Root(ImportPermissionContract.Operations[0], ImportPermissionAction.Create, "independent-effect");
        ImportPermissionTrial? retained = null;
        ImportPermissionRow row;
        try
        {
            var trial = await ImportPermissionTrial.OpenAsync(fixture.Source.CreateClient(), root, cap,
                t => retained = t, CancellationToken.None);
            row = trial.Issued.Rows.First(r => r.Action == ImportPermissionAction.Create);
        }
        finally { if (retained is not null) await retained.DisposeAsync(); }
        var selected = new Tokens("setup");
        await using var first = new InfisicalConnection(fixture.Origin, selected,
            new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = true });
        await using var second = new InfisicalConnection(fixture.Origin, selected,
            new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = true });
        var target = new SecretReference(first.Authority, new InfisicalImportAddress(projectId: row.Project,
            row.Environment, folder: row.Path, folderId: row.FolderId.ToString()));
        var foreign = await new InfisicalImportClient(second).ListImportsAsync(target);
        await Assert.That(foreign.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(selected.Calls).IsEqualTo(0);
        var receipt = first.CreateReceipt(target);
        var result = await new InfisicalImportClient(first).CreateImportAsync(target, new(environment: "source-b", path: ImportPermissionContract.SourcePath(row, changed: true), sourceProjectId: row.Project),
            replication: false, new(first.Authority, selected, projectId: row.Project, row.Environment, folder: row.Path), receipt);
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Rejected);
        await Assert.That(selected.Calls).IsEqualTo(1);
        await Assert.That(fixture.Originals).IsEqualTo(0);
        await InfisicalImportPermissionEffectTests.Clean(fixture);
    }
    private sealed class Tokens(string value, SecretErrorCategory? status = null) : IInfisicalTokenSource
    {
        internal int Calls;
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken token)
        {
            token.ThrowIfCancellationRequested(); Calls++;
            return ValueTask.FromResult(status == null ?
                SecretOutcome<InfisicalAccessToken>.Success(new(SecretMaterial.FromText(value))) :
                SecretOutcome<InfisicalAccessToken>.Failure(new SecretError(SecretErrorCode.Denied)));
        }
    }
    private sealed class HeldTokens(TaskCompletionSource entered, TaskCompletionSource release) : IInfisicalTokenSource
    {
        public async ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken token)
        {
            entered.TrySetResult(); await release.Task.WaitAsync(token);
            return SecretOutcome<InfisicalAccessToken>.Success(new(SecretMaterial.FromText("setup")));
        }
    }
}

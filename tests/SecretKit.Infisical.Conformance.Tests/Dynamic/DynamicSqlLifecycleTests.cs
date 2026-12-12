using SecretKit.Core;
using SecretKit.Infisical.Dynamic;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class DynamicSqlLifecycleTests
{
    [Test]
    public async Task AcquiredSqlCredentialsHaveObservedBackendRenewalAndRevocationEffects() =>
        await IdentitySetupTests.RunAsync(OwnedConformanceScenario.SqlLifecycle);

    internal static async Task VerifyAsync(Uri origin, IInfisicalTokenSource administrator,
        string project, string projectSlug, Action<string, string> record, CancellationToken cancellationToken)
    {
        using var backend = new OwnedSqlBackend(Environment.GetEnvironmentVariable("SECRETKIT_LIVE_OWNER")!);
        await backend.StartAsync(record, cancellationToken);
        var network = new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = true };
        await using var native = new InfisicalConnection(origin, administrator, network);
        var environment = await new InfisicalInventoryClient(native).GetEnvironmentAsync(new SecretReference(native.Authority,
            new InfisicalEnvironmentAddress(projectId: project, selector: "dev", InfisicalOrganizationSelector.Slug)), cancellationToken);
        Require(environment.Error?.Category, "environment", DispatchEvidence.NotDispatched);
        const string folderName = "sdk-sql-effects";
        var folderTarget = new SecretReference(native.Authority,
            new InfisicalFolderAddress(projectId: project, environment: "dev", environmentId: environment.Value.Id, parentPath: "/", name: folderName));
        var folderReceipt = native.CreateReceipt(folderTarget);
        var folder = await new InfisicalPolicyClient(native).CreateFolderAsync(folderTarget,
            new InfisicalNativeAuthority(native.Authority, administrator, project), folderReceipt,
            cancellationToken: cancellationToken);
        Require(folder.Error?.Category, "folder", folderReceipt.Evidence);
        record(arg1: "folder", arg2: folder.Value.Id);
        await using var lifecycleConnection = new InfisicalConnection(origin, administrator, network);
        await using var lifecycle = new InfisicalDynamicClient(lifecycleConnection, new InfisicalDynamicScope(projectSlug, environmentSlug: "dev", path: "/" + folderName, Guid.Parse(folder.Value.Id)));
        using var profile = new NativeSqlDefinitionProfile(NativeSqlEngine.Postgres, backend.Host,
            backend.Port, username: "postgres", backend.Password, OwnedSqlBackend.Database,
            creationStatement: "CREATE ROLE \"{{username}}\" LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'; " +
                "GRANT SELECT ON sdk_probe TO \"{{username}}\";",
            revocationStatement: "REVOKE SELECT ON sdk_probe FROM \"{{username}}\"; DROP ROLE \"{{username}}\";",
            renewalStatement: "ALTER ROLE \"{{username}}\" VALID UNTIL '{{expiration}}';", sslEnabled: false);
        var target = lifecycle.Definition("sdk-sql");
        var createReceipt = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.CreateDefinition);
        var created = await lifecycle.CreateDefinitionAsync(target, profile,
            defaultTtl: new(TimeSpan.FromSeconds(60)), maximumTtl: new(TimeSpan.FromSeconds(300)), createReceipt, cancellationToken: cancellationToken);
        Require(created.Error?.Category, "definition-create", createReceipt.Evidence);
        record(arg1: "dynamic-definition", arg2: created.Value.Id.ToString("D"));
        var inspection = await lifecycle.InspectDefinitionAsync(target, cancellationToken);
        Require(inspection.Error?.Category, "definition-inspection", DispatchEvidence.NotDispatched);
        var before = await lifecycle.ListLeasesAsync(created.Value, cancellationToken);
        Require(before.Error?.Category, "empty-lease-list", DispatchEvidence.NotDispatched);
        await Assert.That(before.Value.Items.Count).IsEqualTo(0);
        var acquireReceipt = new InfisicalDynamicMutationReceipt(target, InfisicalDynamicOperation.Acquire);
        var acquired = await lifecycle.AcquireDatabaseAsync(created.Value, acquireReceipt,
            cancellationToken: cancellationToken);
        Require(acquired.Error?.Category, "acquire", acquireReceipt.Evidence);
        await Assert.That(acquireReceipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        using var lease = acquired.Value;
        record(arg1: "dynamic-lease", arg2: lease.Reference.Id.ToString("D"));
        using var credentials = lease.CopyCredentials().Value;
        string username = credentials.RevealUsername();
        string password = credentials.RevealPassword();
        var use = await backend.QueryAsync(username, password, statement: "SELECT value FROM sdk_probe;", cancellationToken);
        await Assert.That(use.ExitCode).IsEqualTo(0);
        await Assert.That(use.Output.Trim()).IsEqualTo("731");
        var write = await backend.QueryAsync(username, password, statement: "INSERT INTO sdk_probe VALUES (732);", cancellationToken);
        await Assert.That(write.ExitCode != 0).IsTrue();
        DateTimeOffset previous = lease.Observation.ExpiresAt;
        var renewReceipt = new InfisicalDynamicMutationReceipt(lease.Reference, InfisicalDynamicOperation.Renew);
        var renewed = await lifecycle.RenewAsync(lease, renewReceipt, new(TimeSpan.FromSeconds(120)), cancellationToken);
        Require(renewed.Error?.Category, "renew", renewReceipt.Evidence);
        await Assert.That(renewReceipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(renewed.Value.ExpiresAt > previous).IsTrue();
        var roleExpiry = await backend.QueryAsync(username, password,
            statement: "SELECT rolvaliduntil FROM pg_roles WHERE rolname = current_user;", cancellationToken);
        await Assert.That(roleExpiry.ExitCode).IsEqualTo(0);
        await Assert.That(DateTimeOffset.TryParse(roleExpiry.Output.Trim(),
            System.Globalization.CultureInfo.InvariantCulture, out var nativeExpiry)).IsTrue();
        await Assert.That(Math.Abs((nativeExpiry - renewed.Value.ExpiresAt).TotalSeconds) < 1).IsTrue();
        var revokeReceipt = new InfisicalDynamicMutationReceipt(lease.Reference, InfisicalDynamicOperation.Revoke);
        var revoked = await lifecycle.RevokeAsync(lease, revokeReceipt, cancellationToken: cancellationToken);
        Require(revoked.Error?.Category, "revoke", revokeReceipt.Evidence);
        await Assert.That(revokeReceipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        // Ordinary strings are deliberate test-only exports retained solely for
        // a fresh backend denial after the local lease handle becomes unusable.
        var denied = await backend.QueryAsync(username, password, statement: "SELECT value FROM sdk_probe;", cancellationToken);
        await Assert.That(denied.ExitCode != 0).IsTrue();
        var after = await lifecycle.ListLeasesAsync(created.Value, cancellationToken);
        Require(after.Error?.Category, "post-revoke-lease-list", DispatchEvidence.NotDispatched);
        await Assert.That(after.Value.Items.Count).IsEqualTo(0);
        foreach (bool cancelAfterCommit in new[] { false, true })
        {
            using var fault = new AcquireFaultTransport(cancelAfterCommit);
            await using var uncertainConnection = new InfisicalConnection(origin, administrator, new()
            {
                AllowLoopbackDevelopmentHttp = network.AllowLoopbackDevelopmentHttp,
                Transport = InfisicalTransportOptions.HostControlled(fault)
            });
            await using var uncertain = new InfisicalDynamicClient(uncertainConnection, lifecycle.Scope);
            var faultTarget = uncertain.Definition("sdk-sql");
            var observedDefinition = await uncertain.InspectDefinitionAsync(faultTarget, cancellationToken);
            Require(observedDefinition.Error?.Category, "fault-definition-inspection", DispatchEvidence.NotDispatched);
            var receipt = new InfisicalDynamicMutationReceipt(faultTarget, InfisicalDynamicOperation.Acquire);
            using var preCancelled = new CancellationTokenSource();
            preCancelled.Cancel();
            await Assert.That(async () => await uncertain.AcquireDatabaseAsync(observedDefinition.Value,
                receipt, cancellationToken: preCancelled.Token)).Throws<OperationCanceledException>();
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
            // Subscribe before issuance. The fault waits for a real upstream
            // success before cancellation or loss; it never repeats the request.
            Task committed = fault.Committed.Task;
            using var cancel = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            var pending = uncertain.AcquireDatabaseAsync(observedDefinition.Value, receipt,
                cancellationToken: cancel.Token).AsTask();
            await committed.WaitAsync(TimeSpan.FromSeconds(15), cancellationToken);
            if (cancelAfterCommit)
            {
                cancel.Cancel();
                await Assert.That(async () => await pending).Throws<OperationCanceledException>();
            }
            else await Assert.That((await pending).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
            await Assert.That((await uncertain.AcquireDatabaseAsync(observedDefinition.Value, receipt,
                cancellationToken: cancellationToken)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
            var actual = await lifecycle.ListLeasesAsync(created.Value, cancellationToken);
            Require(actual.Error?.Category, "uncertain-fresh-lease-inspection", DispatchEvidence.NotDispatched);
            await Assert.That(actual.Value.Items.Count).IsEqualTo(1);
            var orphan = actual.Value.Items.Single();
            record(arg1: "uncertain-dynamic-lease", arg2: orphan.Reference.Id.ToString("D"));
            // This independently selected reference authorizes explicit cleanup;
            // it does not reconcile the original uncertain issuance receipt.
            var cleanupReceipt = new InfisicalDynamicMutationReceipt(orphan.Reference, InfisicalDynamicOperation.Revoke);
            var cleanup = await lifecycle.RevokeLeaseAsync(orphan.Reference, cleanupReceipt,
                cancellationToken: cancellationToken);
            Require(cleanup.Error?.Category, "observed-orphan-cleanup", cleanupReceipt.Evidence);
            await Assert.That(cleanupReceipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        }
        Console.WriteLine("OWNED_SQL_ACQUIRE_USE_RENEW_REVOKE_EFFECTS_PASSED");
    }

    private static void Require(SecretErrorCategory? status, string step, DispatchEvidence evidence)
    {
        if (status != null)
            throw new InvalidOperationException($"Owned SQL {step}: {status}; evidence: {evidence}.");
    }

    private sealed class AcquireFaultTransport(bool holdForCancellation) : HttpMessageHandler
    {
        private readonly HttpMessageInvoker _upstream = new(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            ActivityHeadersPropagator = null
        });
        internal TaskCompletionSource Committed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            var response = await _upstream.SendAsync(request, cancellationToken);
            if (request.Method != HttpMethod.Post || request.RequestUri!.AbsolutePath != "/api/v1/dynamic-secrets/leases")
                return response;
            using (response)
            {
                if (!response.IsSuccessStatusCode)
                    throw new InvalidOperationException("Owned uncertain acquisition did not succeed upstream.");
                if (!Committed.TrySetResult())
                    throw new InvalidOperationException("Owned uncertain acquisition was duplicated.");
                if (holdForCancellation)
                    await new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)
                        .Task.WaitAsync(cancellationToken);
                throw new HttpRequestException("Owned acquisition response intentionally withheld.");
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _upstream.Dispose();
            base.Dispose(disposing);
        }
    }
}

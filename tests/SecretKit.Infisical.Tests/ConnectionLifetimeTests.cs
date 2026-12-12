using System.Net;
using System.Text;
using SecretKit.Core;

namespace SecretKit.Infisical.Tests;

public sealed class ConnectionLifetimeTests
{
    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task ClosingOneViewLeavesSiblingAndConnectionUsable(bool closeDynamic)
    {
        using var wire = new FailureEvidenceTests.Wire(request => new(HttpStatusCode.OK)
        {
            Content = new StringContent(request.RequestUri!.AbsolutePath switch
            {
                "/api/v1/dynamic-secrets" => "{\"dynamicSecrets\":[]}",
                "/api/v2/secret-rotations" => "{\"secretRotations\":[]}",
                _ => "{\"secrets\":[]}"
            }, Encoding.UTF8, "application/json")
        });
        var tokens = new FailureEvidenceTests.Tokens();
        await using var connection = new InfisicalConnection(new("https://api.test"), tokens,
            new() { Transport = InfisicalTransportOptions.HostControlled(wire) });
        await using var dynamic = new InfisicalDynamicClient(connection, new(projectSlug: "project", environmentSlug: "dev", path: "/", Guid.NewGuid()));
        await using var rotation = new InfisicalRotationClient(connection, new(connection.Authority, tokens, "project"));
        var inventory = new InfisicalInventoryClient(connection);
        var secrets = new InfisicalSecretClient(connection);
        SecretReference rotationScope = new(inventory.Authority, new InfisicalRotationScope("project"));

        if (closeDynamic)
        {
            await dynamic.DisposeAsync();
            await Assert.That((await rotation.ListAsync(rotationScope)).IsSuccess).IsTrue();
        }
        else
        {
            await rotation.DisposeAsync();
            await Assert.That((await dynamic.ListDefinitionsAsync()).IsSuccess).IsTrue();
        }
        var observed = await inventory.InspectAsync(new InfisicalInventoryScope(secrets.Authority, projectId: "project", environment: "dev", folder: "/"));
        await Assert.That(observed.IsSuccess).IsTrue();
        await Assert.That(observed.Value.IsComplete).IsTrue();
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task RootWaitsForBothAcceptedScopesRegardlessOfReleaseOrder(bool releaseDynamicFirst)
    {
        var runtime = new HeldTokens();
        var administration = new HeldTokens();
        await using var connection = new InfisicalConnection(new("https://api.test"), runtime);
        await using var dynamic = new InfisicalDynamicClient(connection, new(projectSlug: "project", environmentSlug: "dev", path: "/", Guid.NewGuid()));
        await using var rotation = new InfisicalRotationClient(connection, new(connection.Authority, administration, "project"));
        Task listDefinitions = dynamic.ListDefinitionsAsync().AsTask();
        var listRotations = rotation.ListAsync(new(connection.Authority, new InfisicalRotationScope("project"))).AsTask();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            await Task.WhenAll(runtime.Entered.Task, administration.Entered.Task).WaitAsync(deadline.Token);
            Task stop = connection.DisposeAsync().AsTask();
            await Task.WhenAll(runtime.Canceled.Task, administration.Canceled.Task).WaitAsync(deadline.Token);
            if (releaseDynamicFirst)
            {
                runtime.Release.TrySetResult();
                await Assert.That(async () => await listDefinitions.WaitAsync(deadline.Token)).Throws<OperationCanceledException>();
            }
            else
            {
                administration.Release.TrySetResult();
                await Assert.That((await listRotations.WaitAsync(deadline.Token)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
            }
            await Assert.That(stop.IsCompleted).IsFalse();
            runtime.Release.TrySetResult();
            administration.Release.TrySetResult();
            await stop.WaitAsync(deadline.Token);
            await Assert.That(async () => await listDefinitions.WaitAsync(deadline.Token)).Throws<OperationCanceledException>();
            await Assert.That((await listRotations.WaitAsync(deadline.Token)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        }
        finally
        {
            runtime.Release.TrySetResult();
            administration.Release.TrySetResult();
        }
    }

    private sealed class HeldTokens : IInfisicalTokenSource
    {
        internal TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource Canceled { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken)
        {
            using var registration = cancellationToken.Register(() => Canceled.TrySetResult());
            Entered.TrySetResult();
            await Release.Task;
            cancellationToken.ThrowIfCancellationRequested();
            return SecretOutcome<InfisicalAccessToken>.Failure(new SecretError(SecretErrorCode.Denied));
        }
    }
}

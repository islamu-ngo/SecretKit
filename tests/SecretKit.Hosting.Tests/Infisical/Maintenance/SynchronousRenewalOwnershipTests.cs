using System.Diagnostics;
using SecretKit.Extensions.Hosting.Infisical;
using SecretKit.Infisical;

namespace SecretKit.Hosting.Tests;

[NotInParallel]
public sealed class SynchronousRenewalOwnershipTests
{
    [Test]
    public async Task InlineTransportCannotRunRenewalListenersOnTheHostingWorkerStack()
    {
        var gate = new Lock();
        var time = new TokenMaintenanceTests.ManualTime(new DateTimeOffset(year: 2040, month: 1, day: 1, hour: 0, minute: 0, second: 55, TimeSpan.Zero));
        using var wire = new TokenMaintenanceTests.Wire((_, _) =>
            Task.FromResult(TokenMaintenanceTests.Json("synthetic")));
        await using var session = TokenMaintenanceTests.Session(time, wire);
        await using var helper = new InfisicalAuthenticationMaintenance(session, TimeSpan.FromSeconds(5));
        var observed = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == "SecretKit.Infisical",
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllData,
            ActivityStopped = activity =>
            {
                if ((string?)activity.GetTagItem("operation") != "Renewal") return;
                // Joining stop on the worker stack would wait on the current callback.
                if (gate.IsHeldByCurrentThread)
                {
                    observed.TrySetResult(false);
                    return;
                }
                try
                {
                    helper.StopAsync(default).WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
                    observed.TrySetResult(true);
                }
                catch (Exception error) { observed.TrySetException(error); }
            }
        };
        ActivitySource.AddActivityListener(listener);

        Task starting;
        lock (gate) starting = helper.StartAsync(default);
        await starting;
        await Assert.That(await observed.Task.WaitAsync(TimeSpan.FromSeconds(10))).IsTrue();
        await Assert.That(session.LastRenewal?.Evidence).IsEqualTo(InfisicalRenewalEvidence.Applied);
        await Assert.That(helper.State).IsEqualTo(AuthenticationMaintenanceState.Stopped);
    }
}

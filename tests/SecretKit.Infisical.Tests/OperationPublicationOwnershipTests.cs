using SecretKit.Core;
using SecretKit.Internal;

namespace SecretKit.Infisical.Tests;

public sealed class OperationPublicationOwnershipTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task CancellationDuringEvidenceSamplingRetiresUnpublishedSuccess(bool shutdown)
    {
        using var source = new CancellationTokenSource();
        var result = new Candidate();
        var observation = new OperationObservation();
        int samples = 0;

        var canceled = await Assert.That(async () => await OperationBudget.RunAsync(
            TimeSpan.FromSeconds(10), TimeProvider.System,
            _ => ValueTask.FromResult(SecretOutcome<Candidate>.Success(result)), observation,
            () =>
            {
                samples++;
                source.Cancel();
                return DispatchEvidence.Applied;
            }, shutdown: shutdown ? source.Token : default, caller: shutdown ? default : source.Token))
            .Throws<OperationCanceledException>();

        await Assert.That(canceled!.CancellationToken).IsEqualTo(source.Token);
        await Assert.That(samples).IsEqualTo(1);
        await Assert.That(result.Disposals).IsEqualTo(1);
        await Assert.That(observation.Completion?.Dispatch).IsEqualTo(DispatchEvidence.Applied);
        var expected = shutdown ? OperationTermination.ShutdownCanceled : OperationTermination.CallerCanceled;
        await Assert.That(observation.Completion?.Termination).IsEqualTo(expected);
        await Assert.That(observation.Cancellation).IsEqualTo(expected);
    }

    private sealed class Candidate : IDisposable
    {
        internal int Disposals { get; private set; }
        public void Dispose() => Disposals++;
    }
}

using SecretKit.Internal;

namespace SecretKit.Infisical.Internal;

internal sealed record InfisicalOperationTiming(TimeSpan Timeout, TimeProvider Clock);

// Borrowed admission, not authority to close the root or dispose its transport.
internal sealed class InfisicalOperationAdmission(AsyncOperationDrain drain, Func<bool> closed,
    CancellationToken shutdown)
{
    internal CancellationToken Shutdown { get; } = shutdown;
    internal bool IsClosed => closed();
    internal IDisposable Enter() => drain.Enter();
    internal AsyncOperationDrain.Scope CreateScope() => drain.CreateScope();
    internal void Check(CancellationToken caller)
    {
        caller.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(IsClosed, typeof(InfisicalConnection));
    }
}

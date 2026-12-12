namespace SecretKit.Extensions.Configuration.Internal.Generations;

// The initial reference belongs to publication. Retain requires a live owner;
// only the caller that changes one to zero may retire the payload.
internal sealed class GenerationPins
{
    private int _count = 1;

    internal void Retain() => Change(1);
    internal bool ReleaseLast() => Change(-1) == 0;

    private int Change(int delta)
    {
        int observed = Volatile.Read(ref _count);
        while (observed != 0)
        {
            int next = checked(observed + delta);
            int previous = Interlocked.CompareExchange(location1: ref _count, value: next, comparand: observed);
            if (previous == observed) return next;
            observed = previous;
        }
        throw new InvalidOperationException("The generation has no live pins.");
    }
}

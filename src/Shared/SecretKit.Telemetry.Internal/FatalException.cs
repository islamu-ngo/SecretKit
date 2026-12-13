namespace SecretKit.Telemetry.Internal;

internal static class FatalException
{
    private static long _diagnosticFailures;
    internal static long DiagnosticFailures => Interlocked.Read(ref _diagnosticFailures);
    internal static void RecordDiagnosticFailure() => Interlocked.Increment(ref _diagnosticFailures);

    internal static Exception? Find(Exception error)
    {
        if (error is OutOfMemoryException or AccessViolationException or StackOverflowException) return error;
        if (error is AggregateException aggregate)
            foreach (var cause in aggregate.InnerExceptions)
                if (Find(cause) is { } fatal) return fatal;
        if (error.InnerException is { } inner) return Find(inner);
        return null;
    }
}

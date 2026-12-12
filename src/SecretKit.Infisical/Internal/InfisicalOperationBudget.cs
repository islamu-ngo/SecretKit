using System.Buffers;
using System.Runtime.ExceptionServices;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Internal;
using SecretKit.Telemetry.Internal;

namespace SecretKit.Infisical.Internal;

internal sealed class InfisicalOperationBudget(TimeSpan timeout, TimeProvider time, CancellationToken caller,
    CancellationToken shutdown = default) : OperationBudget(timeout, time, caller, shutdown)
{
    internal static readonly SearchValues<char> ControlCharacters =
        SearchValues.Create(Enumerable.Range(start: 0, count: 0x20).Concat(Enumerable.Range(start: 0x7F, count: 0x21)).Select(static c => (char)c).ToArray());

    internal static readonly SearchValues<char> VisibleAsciiCharacters =
        SearchValues.Create(Enumerable.Range(start: 0x21, count: 0x7E - 0x21 + 1).Select(static c => (char)c).ToArray());
    internal static SecretOutcome<byte[]> Serialize(Action<Utf8JsonWriter> write, int maximum) =>
        BoundedJson.Serialize(write, maximum);

    internal static SecretOutcome<byte[]> SerializeAccessToken(SecretMaterial token, int maximum) =>
        token.Use(maximum, static (chars, limit) =>
        {
            if (chars.Length is < 1 or > 16384 || chars.ContainsAny(ControlCharacters))
                return SecretOutcome<byte[]>.Failure(new SecretError(SecretErrorCode.Invalid));
            using var buffer = new BoundedRequestBuffer(limit);
            try
            {
                using (var writer = new Utf8JsonWriter(buffer))
                {
                    writer.WriteStartObject();
                    writer.WriteString("accessToken", chars);
                    writer.WriteEndObject();
                }
                return SecretOutcome<byte[]>.Success(buffer.ToArray());
            }
            catch (RequestBodyBudgetExceededException)
            {
                return SecretOutcome<byte[]>.Failure(new SecretError(SecretErrorCode.RequestTooLarge));
            }
        });

    internal static void WriteStringIfNotNull(Utf8JsonWriter writer, string propertyName, string? value)
    {
        if (value is not null) writer.WriteString(propertyName, value);
    }

    internal static void WriteOptionalNumber(Utf8JsonWriter writer, string propertyName, double? value)
    {
        if (value is { } number) writer.WriteNumber(propertyName, number);
    }

    // Keep an inner deadline where required without dropping the outer publication owner.
    internal static InfisicalOperationBudget CreateChild(OperationBudget parent, TimeSpan timeout, TimeProvider time,
        CancellationToken shutdown) =>
        new(timeout, time, caller: parent.Token, shutdown) { CallbackObservations = parent.CallbackObservations };

    internal static async ValueTask<SecretOutcome<T>> RunWithBudgetAsync<T>(TimeSpan timeout, TimeProvider time,
        InfisicalOperation? operation, Func<OperationBudget, ValueTask<SecretOutcome<T>>> execute,
        Func<DispatchEvidence>? evidence = null, OperationObservation? observation = null,
        DiagnosticPublication.Scope? publication = null, CancellationToken shutdown = default,
        CancellationToken caller = default) where T : notnull
    {
        caller.ThrowIfCancellationRequested();
        OperationDiagnosticStart? started = InfisicalDiagnostics.Capture(time);
        using var callbacks = InfisicalDiagnostics.HoldPublication();
        observation ??= new();
        SecretOutcome<T>? result = null;
        try
        {
            result = await OperationBudget.RunAsync(timeout, time, ExecuteAsync, observation, evidence, shutdown, caller)
                .ConfigureAwait(false);
        }
        finally
        {
            OperationDiagnosticInterval? interval = InfisicalDiagnostics.Complete(started, time, out var timingFailure);
            // A cancellation callback can complete a host ValueTask inline. Join export on
            // a separate stack only in this case, so a listener can wait on notification.
            Exception? Publish() => PublishDiagnostics(callbacks, publication, operation, observation, interval);
            Exception? exportFailure = shutdown.IsCancellationRequested || caller.IsCancellationRequested ||
                observation.Cancellation is not null ? await Task.Run(Publish).ConfigureAwait(false) : Publish();
            if ((timingFailure ?? exportFailure) is { } fatal && result is not null)
            {
                if (result.IsSuccess && result.Value is IDisposable owned) owned.Dispose();
                ExceptionDispatchInfo.Throw(fatal);
            }
        }
        return result;

        ValueTask<SecretOutcome<T>> ExecuteAsync(OperationBudget budget)
        {
            budget.CallbackObservations = callbacks;
            return execute(budget);
        }
    }

    private static Exception? PublishDiagnostics(DiagnosticPublication.Scope callbacks,
        DiagnosticPublication.Scope? publication, InfisicalOperation? operation, OperationObservation observation,
        OperationDiagnosticInterval? interval)
    {
        var callbackFailure = callbacks.Finish(publication);
        if (operation is not { } selected || observation.Completion is not { } completion) return callbackFailure;
        var exportFailure = InfisicalDiagnostics.Emit(selected, completion, interval, publication);
        return callbackFailure ?? exportFailure;
    }
}

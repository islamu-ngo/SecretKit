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
        SearchValues.Create(Enumerable.Range(0, 0x20).Concat(Enumerable.Range(0x7F, 0x21)).Select(static c => (char)c).ToArray());

    internal static readonly SearchValues<char> VisibleAsciiCharacters =
        SearchValues.Create(Enumerable.Range(0x21, 0x7E - 0x21 + 1).Select(static c => (char)c).ToArray());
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
        new(timeout, time, parent.Token, shutdown) { CallbackObservations = parent.CallbackObservations };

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
            Exception? exportFailure = null;
            Exception? callbackFailure;
            if (operation is { } selected && observation.Completion is { } completion)
            {
                // Leave a synchronous shutdown notification before listeners can join disposal.
                await Task.CompletedTask.ConfigureAwait(ConfigureAwaitOptions.ForceYielding);
                callbackFailure = callbacks.Finish(publication);
                exportFailure = InfisicalDiagnostics.Emit(selected, completion, interval, publication);
            }
            else callbackFailure = callbacks.Finish(publication);
            if ((timingFailure ?? callbackFailure ?? exportFailure) is { } fatal && result is not null)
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
}

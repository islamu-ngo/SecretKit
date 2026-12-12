using System.Net;
using System.Runtime.ExceptionServices;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Telemetry.Internal;

namespace SecretKit.Internal;

internal static class HttpFailureResponse
{
    internal static TimeSpan? RetryAfter(HttpResponseMessage response, TimeProvider time)
    {
        if (response.StatusCode is not (HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable))
            return null;
        TimeSpan? advice = response.Headers.RetryAfter?.Delta;
        if (advice is null && response.Headers.RetryAfter?.Date is { } date)
        {
            try { advice = date - time.GetUtcNow(); }
            catch (Exception error)
            {
                // A failed host clock cannot erase the classified HTTP status.
                if (FatalException.Find(error) is { } fatal) ExceptionDispatchInfo.Throw(fatal);
                return null;
            }
        }
        return advice is { } value ? TimeSpan.FromTicks(Math.Clamp(value: value.Ticks, min: 0, max: TimeSpan.FromDays(1).Ticks)) : null;
    }

    // The operation has already classified the response and considered dispatch.
    // Reading optional detail cannot replace a known rejection with invalid data.
    internal static async ValueTask<SecretOutcome<T>> ReadAsync<T>(HttpResponseMessage response,
        int maximumBytes, TimeProvider time, SecretErrorCode code,
        Func<JsonElement, HttpStatusCode, SecretError, SecretError> project,
        Action<int>? consumeBytes = null, CancellationToken cancellationToken = default) where T : notnull
    {
        var fallback = new SecretError(code);
        if (fallback.IsRetryable && RetryAfter(response, time) is { } advice)
        {
            fallback = new SecretError(code, advice);
        }

        SecretError error = await ReadDetailAsync(response, maximumBytes, fallback, project,
            consumeBytes, cancellationToken).ConfigureAwait(false);
        return SecretOutcome<T>.Failure(error);
    }

    private static SecretError MarkResponseDetailLimit(SecretError error) =>
        error.Code is SecretErrorCode.Invalid or SecretErrorCode.Denied or SecretErrorCode.NotFoundOrInaccessible or
            SecretErrorCode.Conflict or SecretErrorCode.Throttled or SecretErrorCode.Unavailable or SecretErrorCode.Unknown
            ? error.WithResponseDetailLimitExceeded()
            : error;

    private static async ValueTask<SecretError> ReadDetailAsync(HttpResponseMessage response, int maximumBytes,
        SecretError fallback, Func<JsonElement, HttpStatusCode, SecretError, SecretError> project,
        Action<int>? consumeBytes, CancellationToken cancellationToken)
    {
        if (response.IsSuccessStatusCode) return fallback;
        try
        {
            if (response.Content.Headers.ContentLength > maximumBytes)
            {
                cancellationToken.ThrowIfCancellationRequested();
                return MarkResponseDetailLimit(fallback);
            }

            using JsonDocument? document = await BoundedJson.ReadJsonAsync(
                response, maximumBytes, maxDepth: 16, allowDuplicateProperties: false,
                onChunkRead: consumeBytes is null ? null : chunk =>
                {
                    consumeBytes(chunk);
                    return true;
                },
                cancellationToken).ConfigureAwait(false);
            // This reader's accounting callback never declines a chunk. A null
            // document therefore means the byte budget was exceeded, not malformed JSON.
            if (document is null)
            {
                cancellationToken.ThrowIfCancellationRequested();
                return MarkResponseDetailLimit(fallback);
            }
            SecretError projected = project(document.RootElement, response.StatusCode, fallback);
            cancellationToken.ThrowIfCancellationRequested();
            return projected;
        }
        catch (Exception error) when (FatalException.Find(error) is { } fatal && !ReferenceEquals(error, fatal))
        {
            ExceptionDispatchInfo.Throw(fatal);
            throw;
        }
        catch (OperationCanceledException)
        {
            // Detail is optional. The operation owner still enforces caller and
            // shutdown cancellation; an elapsed detail budget cannot erase HTTP evidence.
            return fallback;
        }
        catch (Exception error) when (error is JsonException or HttpRequestException or IOException or
            InvalidOperationException or NotSupportedException)
        {
            return fallback;
        }
    }
}

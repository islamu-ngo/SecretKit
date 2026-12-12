using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Internal;

internal static class BoundedJson
{
    internal static async ValueTask<JsonDocument?> ReadJsonAsync(
        HttpResponseMessage response,
        int maximumBytes,
        int maxDepth,
        bool allowDuplicateProperties = false,
        Func<int, bool>? onChunkRead = null,
        CancellationToken cancellationToken = default)
    {
        // Accounting callbacks observe actual wire bytes, including the overflow byte.
        if (onChunkRead is null && response.Content.Headers.ContentLength > maximumBytes)
            return null;

        byte[] buffer = RentBuffer(response.Content.Headers.ContentLength, maximumBytes);
        int length = 0;
        try
        {
            Stream body = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            await using var bodyDisposal = body.ConfigureAwait(false);
            while (true)
            {
                if (length >= buffer.Length && !TryGrow(ref buffer, length, maximumBytes))
                    return null;

                int writable = Math.Min(val1: buffer.Length - length, val2: maximumBytes + 1 - length);
                int read = await body.ReadAsync(buffer.AsMemory(start: length, length: writable), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                    break;
                length += read;
                if (onChunkRead is not null && !onChunkRead(read))
                    return null;
                cancellationToken.ThrowIfCancellationRequested();
                if (length > maximumBytes)
                    return null;
            }

            // JsonDocument.Parse(Stream) copies the payload into JsonDocument's owned buffer so
            // the pooled transport read buffer can be zeroed and returned before this method exits.
            using var input = new MemoryStream(buffer, index: 0, count: length, writable: false);
            return JsonDocument.Parse(input, new JsonDocumentOptions
            {
                MaxDepth = maxDepth,
                AllowDuplicateProperties = allowDuplicateProperties
            });
        }
        finally
        {
            ClearAndReturn(buffer);
        }
    }

    private static byte[] RentBuffer(long? contentLength, int maximumBytes) =>
        ArrayPool<byte>.Shared.Rent(contentLength is { } length and > 0
            ? (int)Math.Min(val1: maximumBytes, val2: length) + 1
            : Math.Min(val1: maximumBytes + 1, val2: 8192));

    private static bool TryGrow(ref byte[] buffer, int length, int maximumBytes)
    {
        if (length > maximumBytes)
            return false;
        int capacity = Math.Min(val1: maximumBytes + 1, val2: Math.Max(val1: buffer.Length * 2, val2: buffer.Length + 8192));
        if (capacity <= buffer.Length)
            return false;
        byte[] grown = ArrayPool<byte>.Shared.Rent(capacity);
        buffer.AsSpan(start: 0, length).CopyTo(grown);
        ClearAndReturn(buffer);
        buffer = grown;
        return true;
    }

    private static void ClearAndReturn(byte[] buffer)
    {
        CryptographicOperations.ZeroMemory(buffer);
        ArrayPool<byte>.Shared.Return(buffer, clearArray: false);
    }

    internal static SecretOutcome<byte[]> Serialize(Action<Utf8JsonWriter> write, int maximum)
    {
        using var buffer = new BoundedRequestBuffer(maximum);
        try
        {
            using (var writer = new Utf8JsonWriter(buffer)) write(writer);
            return buffer.WrittenSpan.IsEmpty
                ? SecretOutcome<byte[]>.Failure(new SecretError(SecretErrorCode.Invalid))
                : SecretOutcome<byte[]>.Success(buffer.ToArray());
        }
        catch (RequestBodyBudgetExceededException)
        {
            return SecretOutcome<byte[]>.Failure(new SecretError(SecretErrorCode.RequestTooLarge));
        }
        catch (Exception error) when (error is NotSupportedException or JsonException)
        {
            return SecretOutcome<byte[]>.Failure(new SecretError(SecretErrorCode.Invalid));
        }
    }
}

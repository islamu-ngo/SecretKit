using System.Buffers;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Telemetry.Internal;

namespace SecretKit.Internal;

internal sealed class StructuralJsonException() : JsonException("Invalid response JSON structure.");

internal static class StreamingJson
{
    // The response itself and all converted material remain caller-owned.
    internal static ValueTask<T?> ReadAsync<T>(HttpResponseMessage response, int maximumBytes,
        JsonTypeInfo<T> metadata, CancellationToken token, StreamingJsonLimits? limits = null) =>
        ReadAsync(response, maximumBytes, metadata, null, token, limits);

    internal static ValueTask<T?> ReadAsync<T>(HttpResponseMessage response, int maximumBytes,
        JsonTypeInfo<T> metadata, Func<int, bool>? onChunkRead, CancellationToken token,
        StreamingJsonLimits? limits = null) =>
        ReadCoreAsync(response, maximumBytes, metadata, onChunkRead, limits, null, preserveCompletedAcknowledgement: false, token);

    // The caller must validate and record the effect, then check cancellation
    // before publishing. Cancellation during body I/O still aborts the read.
    internal static ValueTask<T?> ReadAcknowledgementAsync<T>(HttpResponseMessage response, int maximumBytes,
        JsonTypeInfo<T> metadata, CancellationToken token, StreamingJsonLimits? limits = null,
        JsonRowEvidence? rows = null) =>
        ReadCoreAsync(response, maximumBytes, metadata, null, limits, rows, preserveCompletedAcknowledgement: true, token);

    private static async ValueTask<T?> ReadCoreAsync<T>(HttpResponseMessage response, int maximumBytes,
        JsonTypeInfo<T> metadata, Func<int, bool>? onChunkRead,
        StreamingJsonLimits? limits, JsonRowEvidence? rows, bool preserveCompletedAcknowledgement, CancellationToken token)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumBytes);
        ArgumentOutOfRangeException.ThrowIfEqual(value: maximumBytes, other: int.MaxValue);
        token.ThrowIfCancellationRequested();
        Stream body = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
        var bounded = new BoundedResponseStream(body, maximumBytes, onChunkRead);
        bool completed = false;
        try
        {
            using var validating = new ValidatingStream(bounded, maximumBytes, metadata.Options.MaxDepth,
                limits, rows, preserveCompletedAcknowledgement, token);
            T? result = default;
            bool typedFailure = false;
            try
            {
                // The validating stream owns the I/O token. Keeping the serializer
                // token separate lets a completed EOF acknowledgement reach its owner.
                result = await JsonSerializer.DeserializeAsync(validating, metadata,
                    preserveCompletedAcknowledgement ? CancellationToken.None : token).ConfigureAwait(false);
            }
            catch (JsonException)
            {
                // Serializer errors can contain wire paths or converter diagnostics.
                typedFailure = true;
            }

            // Keep validating even when a converter rejects early. This same reader
            // also remembers invalid read-ahead from inside DeserializeAsync.
            await validating.SettleAsync(token).ConfigureAwait(false);
            if (typedFailure)
                throw new JsonException("Invalid response JSON for the expected type.");
            completed = true;
            return result;
        }
        finally
        {
            try { await bounded.DisposeAsync().ConfigureAwait(false); }
            // An ordinary cleanup failure is secondary to the failed read.
            catch (Exception error) when (!completed && FatalException.Find(error) is null) { }
            catch (Exception error) when (FatalException.Find(error) is { } fatal)
            {
                ExceptionDispatchInfo.Throw(fatal);
            }
        }
    }

    private sealed class ValidatingStream(BoundedResponseStream body, int maximumBytes, int maxDepth,
        StreamingJsonLimits? limits, JsonRowEvidence? rows, bool preserveCompletedAcknowledgement,
        CancellationToken sourceToken) : Stream
    {
        private readonly StreamingJsonValidator _validator = new(maxDepth, limits, rows);
        private byte[] _buffer = ArrayPool<byte>.Shared.Rent(Math.Min(val1: 4096, val2: maximumBytes + 1));
        private int _position;
        private int _validated;
        private int _end;
        private bool _atStart = true;
        private bool _invalid;
        private bool _eof;

        public override async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
        {
            if (destination.IsEmpty) return 0;
            await EnsureValidatedAsync(sourceToken).ConfigureAwait(false);
            if (_invalid) throw new StructuralJsonException();
            int count = Math.Min(val1: destination.Length, val2: _validated - _position);
            _buffer.AsMemory(start: _position, length: count).CopyTo(destination);
            _position += count;
            return count;
        }

        internal async ValueTask SettleAsync(CancellationToken token)
        {
            while (!_eof && !_invalid)
            {
                _position = _validated;
                await EnsureValidatedAsync(token).ConfigureAwait(false);
            }
            if (_invalid)
            {
                // Once invalid, no subsequent byte can repair the structure.
                // Still give the bounded transport a chance to report overflow,
                // cancellation or I/O failure, without growing the scratch.
                try
                {
                    while (!_eof)
                    {
                        _eof = await body.ReadAsync(_buffer.AsMemory(start: 0, length: Math.Min(val1: _buffer.Length, val2: 4096)), token)
                            .ConfigureAwait(false) == 0;
                        CryptographicOperations.ZeroMemory(_buffer);
                    }
                }
                finally { CryptographicOperations.ZeroMemory(_buffer); }
            }

            CheckCancellation(token);
            if (_invalid) throw new StructuralJsonException();
        }

        private async ValueTask EnsureValidatedAsync(CancellationToken token)
        {
            CheckCancellation(token);
            while (_position == _validated && !_invalid && !_eof)
            {
                Compact();
                int initial = _end;
                // On repeated partial-token results, double the input available
                // to the parser before rescanning. Otherwise tiny transport reads
                // could cause quadratic work on one long string or number.
                int target = initial == 0 ? 1 : Math.Min(val1: maximumBytes + 1, val2: initial + Math.Min(val1: initial, val2: maximumBytes + 1 - initial));
                do
                {
                    if (_end == Math.Min(val1: _buffer.Length, val2: maximumBytes + 1))
                        Grow();
                    int read = await body.ReadAsync(
                        _buffer.AsMemory(start: _end, length: Math.Min(val1: _buffer.Length, val2: maximumBytes + 1) - _end), token)
                        .ConfigureAwait(false);
                    _eof = read == 0;
                    _end += read;
                }
                while (!_eof && _end < target);

                CheckCancellation(token);
                Validate();
            }
        }

        private void CheckCancellation(CancellationToken token)
        {
            if (!preserveCompletedAcknowledgement || !_eof) token.ThrowIfCancellationRequested();
        }

        private void Compact()
        {
            int remaining = _end - _validated;
            _buffer.AsSpan(start: _validated, length: remaining).CopyTo(_buffer);
            CryptographicOperations.ZeroMemory(_buffer.AsSpan(start: remaining, length: _end - remaining));
            _end = remaining;
            _position = _validated = 0;
        }

        private void Grow()
        {
            // BoundedResponseStream cannot return the extra overflow byte.
            int capacity = _end + Math.Min(val1: _end, val2: maximumBytes + 1 - _end);
            byte[] next = ArrayPool<byte>.Shared.Rent(capacity);
            _buffer.AsSpan(start: 0, length: _end).CopyTo(next);
            ReturnScratch();
            _buffer = next;
        }

        private void Validate()
        {
            if (_atStart)
            {
                // Preserve the prior stream parser's acceptance of a UTF-8 BOM.
                ReadOnlySpan<byte> bom = "\uFEFF"u8;
                ReadOnlySpan<byte> input = _buffer.AsSpan(start: 0, length: _end);
                if (!_eof && input.Length < bom.Length && bom.StartsWith(input)) return;
                if (input.StartsWith(bom)) _position = _validated = bom.Length;
                _atStart = false;
            }

            try
            {
                _validated += _validator.Consume(_buffer.AsSpan(start: _validated, length: _end - _validated), _eof);
            }
            catch (Exception error) when (error is JsonException or InvalidOperationException)
            {
                // An invalid encoded name can also fail while unescaping.
                _invalid = true;
                _validator.ClearNames();
                CryptographicOperations.ZeroMemory(_buffer);
            }
        }

        private void ReturnScratch()
        {
            CryptographicOperations.ZeroMemory(_buffer);
            ArrayPool<byte>.Shared.Return(_buffer);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && _buffer.Length != 0)
            {
                _validator.ClearNames();
                ReturnScratch();
                _buffer = [];
            }
            base.Dispose(disposing);
        }

        public override bool CanRead => _buffer.Length != 0;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}

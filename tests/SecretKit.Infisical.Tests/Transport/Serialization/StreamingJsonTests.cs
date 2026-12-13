using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Internal;

namespace SecretKit.Infisical.Tests;

public sealed class StreamingJsonTests
{
    private static readonly TimeSpan BarrierTimeout = TimeSpan.FromSeconds(10);
    private static readonly string Prefix = """{"Material":"fixture","skip":""" + new string(' ', 256);
    private static readonly string WrongType = """{"Material":42,"skip":""" + new string(' ', 256);

    [Test]
    [Arguments("{}", false)]
    [Arguments("""{"a":1,"\u0061":2}""", true)]
    [Arguments("[}", true)]
    public async Task MaterialConversionHappensBeforeTailAndRemainsCallerOwned(string tail, bool invalid)
    {
        using var capture = new Capture();
        using var body = new Body(Prefix, tail: tail + "}", gated: true);
        using var response = new HttpResponseMessage { Content = new StreamContent(body) };
        Task<StreamingFixture?> pending = Read(response, capture).AsTask();
        try
        {
            SecretMaterial material = await capture.Converted.Task.WaitAsync(BarrierTimeout);
            await body.TailRequested.Task.WaitAsync(BarrierTimeout);
            await Assert.That(pending.IsCompleted).IsFalse();
            await Assert.That(material.UseUtf8(bytes => bytes.SequenceEqual("fixture"u8))).IsTrue();
            body.ReleaseTail();
            if (invalid)
                await Assert.That(async () => await pending).Throws<StructuralJsonException>();
            else
                await Assert.That((await pending)?.Material).IsSameReferenceAs(material);
            await Assert.That(body.Disposed).IsTrue();

            capture.Dispose();
            await Assert.That(() => material.GetUtf8ByteCount()).Throws<ObjectDisposedException>();
        }
        finally
        {
            body.ReleaseTail();
            try { await pending.WaitAsync(BarrierTimeout); }
            catch (JsonException) { }
        }
    }

    [Test]
    [Arguments("""{"Material":"fixture","skip":{"a":1,"\u0061":2}}""")]
    [Arguments("""{"Material":"fixture","skip":{"🔒":1,"\ud83d\udd12":2}}""")]
    [Arguments("""{"Material":"fixture","skip":0} []""")]
    [Arguments("""{"Material":"fixture","skip": [}""")]
    [Arguments("""{"Material":"fixture","skip":"\ud800"}""")]
    [Arguments("""{"Material":"fixture","skip":"\udc00"}""")]
    public async Task InvalidReadAheadDoesNotReachTheConverter(string json)
    {
        using var capture = new Capture();
        using var body = new Body(prefix: json, tail: "");
        using var response = new HttpResponseMessage { Content = new StreamContent(body) };

        await Assert.That(async () => await Read(response, capture)).Throws<StructuralJsonException>();

        await Assert.That(capture.Converted.Task.IsCompleted).IsFalse();
        await Assert.That(body.Disposed).IsTrue();
    }

    [Test]
    public async Task EscapedNamesAcrossReadsAreScopedToTheirOwnObject()
    {
        const string json = """{"Material":"fixture","skip":[{"\ud83d\udd12":1},{"🔒":2}]}""";
        using var capture = new Capture();
        using var body = new Body(prefix: json, tail: "", chunkSize: 1);
        using var response = new HttpResponseMessage { Content = new StreamContent(body) };

        StreamingFixture? result = await Read(response, capture, Encoding.UTF8.GetByteCount(json));

        await Assert.That(result?.Material).IsSameReferenceAs(await capture.Converted.Task);
        await Assert.That(body.BytesRead).IsEqualTo(Encoding.UTF8.GetByteCount(json));
        await Assert.That(body.SawEof).IsTrue();
    }

    [Test]
    public async Task DepthLimitAppliesInsideSkippedMetadata()
    {
        string json = """{"Material":"fixture","skip":""" + new string('[', 32) + "0" + new string(']', 32) + "}";
        using var capture = new Capture();
        using var body = new Body(prefix: json, tail: "", chunkSize: 7);
        using var response = new HttpResponseMessage { Content = new StreamContent(body) };

        await Assert.That(async () => await Read(response, capture)).Throws<StructuralJsonException>();

        await Assert.That(body.SawEof).IsTrue();
    }

    [Test]
    [Arguments("{}", "typed", false)]
    [Arguments("[}", "structural", false)]
    [Arguments("""{"x":1,"\u0078":2}""", "structural", false)]
    [Arguments("{}", "overflow", true)]
    [Arguments("[}", "overflow", true)]
    public async Task EarlyTypedFailureSettlesTailBeforeClassifying(string tail, string expected, bool oversized)
    {
        using var capture = new Capture();
        using var body = new Body(prefix: WrongType, tail: tail + "}" + (oversized ? new string(' ', 1024) : ""),
            gated: true, chunkSize: 8);
        using var response = new HttpResponseMessage { Content = new StreamContent(body) };
        response.Content.Headers.ContentLength = 4;
        int cap = WrongType.Length + 32;
        Task<StreamingFixture?> pending = Read(response, capture, cap).AsTask();
        try
        {
            await capture.Rejected.Task.WaitAsync(BarrierTimeout);
            await body.TailRequested.Task.WaitAsync(BarrierTimeout);
            body.ReleaseTail();
            Exception? error = null;
            try { await pending; }
            catch (Exception failure) when (failure is JsonException or ResponseBudgetExceededException)
            { error = failure; }

            Type type = expected switch
            {
                "typed" => typeof(JsonException),
                "structural" => typeof(StructuralJsonException),
                "overflow" => typeof(ResponseBudgetExceededException),
                _ => throw new InvalidOperationException()
            };
            await Assert.That(error?.GetType()).IsEqualTo(type);
            await Assert.That(error?.InnerException).IsNull();
            await Assert.That(error?.Message.Contains("sensitive diagnostic", StringComparison.Ordinal)).IsFalse();
            await Assert.That(body.BytesRead).IsEqualTo(oversized ? cap + 1 : WrongType.Length + tail.Length + 1);
            await Assert.That(body.SawEof).IsEqualTo(!oversized);
            await Assert.That(body.Disposed).IsTrue();
        }
        finally { body.ReleaseTail(); }
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task TransportFailureWhileSettlingTakesPrecedenceAndDisposesBody(bool cancel)
    {
        using var token = new CancellationTokenSource();
        using var capture = new Capture();
        using var body = new Body(prefix: WrongType, tail: "", gated: true, failTail: true);
        using var response = new HttpResponseMessage { Content = new StreamContent(body) };
        Task<StreamingFixture?> pending = Read(response, capture, token: token.Token).AsTask();
        try
        {
            await capture.Rejected.Task.WaitAsync(BarrierTimeout);
            await body.TailRequested.Task.WaitAsync(BarrierTimeout);
            if (cancel)
            {
                await token.CancelAsync();
                await Assert.That(async () => await pending).Throws<OperationCanceledException>();
            }
            else
            {
                body.ReleaseTail();
                await Assert.That(async () => await pending).Throws<IOException>();
            }
            await Assert.That(body.Disposed).IsTrue();
            response.StatusCode = System.Net.HttpStatusCode.Accepted;
        }
        finally { body.ReleaseTail(); }
    }

    private static ValueTask<StreamingFixture?> Read(HttpResponseMessage response, Capture capture,
        int cap = 4096, CancellationToken token = default)
    {
        JsonSerializerOptions options = new() { DefaultBufferSize = 128, MaxDepth = 32 };
        options.Converters.Add(capture);
        JsonTypeInfo<StreamingFixture> metadata = new StreamingFixtureContext(options).StreamingFixture;
        return StreamingJson.ReadAsync(response, cap, metadata, token);
    }

    private sealed class Capture : JsonConverter<SecretMaterial>, IDisposable
    {
        internal TaskCompletionSource<SecretMaterial> Converted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource Rejected { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public override SecretMaterial Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
        {
            if (reader.TokenType != JsonTokenType.String)
            {
                Rejected.SetResult();
                throw new JsonException("sensitive diagnostic");
            }
            Span<byte> bytes = stackalloc byte[32];
            try
            {
                SecretMaterial material = SecretMaterial.FromUtf8(bytes[..reader.CopyString(bytes)]);
                Converted.SetResult(material);
                return material;
            }
            finally { bytes.Clear(); }
        }

        public override void Write(Utf8JsonWriter writer, SecretMaterial value, JsonSerializerOptions options) =>
            throw new NotSupportedException();

        public void Dispose()
        {
            if (Converted.Task.IsCompletedSuccessfully) Converted.Task.Result.Dispose();
        }
    }

    private sealed class Body(string prefix, string tail, bool gated = false, bool failTail = false,
        int chunkSize = int.MaxValue) : Stream
    {
        private readonly byte[] _prefix = Encoding.UTF8.GetBytes(prefix);
        private readonly byte[] _tail = Encoding.UTF8.GetBytes(tail);
        private readonly TaskCompletionSource _release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource TailRequested { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal int BytesRead { get; private set; }
        internal bool SawEof { get; private set; }
        internal bool Disposed { get; private set; }
        internal void ReleaseTail() => _release.TrySetResult();

        public override async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
        {
            if (BytesRead >= _prefix.Length)
            {
                TailRequested.TrySetResult();
                if (gated) await _release.Task.WaitAsync(cancellationToken);
                if (failTail) throw new IOException("Fixture stream read failed.");
            }
            bool readingPrefix = BytesRead < _prefix.Length;
            byte[] source = readingPrefix ? _prefix : _tail;
            int offset = readingPrefix ? BytesRead : BytesRead - _prefix.Length;
            int count = Math.Min(val1: chunkSize, val2: Math.Min(val1: destination.Length, val2: source.Length - offset));
            source.AsMemory(start: offset, length: count).CopyTo(destination);
            BytesRead += count;
            SawEof |= count == 0;
            return count;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Flush() => throw new NotSupportedException();
        protected override void Dispose(bool disposing)
        {
            Disposed |= disposing;
            base.Dispose(disposing);
        }
    }
}

internal sealed class StreamingFixture
{
    public SecretMaterial? Material { get; init; }
}

[JsonSerializable(typeof(StreamingFixture))]
[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata)]
internal partial class StreamingFixtureContext : JsonSerializerContext;

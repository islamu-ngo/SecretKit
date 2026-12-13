using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Tests;

public sealed class PipelineHardeningTests
{
    [Test]
    [Arguments("valid", SecretErrorCategory.Unknown, SecretErrorCode.UncertainResponse)]
    [Arguments("malformed", SecretErrorCategory.Invalid, SecretErrorCode.InvalidResponse)]
    [Arguments("duplicate", SecretErrorCategory.Invalid, SecretErrorCode.InvalidResponse)]
    [Arguments("overflow", SecretErrorCategory.Invalid, SecretErrorCode.ResponseTooLarge)]
    public async Task NamedReadSettlesTheWholeBodyBeforeClassifyingTypedFailure(
        string tail, SecretErrorCategory? status, SecretErrorCode reason)
    {
        const string prefix = """{"secret":{"secretValue":"early-material","secretKey":42""";
        string suffix = tail switch
        {
            "valid" => "}}",
            "malformed" => "},",
            "duplicate" => ""","secretKey":43}}""",
            "overflow" => "}}" + new string(' ', 2048),
            _ => throw new ArgumentOutOfRangeException(nameof(tail))
        };
        using var body = new ChunkedBody(Encoding.UTF8.GetBytes(prefix + suffix));
        using var wire = new FailureEvidenceTests.Wire(_ =>
            new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(body) });
        await using var client = new InfisicalConnection(new("https://api.test"), new FixedTokens(), new()
        {
            MaximumResponseBytes = 1024,
            Transport = InfisicalTransportOptions.HostControlled(wire)
        });

        var result = await new InfisicalSecretClient(client).ReadAsync(new(client.Authority,
            new InfisicalSecretAddress(projectId: "project", environment: "test", folder: "/", key: "key")));

        await Assert.That(result.Error?.Category).IsEqualTo(status);
        await Assert.That(result.Error?.Code).IsEqualTo(reason);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task HostileBodyStopsAtActualByteLimitDespiteItsHeader(bool lyingLength)
    {
        const int limit = 1024;
        using var body = new HostileBody();
        using var wire = new FailureEvidenceTests.Wire(_ =>
        {
            var content = new StreamContent(body);
            if (lyingLength) content.Headers.ContentLength = 32;
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
        });
        await using var client = new InfisicalConnection(new("https://api.test"), new FixedTokens(), new()
        {
            MaximumResponseBytes = limit,
            Transport = InfisicalTransportOptions.HostControlled(wire)
        });

        var result = await new InfisicalSecretClient(client).ReadAsync(new(client.Authority,
            new InfisicalSecretAddress(projectId: "project", environment: "test", folder: "/", key: "key")));

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.ResponseTooLarge);
        await Assert.That(body.ReadBytes).IsEqualTo(limit + 1);
        await Assert.That(body.Disposed).IsTrue();
    }

    [Test]
    public async Task ConvertedCollectionTransfersAllMaterialsWithDecodedUtf8()
    {
        using var custody = new WireMaterialScope(32);
        var options = new JsonSerializerOptions();
        options.Converters.Add(custody);
        var context = new PipelineTestContext(options);

        var items = JsonSerializer.Deserialize(
            """[{"Material":"first\u00e9"},{"Material":"second\ud83d\udd12"}]""",
            context.ListPipelineMaterialItem)!;
        custody.Transfer();
        custody.Dispose();

        try
        {
            await Assert.That(items.Count).IsEqualTo(2);
            await Assert.That(items[0].Material.UseUtf8(
                bytes => bytes.SequenceEqual("first\u00e9"u8))).IsTrue();
            await Assert.That(items[1].Material.UseUtf8(
                bytes => bytes.SequenceEqual("second\U0001f512"u8))).IsTrue();
        }
        finally
        {
            foreach (var item in items) item.Material.Dispose();
        }
    }

    [Test]
    public async Task LateCollectionFailureDisposesEveryConvertedMaterial()
    {
        using var custody = new WireMaterialScope(32);
        var options = new JsonSerializerOptions();
        List<SecretMaterial> converted = [];
        options.Converters.Add(new RecordingMaterialConverter(custody, converted));
        var context = new PipelineTestContext(options);

        await Assert.That(() => JsonSerializer.Deserialize(
            """[{"Material":"first"},{"Material":"second"},{"Material":42}]""",
            context.ListPipelineMaterialItem)).Throws<JsonException>();
        custody.Dispose();

        await Assert.That(converted.Count).IsEqualTo(2);
        foreach (var material in converted)
            await Assert.That(() => material.GetUtf8ByteCount()).Throws<ObjectDisposedException>();
    }

    [Test]
    public async Task PublishingOneItemDisposesUnselectedCollectionMaterial()
    {
        using var custody = new WireMaterialScope(32);
        var options = new JsonSerializerOptions();
        options.Converters.Add(custody);
        var context = new PipelineTestContext(options);
        var items = JsonSerializer.Deserialize(
            """[{"Material":"selected"},{"Material":"discarded"}]""",
            context.ListPipelineMaterialItem)!;

        custody.Transfer(items[0].Material);
        custody.Dispose();

        using var selected = items[0].Material;
        await Assert.That(selected.UseUtf8(bytes => bytes.SequenceEqual("selected"u8))).IsTrue();
        await Assert.That(() => items[1].Material.GetUtf8ByteCount()).Throws<ObjectDisposedException>();
    }

    private sealed class RecordingMaterialConverter(
        WireMaterialScope custody, List<SecretMaterial> converted) : JsonConverter<SecretMaterial>
    {
        public override SecretMaterial Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
        {
            SecretMaterial material = custody.Read(ref reader, type, options);
            converted.Add(material);
            return material;
        }

        public override void Write(Utf8JsonWriter writer, SecretMaterial value, JsonSerializerOptions options) =>
            custody.Write(writer, value, options);
    }

    private sealed class FixedTokens : IInfisicalTokenSource
    {
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(
                new(SecretMaterial.FromText("synthetic-bearer"))));
    }

    private sealed class HostileBody : Stream
    {
        public int ReadBytes { get; private set; }
        public bool Disposed { get; private set; }
        public override bool CanRead => !Disposed;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(start: offset, length: count));
        public override int Read(Span<byte> buffer)
        {
            ObjectDisposedException.ThrowIf(Disposed, this);
            int count = Math.Min(val1: Math.Min(val1: buffer.Length, val2: 257), val2: 50 * 1024 * 1024 - ReadBytes);
            buffer[..count].Fill((byte)' ');
            ReadBytes += count;
            return count;
        }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(Read(buffer.Span));
        }
        protected override void Dispose(bool disposing)
        {
            if (disposing) Disposed = true;
            base.Dispose(disposing);
        }
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class ChunkedBody(byte[] bytes) : Stream
    {
        private int _offset;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(start: offset, length: count));
        public override int Read(Span<byte> buffer)
        {
            int count = Math.Min(val1: Math.Min(val1: buffer.Length, val2: 31), val2: bytes.Length - _offset);
            bytes.AsSpan(start: _offset, length: count).CopyTo(buffer);
            _offset += count;
            return count;
        }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(Read(buffer.Span));
        }
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}

internal sealed class PipelineMaterialItem
{
    public required SecretMaterial Material { get; init; }
}

[JsonSerializable(typeof(List<PipelineMaterialItem>))]
[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata)]
internal partial class PipelineTestContext : JsonSerializerContext;

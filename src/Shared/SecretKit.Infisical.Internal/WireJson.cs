using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Internal;

namespace SecretKit.Infisical.Wire;

// Custody starts at each conversion, not after the enclosing DTO succeeds.
// The caller releases the complete collection only on publication.
internal sealed partial class WireMaterialScope : JsonConverter<SecretMaterial>, IDisposable
{
    private readonly List<SecretMaterial> _owned = [];
    private readonly bool _credentialWrites;
    internal JsonSerializerOptions Options { get; }

    internal WireMaterialScope(int depth, bool credentialWrites = false)
    {
        _credentialWrites = credentialWrites;
        var options = new JsonSerializerOptions
        {
            MaxDepth = depth,
            AllowDuplicateProperties = false,
            RespectNullableAnnotations = true,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
        };
        options.Converters.Add(this);
        options.Converters.Add(new WireDateTimeOffsetConverter());
        Options = options;
    }

    public override SecretMaterial Read(ref Utf8JsonReader reader, System.Type type, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.String) throw new JsonException();
        byte[] bytes = GC.AllocateArray<byte>(checked((int)(reader.HasValueSequence
            ? reader.ValueSequence.Length : reader.ValueSpan.Length)), pinned: true);
        try
        {
            int length = reader.CopyString(bytes);
            _owned.EnsureCapacity(checked(_owned.Count + 1));
            SecretMaterial material = SecretMaterial.FromUtf8(bytes.AsSpan(start: 0, length));
            _owned.Add(material);
            return material;
        }
        catch (Exception e) when (e is InvalidOperationException or ArgumentException)
        {
            throw new JsonException("Invalid protected string.");
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public override void Write(Utf8JsonWriter writer, SecretMaterial value, JsonSerializerOptions options) =>
        value.UseUtf8(writer, (bytes, target) =>
        {
            if (_credentialWrites)
            {
                ReadOnlySpan<byte> remaining = bytes;
                int characters = 0;
                while (!remaining.IsEmpty)
                {
                    if (Rune.DecodeFromUtf8(remaining, out Rune rune, out int consumed) != OperationStatus.Done ||
                        Rune.IsControl(rune))
                        throw new ArgumentException("Invalid authentication material.");
                    characters += rune.Utf16SequenceLength;
                    if (characters > 16384) throw new ArgumentException("Invalid authentication material.");
                    remaining = remaining[consumed..];
                }
                if (characters == 0) throw new ArgumentException("Invalid authentication material.");
            }
            target.WriteStringValue(bytes);
        });

    internal void Transfer() => _owned.Clear();
    internal void Transfer(SecretMaterial material) => _owned.Remove(material);
    public void Dispose()
    {
        foreach (SecretMaterial material in _owned) material.Dispose();
        _owned.Clear();
    }

    internal static ValueTask<T?> ReadAsync<T>(HttpResponseMessage response, int limit,
        JsonTypeInfo<T> metadata, CancellationToken token, StreamingJsonLimits? limits = null) where T : class, IWireResponse =>
        ReadAsync(response, limit, metadata, null, token, limits);

    internal static ValueTask<T?> ReadAsync<T>(HttpResponseMessage response, int limit,
        JsonTypeInfo<T> metadata, Func<int, bool>? onChunkRead, CancellationToken token,
        StreamingJsonLimits? limits = null) where T : class, IWireResponse =>
        ReadCoreAsync(response, limit, metadata, onChunkRead, limits, null, acknowledgement: false, token);

    internal static ValueTask<T?> ReadAcknowledgementAsync<T>(HttpResponseMessage response, int limit,
        JsonTypeInfo<T> metadata, CancellationToken token, StreamingJsonLimits? limits = null,
        JsonRowEvidence? rows = null) where T : class, IWireResponse =>
        ReadCoreAsync(response, limit, metadata, null, limits, rows, acknowledgement: true, token);

    private static async ValueTask<T?> ReadCoreAsync<T>(HttpResponseMessage response, int limit,
        JsonTypeInfo<T> metadata, Func<int, bool>? onChunkRead,
        StreamingJsonLimits? limits, JsonRowEvidence? rows, bool acknowledgement,
        CancellationToken token) where T : class, IWireResponse
    {
        if ((int)response.StatusCode != T.SuccessStatus)
            throw new JsonException("Unexpected success response status.");
        if (onChunkRead is null && response.Content.Headers.ContentLength > limit) return null;
        try
        {
            T? value;
            if (acknowledgement)
                value = await StreamingJson.ReadAcknowledgementAsync(response, limit, metadata, token, limits, rows).ConfigureAwait(false);
            else
                value = await StreamingJson.ReadAsync(response, limit, metadata, onChunkRead, token, limits).ConfigureAwait(false);
            return value ?? throw new JsonException("Invalid response JSON root.");
        }
        catch (ResponseBudgetExceededException) { return null; }
    }
}

internal sealed class WireDateTimeOffsetConverter : JsonConverter<DateTimeOffset>
{
    public override DateTimeOffset Read(ref Utf8JsonReader reader, System.Type type, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.String ||
            (reader.HasValueSequence ? reader.ValueSequence.Length : reader.ValueSpan.Length) > 256)
            throw new JsonException("Invalid timestamp.");
        Span<byte> text = stackalloc byte[256];
        try
        {
            int length = reader.CopyString(text);
            ReadOnlySpan<byte> value = text[..length];
            bool zoned = length >= 20 && (value[^1] == (byte)'Z' ||
                (length >= 25 && value[^6] is (byte)'+' or (byte)'-' && value[^3] == (byte)':'));
            return zoned && reader.TryGetDateTimeOffset(out DateTimeOffset result)
                ? result : throw new JsonException("Invalid timestamp.");
        }
        catch (Exception error) when (error is ArgumentException or InvalidOperationException)
        {
            throw new JsonException("Invalid timestamp.");
        }
        finally { CryptographicOperations.ZeroMemory(text); }
    }

    public override void Write(Utf8JsonWriter writer, DateTimeOffset value, JsonSerializerOptions options) =>
        writer.WriteStringValue(value);
}

// An ignored protected string is validated without ever constructing a managed string.
[JsonConverter(typeof(WireTextConverter))]
internal readonly record struct WireText(int Scalars);

internal sealed class WireTextConverter : JsonConverter<WireText>
{
    public override WireText Read(ref Utf8JsonReader reader, System.Type type, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.String) throw new JsonException();
        byte[] bytes = GC.AllocateArray<byte>(checked((int)(reader.HasValueSequence
            ? reader.ValueSequence.Length : reader.ValueSpan.Length)), pinned: true);
        try
        {
            ReadOnlySpan<byte> remaining = bytes.AsSpan(start: 0, length: reader.CopyString(bytes));
            int count = 0;
            while (!remaining.IsEmpty)
            {
                if (Rune.DecodeFromUtf8(remaining, out _, out int used) != OperationStatus.Done) throw new JsonException();
                count++;
                remaining = remaining[used..];
            }
            return new(count);
        }
        catch (Exception e) when (e is InvalidOperationException or ArgumentException)
        {
            throw new JsonException("Invalid protected string.");
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
    public override void Write(Utf8JsonWriter writer, WireText value, JsonSerializerOptions options) =>
        throw new NotSupportedException();
}

[JsonConverter(typeof(WireVersionConverter))]
internal readonly record struct WireVersion(int? PositiveInt32);

internal sealed class WireVersionConverter : JsonConverter<WireVersion>
{
    public override WireVersion Read(ref Utf8JsonReader reader, System.Type type, JsonSerializerOptions options) =>
        reader.TokenType != JsonTokenType.Number ? throw new JsonException() :
        new(reader.TryGetInt32(out var version) && version > 0 ? version : null);
    public override void Write(Utf8JsonWriter writer, WireVersion value, JsonSerializerOptions options) =>
        throw new NotSupportedException();
}

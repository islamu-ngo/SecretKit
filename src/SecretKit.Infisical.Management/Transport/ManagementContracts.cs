using System.Buffers;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical.Management;

/// <summary>
/// Immutable native operation, constructible only through named operation factories.
/// Owns its bounded wire body; dispose it when no longer needed.
/// </summary>
public sealed class ManagementRequest<T> : IDisposable where T : notnull
{
    private readonly Lock _gate = new();
    private byte[]? _body;
    private bool _disposed;
    internal HttpMethod Method { get; }
    internal string Path { get; }
    private readonly Func<HttpResponseMessage, int, CancellationToken, ValueTask<T>> _read;
    internal int SuccessStatus { get; }
    internal Func<HttpContent?, CancellationToken, Task<HttpRequestMessage>> Build { get; }
    internal IReadOnlyList<string> RepeatedQueryKeys { get; }
    /// <summary>Gets the exact protected target and intent that a host grant must independently approve.</summary>
    [JsonIgnore] public ManagementTarget Target { get; }
    /// <summary>Gets the fixed native operation identifier used for grant matching.</summary>
    public string OperationId { get; }
    /// <summary>Gets whether execution requires caller-held pre-dispatch mutation evidence.</summary>
    public bool IsMutation { get; }


    internal ManagementRequest(string operationId,
        Func<HttpContent?, CancellationToken, Task<HttpRequestMessage>> build,
        HttpMethod method, string path, ManagementTarget target, Action<Utf8JsonWriter>? writeBody,
        Func<HttpResponseMessage, int, CancellationToken, ValueTask<T>> read, int successStatus,
        bool mutation, string[]? repeatedQueryKeys)
    {
        ArgumentNullException.ThrowIfNull(build);
        Build = build;
        RepeatedQueryKeys = Array.AsReadOnly(repeatedQueryKeys?.ToArray() ?? []);
        OperationId = operationId;
        Method = method;
        Path = path;
        Target = target;
        _read = read;
        SuccessStatus = successStatus;
        IsMutation = mutation;
        if (writeBody is not null)
        {
            // The bounded body is serialized before any identity or I/O is used.
            _body = ManagementJson.Serialize(writeBody, "management");
        }
    }

    internal ValueTask<T> ReadAsync(HttpResponseMessage response, int maximumResponseBytes,
        CancellationToken cancellationToken) => _read(response, maximumResponseBytes, cancellationToken);

    internal static ManagementRequest<T> Create<TWire>(string operationId,
        Func<HttpContent?, HttpRequestMessage> build, HttpMethod method, string path,
        ManagementTarget target, Action<Utf8JsonWriter>? writeBody,
        Func<TWire, WireMaterialScope, T> project, bool mutation = true, string[]? repeatedQueryKeys = null,
        JsonConverter<TWire>? reader = null)
        where TWire : class, IWireResponse =>
        new(operationId, (body, _) => Task.FromResult(build(body)), method, path, target, writeBody,
            async (response, maximum, token) =>
            {
                using var scope = new WireMaterialScope(32);
                if (reader is not null) scope.Options.Converters.Add(reader);
                var context = InfisicalManagementJsonContext.WithCustody(scope);
                var metadata = (JsonTypeInfo<TWire>)context.GetTypeInfo(typeof(TWire))!;
                TWire? wire = mutation
                    ? await WireMaterialScope.ReadAcknowledgementAsync(response, maximum, metadata, token).ConfigureAwait(false)
                    : await WireMaterialScope.ReadAsync(response, maximum, metadata, token).ConfigureAwait(false);
                if (wire is null) throw new ManagementContractException(SecretStatus.Unknown);
                // A projection transfers only material owned by its completed result.
                // It must dispose that result if a later projection step fails.
                return project(wire, scope);
            }, TWire.SuccessStatus, mutation, repeatedQueryKeys);

    internal static ManagementRequest<T> CreateNoContent<TWire>(string operationId,
        Func<HttpRequestMessage> build, HttpMethod method, string path, ManagementTarget target,
        Func<T> project) where TWire : class, IWireResponse =>
        new(operationId, (_, _) => Task.FromResult(build()), method, path, target, null,
            (response, _, _) => (int)response.StatusCode == TWire.SuccessStatus
                ? ValueTask.FromResult(project())
                : throw new ManagementContractException(SecretStatus.Unknown),
            TWire.SuccessStatus, true, null);


    internal byte[]? CopyBody(int maximum = int.MaxValue)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_body?.Length > maximum) return [];
            return _body?.ToArray();
        }
    }

    /// <summary>Clears the owned serialized request body and prevents further execution; does not undo a remote effect.</summary>
    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            if (_body is not null)
            {
                CryptographicOperations.ZeroMemory(_body);
                _body = null;
            }
        }
    }

    /// <summary>Returns a marker without serialized material or target coordinates.</summary>
    public override string ToString() => "[ManagementRequest]";
}

/// <summary>A bounded page, not a transactional or cross-page snapshot.</summary>
public sealed class ManagementPage<T> where T : notnull
{
    internal ManagementPage(IEnumerable<T> items, bool isComplete, int? nextOffset = null)
    {
        T[] copy = items.Take(1001).ToArray();
        if (copy.Length > 1000)
        {
            throw new ManagementContractException(SecretStatus.Unknown);
        }
        Items = Array.AsReadOnly(copy);
        IsComplete = isComplete;
        NextOffset = nextOffset;
    }

    /// <summary>Gets the copied, bounded items returned for this page, not a cross-page snapshot.</summary>
    [JsonIgnore] public IReadOnlyList<T> Items { get; }
    /// <summary>Gets whether the response establishes completion for this listing.</summary>
    public bool IsComplete { get; }
    /// <summary>Gets the next offset when further paging is established, or null when no continuation is supplied.</summary>
    public int? NextOffset { get; }
    /// <summary>Returns a marker without disclosing page contents.</summary>
    public override string ToString() => "[ManagementPage]";
}

internal sealed class ManagementContractException(SecretStatus status) : Exception("Invalid management response.")
{
    internal SecretStatus Status { get; } = status;
}

internal static class ManagementJson
{
    internal const int BodyBudget = 64 * 1024;

    // Serialization uses one pooled, bounded writer whose storage is zeroed before release;
    // only the exact returned copy (owned and cleared by its caller) leaves this method.
    internal static byte[] Serialize(Action<Utf8JsonWriter> write, string subject)
    {
        using var buffer = new BoundedRequestBuffer(BodyBudget);
        WriteBounded(buffer, write, subject);
        return buffer.ToArray();
    }

    // The canonical bounded body is hashed in place, so intent material never leaves pooled storage.
    internal static string IntentFingerprint(Action<Utf8JsonWriter> write, string subject = "management intent")
    {
        using var buffer = new BoundedRequestBuffer(BodyBudget);
        WriteBounded(buffer, write, subject);
        Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(buffer.WrittenSpan, digest);
        return Convert.ToHexString(digest);
    }

    private static void WriteBounded(IBufferWriter<byte> buffer, Action<Utf8JsonWriter> write, string subject)
    {
        try
        {
            using var writer = new Utf8JsonWriter(buffer);
            write(writer);
        }
        catch (RequestBodyBudgetExceededException)
        {
            throw new ArgumentException($"The {subject} input exceeds its byte budget.");
        }
        catch (Exception error) when (error is NotSupportedException or JsonException)
        {
            throw new ArgumentException("Invalid protected management input.");
        }
    }

    internal static void Text(string value, int maximum = 1024)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > maximum ||
            value is "." or ".." || value.Any(char.IsControl))
        {
            throw new ArgumentException("Invalid protected management input.");
        }
    }

    internal static string Escape(string value)
    {
        Text(value);
        return Uri.EscapeDataString(value);
    }

    internal static string UuidInput(string value)
    {
        if (value is not { Length: 36 } || !Guid.TryParseExact(value, "D", out _))
            throw new ArgumentException("Invalid management UUID coordinate.");
        return value;
    }

    internal static JsonElement Object(JsonElement value, string field)
    {
        if (value.ValueKind != JsonValueKind.Object ||
            !value.TryGetProperty(field, out JsonElement child) || child.ValueKind != JsonValueKind.Object)
        {
            throw new ManagementContractException(SecretStatus.Unknown);
        }
        return child;
    }

    internal static string Required(JsonElement value, string field)
    {
        string? result = Optional(value, field);
        return result ?? throw new ManagementContractException(SecretStatus.Unknown);
    }

    internal static string? Optional(JsonElement value, string field, bool nullable = true)
    {
        if (value.ValueKind != JsonValueKind.Object)
        {
            throw new ManagementContractException(SecretStatus.Unknown);
        }
        if (!value.TryGetProperty(field, out JsonElement child))
        {
            return null;
        }
        if (child.ValueKind == JsonValueKind.Null && nullable) return null;
        if (child.ValueKind != JsonValueKind.String)
        {
            throw new ManagementContractException(SecretStatus.Unknown);
        }
        string result = child.GetString()!;
        if (result.Length > 16384)
        {
            throw new ManagementContractException(SecretStatus.Unknown);
        }
        return result;
    }

    internal static string Nonempty(JsonElement value, string field)
    {
        string result = Required(value, field);
        return result.Length > 0 ? result : throw new ManagementContractException(SecretStatus.Unknown);
    }

    internal static double Number(JsonElement value, string field)
    {
        if (!value.TryGetProperty(field, out JsonElement child) || child.ValueKind != JsonValueKind.Number ||
            !child.TryGetDouble(out double result) || !double.IsFinite(result))
            throw new ManagementContractException(SecretStatus.Unknown);
        return result;
    }

    internal static string? Timestamp(JsonElement value, string field, bool required)
    {
        string? text = required ? Required(value, field) : Optional(value, field);
        if (text is not null && !DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind, out _)) throw new ManagementContractException(SecretStatus.Unknown);
        return text;
    }

    internal static string? RequiredNullableString(JsonElement value, string field)
    {
        if (value.ValueKind != JsonValueKind.Object || !value.TryGetProperty(field, out _))
            throw new ManagementContractException(SecretStatus.Unknown);
        return Optional(value, field);
    }

    internal static bool Boolean(JsonElement value, string field)
    {
        if (!value.TryGetProperty(field, out JsonElement child) ||
            child.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            throw new ManagementContractException(SecretStatus.Unknown);
        }
        return child.GetBoolean();
    }

    internal static int Integer(JsonElement value, string field)
    {
        if (!value.TryGetProperty(field, out JsonElement child) || !child.TryGetInt32(out int result))
        {
            throw new ManagementContractException(SecretStatus.Unknown);
        }
        return result;
    }

    internal static void RequireEqual(JsonElement value, string field, string expected)
    {
        if (!string.Equals(Required(value, field), expected, StringComparison.Ordinal))
        {
            throw new ManagementContractException(SecretStatus.Invalid);
        }
    }

    internal static JsonElement.ArrayEnumerator Array(JsonElement value, string? field = null)
    {
        JsonElement array = value;
        if (field is not null && (value.ValueKind != JsonValueKind.Object ||
            !value.TryGetProperty(field, out array)))
        {
            throw new ManagementContractException(SecretStatus.Unknown);
        }
        if (array.ValueKind != JsonValueKind.Array || array.GetArrayLength() > 1000)
        {
            throw new ManagementContractException(SecretStatus.Unknown);
        }
        return array.EnumerateArray();
    }

    internal static string Paging(int offset, int limit)
    {
        if (offset is < 0 or > 1000000 || limit is < 1 or > 100)
        {
            throw new ArgumentException("Invalid management page budget.");
        }
        return $"offset={offset.ToString(CultureInfo.InvariantCulture)}&limit={limit.ToString(CultureInfo.InvariantCulture)}";
    }
}

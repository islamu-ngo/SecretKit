using System.Buffers;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Transport;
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

    internal static ManagementRequest<T> Create<TWire>(ManagementDescriptor<T, TWire> descriptor,
        Func<HttpContent?, HttpRequestMessage> build, string path,
        ManagementTarget target, Action<Utf8JsonWriter>? writeBody,
        Func<TWire, WireMaterialScope, T> project, JsonConverter<TWire>? reader = null)
        where TWire : class, IWireResponse
    {
        descriptor.VerifyRoute(path);
        if (descriptor.ReadPolicy == ManagementDescriptorReadPolicy.NoContent)
            throw new InvalidOperationException("The operation requires a no-content projection.");
        return new(descriptor.GrantOperationId, (body, _) => Task.FromResult(build(body)), descriptor.Method, path, target, writeBody,
            async (response, maximum, token) =>
            {
                using var scope = new WireMaterialScope(32);
                if (reader is not null) scope.Options.Converters.Add(reader);
                var context = InfisicalManagementJsonContext.WithCustody(scope);
                var metadata = (JsonTypeInfo<TWire>)context.GetTypeInfo(typeof(TWire))!;
                TWire? wire = descriptor.ReadPolicy == ManagementDescriptorReadPolicy.Acknowledgement
                    ? await WireMaterialScope.ReadAcknowledgementAsync(response, maximum, metadata, token).ConfigureAwait(false)
                    : await WireMaterialScope.ReadAsync(response, maximum, metadata, token).ConfigureAwait(false);
                if (wire is null) throw new ManagementContractException(SecretErrorCode.Unknown);
                // A projection transfers only material owned by its completed result.
                // It must dispose that result if a later projection step fails.
                return project(wire, scope);
            }, descriptor.SuccessStatus, descriptor.IsMutation, descriptor.RepeatedQueryKeys.ToArray());
    }

    internal static ManagementRequest<T> CreateNoContent<TWire>(ManagementDescriptor<T, TWire> descriptor,
        Func<HttpRequestMessage> build, string path, ManagementTarget target,
        Func<T> project) where TWire : class, IWireResponse
    {
        descriptor.VerifyRoute(path);
        if (descriptor.ReadPolicy != ManagementDescriptorReadPolicy.NoContent)
            throw new InvalidOperationException("The operation requires a response body projection.");
        return new(descriptor.GrantOperationId, (_, _) => Task.FromResult(build()), descriptor.Method, path, target, null,
            (response, _, _) => (int)response.StatusCode == descriptor.SuccessStatus
                ? ValueTask.FromResult(project())
                : throw new ManagementContractException(SecretErrorCode.Unknown),
            descriptor.SuccessStatus, descriptor.IsMutation, descriptor.RepeatedQueryKeys.ToArray());
    }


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
            throw new ManagementContractException(SecretErrorCode.Unknown);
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

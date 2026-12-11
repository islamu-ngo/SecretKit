using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using Azure;
using Azure.Core;
using Azure.Core.Pipeline;

namespace SecretKit.AzureKeyVault.Internal;

// GetSecretAsync takes a cancellation token, not a RequestContext. Give each read
// a distinct linked token, then transfer its binding to the SDK's own message.
internal sealed class AzureReadBindingPolicy : HttpPipelineSynchronousPolicy
{
    private readonly ConcurrentDictionary<CancellationToken, AzureReadEvidence> _pending = new();

    internal AzureReadEvidence Bind(AzureSecretAddress address, CancellationToken caller) =>
        new(_pending, address, caller);

    public override void OnSendingRequest(HttpMessage message)
    {
        if (_pending.TryRemove(message.CancellationToken, out var read))
            message.SetProperty(typeof(AzureReadEvidence), read);
    }

    public override void OnReceivedResponse(HttpMessage message)
    {
        if (message.TryGetProperty(typeof(AzureReadEvidence), out var value) && value is AzureReadEvidence read)
            read.CheckBufferedValue(message.Response);
    }
}

internal sealed class AzureReadEvidence : IDisposable
{
    private readonly ConcurrentDictionary<CancellationToken, AzureReadEvidence> _pending;
    private readonly CancellationTokenSource _source;
    private readonly string _path;
    private Response? _notFound;
    private Response? _selectedOk;

    internal AzureReadEvidence(ConcurrentDictionary<CancellationToken, AzureReadEvidence> pending,
        AzureSecretAddress address, CancellationToken caller)
    {
        _pending = pending;
        _source = CancellationTokenSource.CreateLinkedTokenSource(caller);
        _path = $"/secrets/{address.Name}/{address.Version}";
        _pending[Token] = this;
    }

    internal CancellationToken Token => _source.Token;

    // Called after origin/revision admission, before handing the request to the transport.
    internal static AzureReadEvidence? SelectedRequest(HttpMessage message, out bool authenticated)
    {
        authenticated = false;
        if (!message.TryGetProperty(typeof(AzureReadEvidence), out var value) || value is not AzureReadEvidence read ||
            message.Request.Method != RequestMethod.Get || message.Request.Uri.ToUri().AbsolutePath != read._path) return null;
        authenticated = message.Request.Headers.Contains("Authorization");
        return read;
    }

    internal void Observe(HttpMessage message, bool authenticated)
    {
        _notFound = authenticated && message.Response.Status == 404 ? message.Response : null;
        if (message.Response.Status != 200) return;
        _selectedOk = message.Response;
        // Let the SDK buffer only after the actual response stream has its wire budget.
        message.BufferResponse = true;
    }

    internal void CheckBufferedValue(Response response)
    {
        if (!ReferenceEquals(response, _selectedOk)) return;
        ReadOnlySpan<byte> body = response.Content.ToMemory().Span;
        if (body.IndexOf("\\u"u8) < 0) return;
        var json = new Utf8JsonReader(body);
        while (json.Read())
        {
            if (json.CurrentDepth != 1 || json.TokenType != JsonTokenType.PropertyName ||
                !json.ValueTextEquals("value"u8) || !json.Read() ||
                json.TokenType != JsonTokenType.String || !json.ValueIsEscaped) continue;

            byte[] scratch = new byte[json.ValueSpan.Length];
            try { json.CopyString(scratch); }
            catch (InvalidOperationException)
            {
                response.Dispose();
                throw new InvalidSecretTextException();
            }
            finally { CryptographicOperations.ZeroMemory(scratch); }
        }
    }

    internal sealed class InvalidSecretTextException() : Exception("Invalid secret text.");

    internal bool Confirms(RequestFailedException failure) =>
        _notFound is not null && ReferenceEquals(_notFound, failure.GetRawResponse());

    public void Dispose()
    {
        _pending.TryRemove(Token, out _);
        _source.Dispose();
    }
}

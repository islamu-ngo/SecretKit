using Azure.Core.Pipeline;

namespace SecretKit.AzureKeyVault.Internal;

// Admission and retirement share one lock. No user operation or resource disposer runs under it.
internal sealed class AzureClientLifetime(IDisposable? owned) : IDisposable
{
    private readonly Lock _gate = new();
    private IDisposable? _owned = owned;
    private int _active;
    private bool _closed;

    internal IDisposable Enter()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_closed, typeof(AzureKeyVaultClient));
            _active++;
            return new Lease(this);
        }
    }

    public void Dispose() => Exit(close: true);

    private void Exit(bool close)
    {
        IDisposable? release;
        lock (_gate)
        {
            if (close) _closed = true;
            else _active--;
            if (!_closed || _active != 0) return;
            release = _owned;
            _owned = null;
        }
        release?.Dispose();
    }

    private sealed class Lease(AzureClientLifetime owner) : IDisposable
    {
        private AzureClientLifetime? _owner = owner;
        public void Dispose() => Interlocked.Exchange(location1: ref _owner, null)?.Exit(close: false);
    }

    internal static AzureClientLifetime Own(HttpClient http, out HttpPipelineTransport transport)
    {
        try
        {
            var sdk = new HttpClientTransport(http);
            transport = sdk;
            return new(new OwnedTransport(sdk, http));
        }
        catch { http.Dispose(); throw; }
    }

    private sealed class OwnedTransport(HttpClientTransport sdk, HttpClient http) : IDisposable
    {
        public void Dispose()
        {
            try { sdk.Dispose(); }
            finally { http.Dispose(); }
        }
    }
}

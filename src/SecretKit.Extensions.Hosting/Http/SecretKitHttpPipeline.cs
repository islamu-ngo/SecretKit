using Microsoft.Extensions.DependencyInjection;
using SecretKit.Core;
using SecretKit.Internal;

namespace SecretKit.Extensions.Hosting;

/// <summary>Owns an isolated named HTTP pipeline. Its primary determines its transport policy.</summary>
/// <remarks>Construction transfers a freshly created handler, never a borrowed handler.
/// This owner does not grant a host-supplied primary any SDK network-policy guarantees.
/// Dispose after all borrowers drain. Factory clients may be disposed independently.</remarks>
public sealed class SecretKitHttpPipeline : IDisposable
{
    private readonly ServiceProvider _services;
    private readonly HttpMessageHandler _primary;
    private readonly string _name;
    private int _disposed;

    /// <summary>Set to <see cref="SecretOperationSemantics.ReadOnly"/> only when the host can safely repeat the observation.
    /// SecretKit trusts this declaration on a GET or HEAD without content and never retries unmarked requests.</summary>
    /// <remarks>The host owns the effect of mislabelled requests and retries in other handlers.</remarks>
    public static HttpRequestOptionsKey<SecretOperationSemantics> OperationSemanticsKey => HttpOperationMetadata.Key;

    /// <summary>Selects a diagnostic label, a newly owned primary and optional read retry.</summary>
    public SecretKitHttpPipeline(string name, Func<HttpMessageHandler> createPrimary, bool retryReads = false)
    {
        ArgumentNullException.ThrowIfNull(createPrimary);
        if (string.IsNullOrEmpty(name) || name.Length > 64 || name.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-'))
            throw new ArgumentException("A bounded diagnostic label is required.", nameof(name));
        _name = name;
        _primary = createPrimary() ?? throw new InvalidOperationException("An owned primary is required.");
        try
        {
            // Host-wide filters/defaults can replace a named primary. Keep this graph private.
            var services = new ServiceCollection();
            var client = services.AddHttpClient(name, http => http.Timeout = Timeout.InfiniteTimeSpan).RemoveAllLoggers()
                .ConfigurePrimaryHttpMessageHandler(() => new BorrowedPrimary(_primary));
            if (retryReads) client.AddSecretKitReadRetry();
            _services = services.BuildServiceProvider();
        }
        catch { _primary.Dispose(); throw; }
    }

    /// <summary>Creates a disposable factory client. The caller supplies the operation deadline.</summary>
    public HttpClient CreateClient()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        return _services.GetRequiredService<IHttpClientFactory>().CreateClient(_name);
    }

    /// <summary>Borrows the named handler for wrappers constructed with disposeHandler: false.</summary>
    public HttpMessageHandler BorrowHandler()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        return _services.GetRequiredService<IHttpMessageHandlerFactory>().CreateHandler(_name);
    }

    /// <summary>Closes the private service collection and its owned primary after borrowers have drained.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(location1: ref _disposed, value: 1) != 0) return;
        try { _services.Dispose(); }
        finally { _primary.Dispose(); }
    }

    private sealed class BorrowedPrimary(HttpMessageHandler primary) : HttpMessageHandler
    {
        private readonly HttpMessageInvoker _wire = new(primary, disposeHandler: false);
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            _wire.SendAsync(request, cancellationToken);
        protected override void Dispose(bool disposing)
        {
            if (disposing) _wire.Dispose();
            base.Dispose(disposing);
        }
    }
}

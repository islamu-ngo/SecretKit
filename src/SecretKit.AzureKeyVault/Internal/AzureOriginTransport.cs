using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Security.KeyVault.Secrets;
using SecretKit.Core;
using SecretKit.Internal;

namespace SecretKit.AzureKeyVault.Internal;

internal sealed class AzureOriginTransport(Uri vault, HttpPipelineTransport inner, int maximumResponseBytes,
    MutationReceiptIssuer issuer) : HttpPipelineTransport
{
    // Both SDK pipelines select the same wire revision. No public entry point
    // accepts a starting continuation; every next link must match before MoveNext sends it.
    private string? _initialRevision;

    internal bool MatchesInitialRevision(Uri next) => Volatile.Read(ref _initialRevision) is { } initial &&
        string.Equals(RequestRevision(next), initial, StringComparison.Ordinal);

    public override Request CreateRequest() => inner.CreateRequest();

    public override void Process(HttpMessage message)
    {
        Check(message);
        message.BufferResponse = false;
        BeginMutation(message);
        var read = AzureReadEvidence.SelectedRequest(message, out bool authenticated);
        inner.Process(message);
        ObserveRejection(message);
        BoundResponse(message);
        read?.Observe(message, authenticated);
    }

    public override async ValueTask ProcessAsync(HttpMessage message)
    {
        Check(message);
        message.BufferResponse = false;
        BeginMutation(message);
        var read = AzureReadEvidence.SelectedRequest(message, out bool authenticated);
        await inner.ProcessAsync(message).ConfigureAwait(false);
        ObserveRejection(message);
        BoundResponse(message);
        read?.Observe(message, authenticated);
    }

    private void BoundResponse(HttpMessage message)
    {
        if (message.Response.Headers.TryGetValue("Content-Length", out string? length) &&
            long.TryParse(length, System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out long bytes) && bytes > maximumResponseBytes)
        {
            message.Response.Dispose();
            throw new ResponseBudgetExceededException();
        }

        if (message.Response.ContentStream is { } stream)
        {
            message.Response.ContentStream = new BoundedResponseStream(stream, maximumResponseBytes);
        }
    }

    private void Check(HttpMessage message)
    {
        if (!SameOrigin(vault, message.Request.Uri.ToUri()))
        {
            throw new InvalidOperationException("Untrusted request origin.");
        }

        var context = AzureMutationContext.From(message);
        Uri uri = message.Request.Uri.ToUri();
        string revision = RequestRevision(uri) ?? throw new NativeCoordinateException();
        string? initial = Interlocked.CompareExchange(ref _initialRevision, revision, null);
        if (initial is not null && !string.Equals(initial, revision, StringComparison.Ordinal))
            throw new NativeCoordinateException();
        if (context is null)
        {
            // Backup is a read expressed as a POST. No other unbound write may pass.
            if (message.Request.Method != RequestMethod.Get &&
                !(message.Request.Method == RequestMethod.Post && uri.AbsolutePath.TrimEnd('/').Split('/') is ["", "secrets", { Length: > 0 }, "backup"]))
                throw new InvalidOperationException("Missing mutation binding.");
        }
        else if (uri.AbsolutePath.TrimEnd('/') != context.Path || message.Request.Method != context.Method)
            throw new InvalidOperationException("Unexpected mutation request.");
    }

    private void BeginMutation(HttpMessage message)
    {
        message.CancellationToken.ThrowIfCancellationRequested();
        if (AzureMutationContext.From(message) is not { } context) return;
        if (context.Receipt.Evidence != DispatchEvidence.NotDispatched)
            throw new InvalidOperationException("Mutation replay is not permitted.");
        if (message.Request.Content is { } content &&
            (!content.TryComputeLength(out long bytes) || bytes < 0 || bytes > maximumResponseBytes))
            throw new ResponseBudgetExceededException();
        bool authorized = message.Request.Headers.Contains("Authorization");
        if (!authorized && message.Request.Content is not null)
            throw new InvalidOperationException("Unauthenticated mutation content.");
        if (authorized) issuer.BeginDispatch(context.Receipt, context.Target);
    }

    private void ObserveRejection(HttpMessage message)
    {
        int status = message.Response.Status;
        if (AzureMutationContext.From(message) is { } context && context.Receipt.Evidence == DispatchEvidence.PossiblyDispatched &&
            AzureFailureClassification.IsDefinitiveMutationRejection(status))
        {
            context.DefinitiveStatus = status;
            issuer.Record(context.Receipt, status == (int)System.Net.HttpStatusCode.Conflict ?
                DispatchEvidence.Conflict : DispatchEvidence.Rejected);
        }
    }
    private static readonly string[] VaultHostSuffixes = [".vault.azure.net", ".vault.usgovcloudapi.net", ".vault.azure.cn"];

    internal static bool IsTrustedVault(string host) =>
        VaultHostSuffixes
            .Any(suffix => host.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) &&
                host[..^suffix.Length].Length is >= 3 and <= 24 &&
                host[..^suffix.Length].All(c => char.IsAsciiLetterOrDigit(c) || c == '-'));

    internal static bool SameOrigin(Uri vault, Uri request) =>
        request.Scheme == vault.Scheme && request.Host == vault.Host && request.Port == vault.Port &&
        request.UserInfo.Length == 0 && request.Fragment.Length == 0;

    private static string? RequestRevision(Uri request)
    {
        if (request.Query.Length == 0) return null;
        string? revision = null;
        foreach (string parameter in request.Query[1..].Split('&'))
        {
            int separator = parameter.IndexOf('=');
            string key = separator < 0 ? parameter : parameter[..separator];
            if (!Uri.UnescapeDataString(key).Equals("api-version", StringComparison.OrdinalIgnoreCase)) continue;
            if (revision is not null || separator < 0 || separator == parameter.Length - 1) return null;
            revision = parameter[(separator + 1)..];
        }
        return revision;
    }

    internal SecretClientOptions Options()
    {
        var options = new SecretClientOptions
        {
            DisableChallengeResourceVerification = false,
            Transport = this
        };
        options.Diagnostics.IsLoggingEnabled = false;
        options.Diagnostics.IsLoggingContentEnabled = false;
        options.Diagnostics.IsDistributedTracingEnabled = false;
        options.Retry.MaxRetries = 0;
        return options;
    }

    internal static AzureClientLifetime Select(HttpPipelineTransport? borrowed, out HttpPipelineTransport transport)
    {
        if (borrowed is not null)
        {
            transport = borrowed;
            return new(null);
        }
        return AzureClientLifetime.Own(new HttpClient(SecretKitSocketsHandlerFactory.Create()), out transport);
    }
}

using System.Net;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Security.KeyVault.Secrets;
using SecretKit.Core;
using SecretKit.Internal;

namespace SecretKit.AzureKeyVault.Internal;

internal readonly record struct AzureTransferLimit
{
    internal AzureTransferLimit(int maximumResponseBytes)
    {
        if (!TransferLimits.IsValidByteBudget(maximumResponseBytes))
            throw new ArgumentOutOfRangeException(nameof(maximumResponseBytes));
        Bytes = maximumResponseBytes;
    }

    internal int Bytes { get; }
}

internal sealed class AzureOriginTransport(Uri vault, HttpPipelineTransport inner, AzureTransferLimit limit,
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
        if (message.Response.Headers.TryGetValue(name: "Content-Length", value: out string? length) &&
            long.TryParse(length, System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out long bytes) && bytes > limit.Bytes)
        {
            message.Response.Dispose();
            throw new ResponseBudgetExceededException();
        }

        if (message.Response.ContentStream is { } stream)
        {
            message.Response.ContentStream = new BoundedResponseStream(stream, limit.Bytes);
            // The SDK exposes only a normalized next link. Retain the bounded page
            // through admission so the original link can be checked before paging.
            if (IsInventoryPage(message)) message.BufferResponse = true;
        }
    }

    private static bool IsInventoryPage(HttpMessage message) =>
        message.Request.Method == RequestMethod.Get && message.Response.Status == 200 &&
        message.Request.Uri.ToUri().AbsolutePath.TrimEnd('/').Split('/') is
            ["", "secrets" or "deletedsecrets"] or ["", "secrets", { Length: > 0 }, "versions"];

    private void Check(HttpMessage message)
    {
        Uri uri = message.Request.Uri.ToUri();
        if (!SameOrigin(vault, request: uri))
        {
            throw new InvalidOperationException("Untrusted request origin.");
        }

        CheckRevision(uri);
        var context = AzureMutationContext.From(message);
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

    private void CheckRevision(Uri uri)
    {
        string revision = RequestRevision(uri) ?? throw new NativeCoordinateException();
        string? initial = Interlocked.CompareExchange(location1: ref _initialRevision, value: revision, null);
        if (initial is not null && !string.Equals(initial, revision, StringComparison.Ordinal))
            throw new NativeCoordinateException();
    }

    private void BeginMutation(HttpMessage message)
    {
        message.CancellationToken.ThrowIfCancellationRequested();
        if (AzureMutationContext.From(message) is not { } context) return;
        if (context.Receipt.Evidence != DispatchEvidence.NotDispatched)
            throw new InvalidOperationException("Mutation replay is not permitted.");
        if (message.Request.Content is { } content &&
            (!content.TryComputeLength(out long bytes) || bytes < 0 || bytes > limit.Bytes))
            throw new ResponseBudgetExceededException();
        bool authorized = message.Request.Headers.Contains("Authorization");
        if (!authorized && message.Request.Content is not null)
            throw new InvalidOperationException("Unauthenticated mutation content.");
        if (authorized) issuer.BeginDispatch(context.Receipt, context.Target);
    }

    private void ObserveRejection(HttpMessage message)
    {
        var status = (HttpStatusCode)message.Response.Status;
        if (AzureMutationContext.From(message) is { } context && context.Receipt.Evidence == DispatchEvidence.PossiblyDispatched &&
            AzureFailureClassification.IsDefinitiveMutationRejection(status))
        {
            context.DefinitiveStatus = status;
            issuer.Record(context.Receipt, status == HttpStatusCode.Conflict ?
                DispatchEvidence.Conflict : DispatchEvidence.Rejected);
        }
    }
    private static readonly string[] VaultHostSuffixes = [".vault.azure.net", ".vault.usgovcloudapi.net", ".vault.azure.cn"];

    internal static bool IsTrustedVault(Uri origin) =>
        origin.IsAbsoluteUri && origin.Scheme == Uri.UriSchemeHttps && origin.IsDefaultPort &&
        origin.UserInfo.Length == 0 && origin.AbsolutePath == "/" && origin.Query.Length == 0 &&
        origin.Fragment.Length == 0 && HasCanonicalPath(origin) && IsVaultHost(origin.Host);

    private static bool IsVaultHost(string host) =>
        VaultHostSuffixes
            .Any(suffix => host.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) &&
                host[..^suffix.Length].Length is >= 3 and <= 24 &&
                host[..^suffix.Length].All(c => char.IsAsciiLetterOrDigit(c) || c == '-'));

    internal static bool SameOrigin(Uri vault, Uri request) =>
        request.Scheme == vault.Scheme && request.Host == vault.Host && request.Port == vault.Port &&
        request.UserInfo.Length == 0 && request.Fragment.Length == 0 && HasCanonicalPath(request);

    // Uri resolves dot segments before exposing AbsolutePath. Reject aliases before
    // binding a provider response or continuation to a selected operation.
    private static bool HasCanonicalPath(Uri uri)
    {
        if (!uri.IsWellFormedOriginalString()) return false;
        var authorityAndPath = uri.OriginalString.AsSpan(Uri.UriSchemeHttps.Length + 3);
        int query = authorityAndPath.IndexOf('?');
        if (query >= 0) authorityAndPath = authorityAndPath[..query];
        int slash = authorityAndPath.IndexOf('/');
        return slash < 0 ? uri.AbsolutePath == "/" : authorityAndPath[slash..].SequenceEqual(uri.AbsolutePath);
    }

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

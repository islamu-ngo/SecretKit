using Microsoft.Extensions.Http.Resilience;
using Polly;
using SecretKit.Internal;
using SecretKit.Telemetry.Internal;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Opt-in read retry for a named HTTP client. This does not confer SDK-safe transport status.</summary>
public static class SecretKitHttpClientExtensions
{
    private sealed class ReadRetryRegistration { }

    /// <summary>Adds one sequential retry for explicitly read-only, body-free GET or HEAD requests.
    /// The caller supplies the operation deadline and declares intent using
    /// <see cref="SecretKit.Extensions.Hosting.SecretKitHttpPipeline.OperationSemanticsKey"/>.</summary>
    /// <exception cref="InvalidOperationException">This named client already has a SecretKit retry policy.</exception>
    public static IHttpClientBuilder AddSecretKitReadRetry(this IHttpClientBuilder client)
    {
        ArgumentNullException.ThrowIfNull(client);
        if (client.Services.Any(descriptor => descriptor.ServiceType == typeof(ReadRetryRegistration) &&
            Equals(descriptor.ServiceKey, client.Name)))
            throw new InvalidOperationException("The named client already has a SecretKit read retry policy.");
        client.Services.AddKeyedSingleton(client.Name, new ReadRetryRegistration());
        client.AddResilienceHandler("secretkit-read-retry", static builder => builder.AddRetry(new HttpRetryStrategyOptions
        {
            MaxRetryAttempts = 1,
            Delay = TimeSpan.Zero,
            UseJitter = false,
            ShouldHandle = static args =>
            {
                var request = args.Context.GetRequestMessage();
                bool eligible = !args.Context.CancellationToken.IsCancellationRequested && request is { Content: null } &&
                    (request.Method == HttpMethod.Get || request.Method == HttpMethod.Head) &&
                    HttpOperationMetadata.AllowsReadRetry(request.Options);
                return ValueTask.FromResult(eligible && (args.Outcome.Exception switch
                {
                    null => (int?)args.Outcome.Result?.StatusCode is 408 or 429 or 500 or 502 or 503 or 504,
                    HttpRequestException
                    {
                        HttpRequestError: HttpRequestError.ConnectionError or HttpRequestError.ResponseEnded,
                        InnerException: null or System.Net.Sockets.SocketException or EndOfStreamException
                    } error => FatalException.Find(error) is null,
                    _ => false
                }));
            }
        }));
        return client;
    }
}

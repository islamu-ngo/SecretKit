using Microsoft.Extensions.Http.Resilience;
using Polly;
using SecretKit.Core;
using SecretKit.Internal;
using SecretKit.Telemetry.Internal;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Opt-in read retry for a named HTTP client. This does not confer SDK-safe transport status.</summary>
public static class SecretKitHttpClientExtensions
{
    /// <summary>Adds one sequential retry for eligible transient reads. The caller supplies the operation deadline.</summary>
    public static IHttpClientBuilder AddSecretKitReadRetry(this IHttpClientBuilder client)
    {
        ArgumentNullException.ThrowIfNull(client);
        client.AddResilienceHandler("secretkit-read-retry", static builder => builder.AddRetry(new HttpRetryStrategyOptions
        {
            MaxRetryAttempts = 1,
            Delay = TimeSpan.Zero,
            UseJitter = false,
            ShouldHandle = static args =>
            {
                var request = args.Context.GetRequestMessage();
                bool eligible = !args.Context.CancellationToken.IsCancellationRequested && request is not null &&
                    (request.Method == HttpMethod.Get || request.Method == HttpMethod.Head) &&
                    !(request.Options.TryGetValue(SecretKitRequestOptions.NonIdempotentKey, out bool effect) && effect) &&
                    !(request.Options.TryGetValue(HttpAttemptLimit.CountedByCaller, out bool counted) && counted);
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

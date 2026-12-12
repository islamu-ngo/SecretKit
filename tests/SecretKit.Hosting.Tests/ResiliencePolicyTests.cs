using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SecretKit.Core;
using SecretKit.Extensions.Hosting;
using SecretKit.Infisical;

namespace SecretKit.Hosting.Tests;

public sealed class ResiliencePolicyTests
{
    [Test]
    [Arguments("GET", 503, false, true)]
    [Arguments("GET", 429, false, true)]
    [Arguments("HEAD", 503, false, true)]
    [Arguments("HEAD", 429, false, true)]
    [Arguments("GET", 408, false, true)]
    [Arguments("HEAD", 500, false, true)]
    [Arguments("GET", 502, false, true)]
    [Arguments("GET", 504, false, true)]
    [Arguments("GET", 0, false, true)]
    [Arguments("GET", -1, false, false)]
    [Arguments("GET", 403, false, false)]
    [Arguments("POST", 503, false, false)]
    [Arguments("POST", 0, false, false)]
    [Arguments("PUT", 0, false, false)]
    [Arguments("PUT", 503, false, false)]
    [Arguments("PATCH", 503, false, false)]
    [Arguments("PATCH", 0, false, false)]
    [Arguments("DELETE", 0, false, false)]
    [Arguments("DELETE", 503, false, false)]
    [Arguments("OPTIONS", 503, false, false)]
    [Arguments("OPTIONS", 0, false, false)]
    [Arguments("TRACE", 0, false, false)]
    [Arguments("TRACE", 503, false, false)]
    [Arguments("CONNECT", 503, false, false)]
    [Arguments("CONNECT", 0, false, false)]
    [Arguments("GET", 503, true, false)]
    [Arguments("HEAD", 0, true, false)]
    public async Task OnlyEligibleReadsReachSecondResponse(string method, int initial, bool marked, bool retry)
    {
        var wire = new TransientWire(initial);
        using var pipeline = new SecretKitHttpPipeline("selected", () => wire, retryReads: true);
        using var client = pipeline.CreateClient();
        using var request = new HttpRequestMessage(new HttpMethod(method), "https://selected.invalid/");
        if (marked) SecretKit.Internal.HttpOperationMetadata.MarkMutation(request); // Infisical's compiled transport marker.
        if (initial <= 0 && !retry)
            await Assert.That(async () => await client.SendAsync(request)).Throws<HttpRequestException>();
        else
        {
            using var response = await client.SendAsync(request);
            await Assert.That((int)response.StatusCode).IsEqualTo(retry ? 200 : initial);
        }
        await Assert.That(wire.Sends).IsEqualTo(retry ? 2 : 1);
        if (retry && initial > 0) await Assert.That(wire.Discarded).IsTrue();
    }

    [Test]
    [Arguments(SecretOperationSemantics.MayMutate, "GET", 503)]
    [Arguments((SecretOperationSemantics)77, "GET", 503)]
    [Arguments(SecretOperationSemantics.ReadOnly, "POST", 503)]
    [Arguments(SecretOperationSemantics.ReadOnly, "GET", 200)]
    public async Task HostEffectDeclarationDoesNotOverrideVerbOrGrantRetriesForUnknownValues(
        SecretOperationSemantics semantics, string method, int expected)
    {
        var wire = new TransientWire(503);
        using var pipeline = new SecretKitHttpPipeline("selected", () => wire, retryReads: true);
        using var client = pipeline.CreateClient();
        using var request = new HttpRequestMessage(new HttpMethod(method), "https://selected.invalid/");
        request.Options.Set(SecretKitHttpPipeline.OperationSemanticsKey, semantics);
        using var response = await client.SendAsync(request);
        await Assert.That((int)response.StatusCode).IsEqualTo(expected);
        await Assert.That(wire.Sends).IsEqualTo(expected == 503 ? 1 : 2);
    }

    [Test]
    public async Task FactoryWithoutRetryPreservesTransientResponseAndSharedPrimary()
    {
        var wire = new TransientWire(503);
        using var pipeline = new SecretKitHttpPipeline("selected", () => wire);
        using (var first = pipeline.CreateClient())
        using (var transient = await first.GetAsync("https://selected.invalid/"))
            await Assert.That(transient.StatusCode).IsEqualTo(HttpStatusCode.ServiceUnavailable);
        using var next = pipeline.CreateClient();
        using var recovered = await next.GetAsync("https://selected.invalid/");
        await Assert.That(recovered.StatusCode).IsEqualTo(HttpStatusCode.OK);
        await Assert.That(wire.Sends).IsEqualTo(2);
    }

    private sealed class TransientWire(int initial) : HttpMessageHandler
    {
        public int Sends { get; private set; }
        public bool Discarded { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (++Sends != 1) return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
            if (initial <= 0)
                throw new HttpRequestException(initial == 0 ? HttpRequestError.ConnectionError : HttpRequestError.SecureConnectionError,
                    "Selected transport failure.");
            return Task.FromResult(new HttpResponseMessage((HttpStatusCode)initial)
            {
                Content = new DisposalProbe(() => Discarded = true)
            });
        }
    }

    private sealed class DisposalProbe(Action disposed) : ByteArrayContent([])
    {
        protected override void Dispose(bool disposing)
        {
            if (disposing) disposed();
            base.Dispose(disposing);
        }
    }

    [Test]
    public async Task OuterOperationDeadlineStopsRetryAfterWithoutAnotherSend()
    {
        var clock = new TokenMaintenanceTests.ManualTime(DateTimeOffset.UnixEpoch);
        var retired = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int attempts = 0;
        using var wire = new TokenMaintenanceTests.Wire((_, _) =>
        {
            Interlocked.Increment(ref attempts);
            var response = new HttpResponseMessage(HttpStatusCode.TooManyRequests)
            {
                Content = new DisposalProbe(() => retired.TrySetResult())
            };
            response.Headers.RetryAfter = new(TimeSpan.FromHours(1));
            return Task.FromResult(response);
        });
        var services = new ServiceCollection();
        services.AddHttpClient("selected").ConfigurePrimaryHttpMessageHandler(() => wire).AddSecretKitReadRetry();
        using var provider = services.BuildServiceProvider();
        using var http = provider.GetRequiredService<IHttpClientFactory>().CreateClient("selected");
        using var material = SecretMaterial.FromText("fixture");
        await using var runtime = InfisicalRuntimeSession.CreateFromToken(new()
        {
            Origin = new Uri("https://selected.invalid"),
            ProjectId = "project",
            TimeProvider = clock,
            Network = new() { OperationTimeout = TimeSpan.FromSeconds(2), Transport = InfisicalTransportOptions.HostControlled(http) }
        }, material, new()
        {
            OriginalIssuedAt = clock.GetUtcNow(),
            ExpiresAt = clock.GetUtcNow().AddHours(1),
            Lifetime = InfisicalTokenLifetime.Finite,
            ReportedMaximumTtl = TimeSpan.FromHours(2)
        }).Value;
        var reader = new InfisicalSecretClient(runtime.Connection);
        var target = new SecretReference(runtime.Connection.Authority, new InfisicalSecretAddress(projectId: "project", environment: "test", folder: "/", key: "key"));
        var read = reader.ReadAsync(target).AsTask();
        await retired.Task.WaitAsync(TimeSpan.FromSeconds(5));
        clock.Advance(TimeSpan.FromSeconds(2));
        await Assert.That((await read.WaitAsync(TimeSpan.FromSeconds(5))).Error?.Code).IsEqualTo(SecretErrorCode.DeadlineExceeded);
        await Assert.That(attempts).IsEqualTo(1);
    }

    [Test]
    public async Task KeyedSdkReadsUseOnlyTheirOwnOriginTokenAndAttemptAllowance()
    {
        var services = new ServiceCollection();
        var traces = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        services.ConfigureHttpClientDefaults(client => client.ConfigurePrimaryHttpMessageHandler(
            () => throw new InvalidOperationException("Host transport must not enter the SDK pipeline.")));
        await using var first = await Endpoint("first");
        await using var second = await Endpoint("second");
        await using var provider = services.BuildServiceProvider();
        await Task.WhenAll(Read("first"), Read("second"));
        foreach (var key in new[] { "first", "second" })
            await Assert.That(traces[key].SequenceEqual(["login", "read:" + key, "read:" + key, "inventory:" + key])).IsTrue();

        async Task<WebApplication> Endpoint(string key)
        {
            var builder = WebApplication.CreateSlimBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0));
            var app = builder.Build();
            int reads = 0;
            int inventories = 0;
            var trace = traces[key] = [];
            app.Run(async context =>
            {
                if (context.Request.Method == "POST")
                {
                    trace.Add("login");
                    await context.Response.WriteAsync($$"""{"accessToken":"{{key}}","expiresIn":3600,"accessTokenMaxTTL":7200,"tokenType":"Bearer"}""");
                    return;
                }
                if (context.Request.Headers.Authorization != "Bearer " + key) { context.Response.StatusCode = 401; return; }
                if (context.Request.Path == "/api/v4/secrets")
                {
                    trace.Add("inventory:" + key);
                    context.Response.StatusCode = ++inventories == 1 ? 503 : 200;
                    if (inventories > 1) await context.Response.WriteAsync("""{"secrets":[]}""");
                }
                else
                {
                    trace.Add("read:" + key);
                    context.Response.StatusCode = ++reads == 1 ? 503 : 403;
                }
            });
            await app.StartAsync();
            services.AddKeyedSecretKitInfisical(key, options =>
            {
                options.RetryReads = true;
                options.Runtime = new()
                {
                    Origin = new Uri(app.Urls.Single()),
                    ProjectId = "project",
                    ClientId = key,
                    Lifetime = InfisicalTokenLifetime.Finite,
                    OriginalIssuedAt = DateTimeOffset.UtcNow.AddSeconds(-1),
                    Network = new() { AllowLoopbackDevelopmentHttp = true }
                };
                options.ClientSecret = _ => ValueTask.FromResult(SecretMaterial.FromText("fixture"));
            });
            return app;
        }

        async Task Read(string key)
        {
            var runtime = provider.GetRequiredKeyedService<InfisicalRuntimeSession>(key);
            var target = new SecretReference(runtime.Connection.Authority, new InfisicalSecretAddress(projectId: "project", environment: "test", folder: "/", key: "key"));
            var reader = provider.GetRequiredKeyedService<ISecretReader>(key);
            var result = await reader.ReadAsync(target);
            await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
            var inventory = provider.GetRequiredKeyedService<InfisicalInventoryClient>(key);
            var scan = await inventory.InspectNativeAsync(new(runtime.Connection.Authority, projectId: "project", environment: "test", folder: "/", maximumRequests: 1));
            await Assert.That(scan.IsSuccess && scan.Value.IsComplete).IsFalse();
            await runtime.StopAsync();
            await Assert.That(runtime.IsAuthenticated).IsFalse();
        }
    }

    [Test]
    [Arguments("proxy")]
    [Arguments("retry")]
    [Arguments("factory")]
    public async Task IncompatibleHostSelectionFailsBeforeRegisteringRuntime(string selection)
    {
        var services = new ServiceCollection();
        using var client = new HttpClient();
        await Assert.That(() => services.AddSecretKitInfisical(options =>
        {
            options.RetryReads = selection == "retry";
            options.UseHttpClientFactory = selection == "factory";
            options.Runtime = new InfisicalRuntimeOptions
            {
                Origin = new Uri("https://selected.invalid"),
                ProjectId = "selected",
                Network = new()
                {
                    Transport = InfisicalTransportOptions.HostControlled(client),
                    Proxy = selection == "proxy" ? new WebProxy("http://proxy.invalid") : null
                }
            };
        })).Throws<InvalidOperationException>();
        await Assert.That(services.Count).IsEqualTo(0);
    }
}

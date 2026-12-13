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
    public async Task OnlyEligibleReadsReachSecondResponse(string method, int initial, bool mutation, bool retry)
    {
        var wire = new TransientWire(initial);
        using var pipeline = new SecretKitHttpPipeline("selected", () => wire, retryReads: true);
        using var client = pipeline.CreateClient();
        using var request = new HttpRequestMessage(new HttpMethod(method), "https://selected.invalid/");
        if (mutation) SecretKit.Internal.HttpOperationMetadata.MarkMutation(request);
        else request.Options.Set(SecretKitHttpPipeline.OperationSemanticsKey, SecretOperationSemantics.ReadOnly);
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
    [Arguments("GET")]
    [Arguments("HEAD")]
    public async Task UnmarkedRequestsKeepTheFirstResponse(string method)
    {
        var wire = new TransientWire(503);
        using var pipeline = new SecretKitHttpPipeline("selected", () => wire, retryReads: true);
        using var client = pipeline.CreateClient();
        using var request = new HttpRequestMessage(new HttpMethod(method), "https://selected.invalid/");
        using var response = await client.SendAsync(request);
        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.ServiceUnavailable);
        await Assert.That(wire.Discarded).IsFalse();
    }

    [Test]
    [Arguments("intent", null, 503)]
    [Arguments("intent", 1, 503)]
    [Arguments("accounting", null, 503)]
    [Arguments("accounting", "false", 503)]
    [Arguments("accounting", true, 503)]
    [Arguments("accounting", false, 200)]
    public async Task RetryRequiresUnambiguousMetadata(string option, object? value, int expected)
    {
        var wire = new TransientWire(503);
        using var pipeline = new SecretKitHttpPipeline("selected", () => wire, retryReads: true);
        using var client = pipeline.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://selected.invalid/");
        request.Options.Set(SecretKitHttpPipeline.OperationSemanticsKey, SecretOperationSemantics.ReadOnly);
        string key = option == "intent" ? SecretKitHttpPipeline.OperationSemanticsKey.Key :
            SecretKit.Internal.HttpAttemptLimit.CountedByCaller.Key;
        request.Options.Set(new HttpRequestOptionsKey<object?>(key), value);
        using var response = await client.SendAsync(request);
        await Assert.That((int)response.StatusCode).IsEqualTo(expected);
    }

    [Test]
    [Arguments("GET", false)]
    [Arguments("GET", true)]
    [Arguments("HEAD", false)]
    [Arguments("HEAD", true)]
    public async Task ReadIntentCannotReplayContent(string method, bool streamed)
    {
        var wire = new TransientWire(503);
        using var pipeline = new SecretKitHttpPipeline("selected", () => wire, retryReads: true);
        using var client = pipeline.CreateClient();
        using var stream = new OneShotStream();
        using var request = new HttpRequestMessage(new HttpMethod(method), "https://selected.invalid/")
        {
            Content = streamed ? new StreamContent(stream) : new ByteArrayContent([])
        };
        request.Options.Set(SecretKitHttpPipeline.OperationSemanticsKey, SecretOperationSemantics.ReadOnly);
        using var response = await client.SendAsync(request);
        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.ServiceUnavailable);
        await Assert.That(stream.Position).IsEqualTo(0L);
    }

    private sealed class OneShotStream() : MemoryStream([1])
    {
        public override bool CanSeek => false;
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task DuplicatePoliciesAreRefusedPerCollectionAndName(bool sameBuilder)
    {
        var services = new ServiceCollection();
        var original = services.AddHttpClient("one").AddSecretKitReadRetry();
        var duplicate = sameBuilder ? original : services.AddHttpClient("one");
        await Assert.That(() => duplicate.AddSecretKitReadRetry()).Throws<InvalidOperationException>();
        services.AddHttpClient("two").AddSecretKitReadRetry();
        new ServiceCollection().AddHttpClient("one").AddSecretKitReadRetry();
    }

    [Test]
    public async Task MisdeclaredHostEffectsAreOutsideTheSdkGuarantee()
    {
        int effects = 0;
        using var pipeline = new SecretKitHttpPipeline("selected", () => new TokenMaintenanceTests.Wire((_, _) =>
            Task.FromResult(new HttpResponseMessage(++effects == 1 ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK))),
            retryReads: true);
        using var client = pipeline.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://selected.invalid/");
        request.Options.Set(SecretKitHttpPipeline.OperationSemanticsKey, SecretOperationSemantics.ReadOnly);
        using var response = await client.SendAsync(request);
        await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.OK);
        await Assert.That(effects).IsEqualTo(2);
    }

    [Test]
    public async Task FactoryWithoutRetryPreservesTransientResponseAndSharedPrimary()
    {
        var wire = new TransientWire(503);
        using var pipeline = new SecretKitHttpPipeline("selected", () => wire);
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://selected.invalid/");
        request.Options.Set(SecretKitHttpPipeline.OperationSemanticsKey, SecretOperationSemantics.ReadOnly);
        using (var first = pipeline.CreateClient())
        using (var transient = await first.SendAsync(request))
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

    private sealed class DisposalProbe(Action disposed, string body = "") : ByteArrayContent(System.Text.Encoding.UTF8.GetBytes(body))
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
        await using var runtime = CreateRuntime(http, clock);
        var read = ReadAsync(runtime);
        await retired.Task.WaitAsync(TimeSpan.FromSeconds(5));
        clock.Advance(TimeSpan.FromSeconds(2));
        await Assert.That((await read.WaitAsync(TimeSpan.FromSeconds(5))).Error?.Code).IsEqualTo(SecretErrorCode.DeadlineExceeded);
        await Assert.That(attempts).IsEqualTo(1);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task RepeatedObservationReturnsOnlyTheSecondResult(bool exhausted)
    {
        int attempts = 0;
        int firstRetired = 0;
        int lastRetired = 0;
        bool sameAuthority = true;
        using var pipeline = new SecretKitHttpPipeline("selected", () => new TokenMaintenanceTests.Wire((request, _) =>
        {
            sameAuthority &= request.RequestUri?.GetLeftPart(UriPartial.Authority) == "https://selected.invalid" &&
                request.Headers.Authorization?.Parameter == "fixture";
            int revision = ++attempts;
            var status = revision == 1 || exhausted ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK;
            return Task.FromResult(new HttpResponseMessage(status)
            {
                Content = new DisposalProbe(revision == 1 ? () => firstRetired++ : () => lastRetired++, $$"""
                    {"secret":{"id":"resource","_id":"resource","workspace":"project","environment":"test","secretPath":"/",
                     "type":"shared","secretComment":"","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z",
                     "secretKey":"key","secretValue":"value-{{revision}}","secretValueHidden":false,"version":{{revision}} } }
                    """)
            });
        }), retryReads: true);
        using var http = pipeline.CreateClient();
        await using var runtime = CreateRuntime(http, TimeProvider.System);
        var result = await ReadAsync(runtime);
        await Assert.That(attempts).IsEqualTo(2);
        await Assert.That(firstRetired).IsEqualTo(1);
        await Assert.That(lastRetired).IsEqualTo(1);
        await Assert.That(sameAuthority).IsTrue();
        if (exhausted)
        {
            await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.Unavailable);
            await Assert.That(() => result.Value).Throws<InvalidOperationException>();
            return;
        }
        using var read = result.Value;
        await Assert.That(read.Observation.Version).IsEqualTo("2");
        await Assert.That(read.Material.Reveal() == "value-2").IsTrue();
    }

    private static InfisicalRuntimeSession CreateRuntime(HttpClient http, TimeProvider clock)
    {
        using var material = SecretMaterial.FromText("fixture");
        return InfisicalRuntimeSession.CreateFromToken(new()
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
    }

    private static Task<SecretOutcome<SecretRead>> ReadAsync(InfisicalRuntimeSession runtime)
    {
        var reader = new InfisicalSecretClient(runtime.Connection);
        var target = new SecretReference(runtime.Connection.Authority, new InfisicalSecretAddress(projectId: "project", environment: "test", folder: "/", key: "key"));
        return reader.ReadAsync(target).AsTask();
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

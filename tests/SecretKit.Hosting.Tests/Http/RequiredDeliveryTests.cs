using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SecretKit.Core;
using SecretKit.Infisical;
using SecretKit.Samples.AspNetCore;

namespace SecretKit.Hosting.Tests;

public sealed class RequiredDeliveryTests
{
    public static IEnumerable<(string Sample, string Scenario)> Cases()
    {
        foreach (string sample in new[] { "Worker", "AspNetCore" })
        {
            yield return (sample, "missing");
            yield return (sample, "malformed-key");
            yield return (sample, "untrusted");
            // Only the Linux process lane can scope OpenSSL trust to an individual child.
            if (OperatingSystem.IsLinux())
                foreach (string scenario in new[] { "login-denied", "denied", "ambiguous", "invalid", "allowed", "isolated" })
                    yield return (sample, scenario);
        }
    }

    [Test]
    [NotInParallel]
    [MethodDataSource(nameof(Cases))]
    public async Task BuiltSampleGatesWorkOnRequiredDelivery(string sample, string scenario)
    {
        string binary = Path.GetFullPath(path: $"../../../../../samples/{sample}/bin/Release/net10.0/{sample}.dll",
            basePath: AppContext.BaseDirectory);
        await RequiredDeliveryProbe.VerifyAsync(binary, sample, scenario);
    }

    [Test]
    [Arguments("stop")]
    [Arguments("cancel")]
    [Arguments("denied")]
    [Arguments("expired")]
    public async Task SupersededReadCannotReopenRetiredOwner(string loss)
    {
        var clock = new TokenMaintenanceTests.ManualTime(DateTimeOffset.UnixEpoch);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var cancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        bool hold = false;
        using var wire = new TokenMaintenanceTests.Wire(async (request, token) =>
        {
            if (request.Method == HttpMethod.Post)
                return new(HttpStatusCode.OK) { Content = new StringContent(RequiredDeliveryProbe.Login("canary")) };
            if (hold)
            {
                if (!entered.TrySetResult()) return new(HttpStatusCode.Forbidden);
                using var observed = token.Register(() => cancelled.TrySetResult());
                await release.Task;
            }
            return new(HttpStatusCode.OK) { Content = new StringContent(RequiredDeliveryProbe.Secret("canary")) };
        });
        using var cancellation = new CancellationTokenSource();
        await using var old = Host("old", clock, wire);
        var admission = await RequiredSecret.AdmitAsync(old, "canary-key");
        await old.StartAsync();
        await CheckAsync(old, HttpStatusCode.OK);
        var runtime = old.Services.GetRequiredService<InfisicalRuntimeSession>();
        if (loss == "expired") clock.Advance(TimeSpan.FromHours(1));
        else
        {
            hold = true;
            Task pending = admission.ValidateAsync(cancellation.Token);
            Task retiring = Task.CompletedTask;
            try
            {
                await entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
                if (loss == "cancel") cancellation.Cancel();
                else if (loss == "stop") retiring = runtime.StopAsync();
                else await Assert.That(async () => await admission.ValidateAsync()).Throws<SecretUnavailableException>();
                if (loss != "denied") await cancelled.Task.WaitAsync(TimeSpan.FromSeconds(10));
            }
            finally { release.TrySetResult(); }
            if (loss != "denied")
                await Assert.That(async () => await pending).Throws<OperationCanceledException>();
            else
                await Assert.That(async () => await pending).Throws<SecretUnavailableException>();
            await retiring.WaitAsync(TimeSpan.FromSeconds(10));
        }
        await CheckAsync(old, HttpStatusCode.ServiceUnavailable);

        hold = false;
        await using var replacement = Host("replacement", clock, wire);
        await RequiredSecret.AdmitAsync(replacement, "canary-key");
        await replacement.StartAsync();
        await CheckAsync(replacement, HttpStatusCode.OK);
        await CheckAsync(old, HttpStatusCode.ServiceUnavailable);
        await old.StopAsync();
        await CheckAsync(replacement, HttpStatusCode.OK);
        await replacement.StopAsync();
    }

    private static WebApplication Host(string identity, TimeProvider clock, HttpMessageHandler wire)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(server => server.Listen(IPAddress.Loopback, 0));
        builder.Services.AddSecretKitInfisical(options =>
        {
            options.Runtime = new()
            {
                Origin = new Uri("https://controlled.invalid"),
                ClientId = identity,
                Lifetime = InfisicalTokenLifetime.Finite,
                Network = new() { Transport = InfisicalTransportOptions.HostControlled(wire) },
                TimeProvider = clock
            };
            options.ClientSecret = _ => ValueTask.FromResult(SecretMaterial.FromText(identity + "-credential"));
        }).WithDefaultScope(projectId: "canary-project", environment: "canary-env");
        return builder.Build();
    }

    private static async Task CheckAsync(WebApplication app, HttpStatusCode ready)
    {
        using var client = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
        { BaseAddress = new Uri(app.Urls.Single()) };
        using var liveResponse = await client.GetAsync("/live");
        using var readyResponse = await client.GetAsync("/ready");
        await Assert.That(liveResponse.StatusCode).IsEqualTo(HttpStatusCode.OK);
        await Assert.That(readyResponse.StatusCode).IsEqualTo(ready);
    }
}

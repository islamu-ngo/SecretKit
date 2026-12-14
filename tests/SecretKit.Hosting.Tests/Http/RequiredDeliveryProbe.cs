using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace SecretKit.Hosting.Tests;

internal static class RequiredDeliveryProbe
{
    internal static string Login(string actor) => $$$"""{"accessToken":"{{{actor}}}-token","expiresIn":3600,"accessTokenMaxTTL":7200,"tokenType":"Bearer"}""";
    internal static string Secret(string actor) => $$$"""
        {"secret":{"id":"resource","_id":"resource","workspace":"{{{actor}}}-project","environment":"canary-env",
         "secretPath":"/","type":"shared","version":1,"secretKey":"canary-key","secretValueHidden":false,
         "secretValue":"{{{actor}}}-value","secretComment":"","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"}}
        """;

    internal static async Task VerifyAsync(string binary, string sample, string scenario)
    {
        var now = DateTimeOffset.UtcNow;
        using var authorityKey = ECDsa.Create();
        var issuer = new CertificateRequest("CN=Temporary test authority", authorityKey, HashAlgorithmName.SHA256);
        issuer.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: true,
            hasPathLengthConstraint: true, 0, critical: true));
        issuer.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, critical: true));
        using var authority = issuer.CreateSelfSigned(notBefore: now.AddHours(-1), notAfter: now.AddHours(2));
        using var key = ECDsa.Create();
        var request = new CertificateRequest("CN=Loopback", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new("1.3.6.1.5.5.7.3.1") }, critical: true));
        using var issued = request.Create(authority, notBefore: now.AddMinutes(-1), notAfter: now.AddHours(1),
            RandomNumberGenerator.GetBytes(16));
        using var certificate = issued.CopyWithPrivateKey(key);
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(server => server.Listen(IPAddress.Loopback, 0,
            listener => listener.UseHttps(certificate)));
        await using var provider = builder.Build();
        var observed = new System.Collections.Concurrent.ConcurrentQueue<string>();
        var firstLogin = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        provider.Run(async context =>
        {
            var input = context.Request;
            if (input.Method == "POST" && input.Path == "/api/v1/auth/universal-auth/login")
            {
                using var body = await JsonDocument.ParseAsync(input.Body, cancellationToken: context.RequestAborted);
                bool peer = scenario == "isolated" && body.RootElement.GetProperty("clientId").GetString() == "peer-canary-client";
                string actor = peer ? "peer-canary" : "canary";
                if (body.RootElement.GetProperty("clientId").GetString() != actor + "-client" ||
                    body.RootElement.GetProperty("clientSecret").GetString() != actor + "-credential")
                {
                    observed.Enqueue("foreign");
                    context.Response.StatusCode = 401;
                    return;
                }
                observed.Enqueue(peer ? "peer-login" : "login");
                if (scenario == "isolated" && !peer)
                {
                    firstLogin.TrySetResult();
                    await resume.Task.WaitAsync(context.RequestAborted);
                }
                if (scenario == "login-denied") context.Response.StatusCode = 401;
                else await context.Response.WriteAsync(Login(actor));
                return;
            }
            bool other = scenario == "isolated" && input.Headers.Authorization == "Bearer peer-canary-token";
            bool selected = input.Method == "GET" && input.Path == "/api/v4/secrets/canary-key" &&
                (other || input.Headers.Authorization == "Bearer canary-token") &&
                input.Query["projectId"] == (other ? "peer-canary-project" : "canary-project") &&
                input.Query["environment"] == "canary-env" && input.Query["secretPath"] == "/";
            if (other && selected)
            {
                observed.Enqueue("peer-read");
                await context.Response.WriteAsync(Secret("peer-canary"));
                return;
            }
            observed.Enqueue(selected ? "read" : "foreign");
            context.Response.StatusCode = scenario switch { "denied" or "isolated" => 403, "ambiguous" => 404, _ => 200 };
            await context.Response.WriteAsync(scenario == "allowed" && selected ? Secret("canary") : "canary-error");
        });
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await provider.StartAsync(deadline.Token);
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            string root = Path.Combine(directory.FullName, "trusted.pem");
            await File.WriteAllTextAsync(path: root, contents: authority.ExportCertificatePem(), deadline.Token);
            string origin = provider.Urls.Single();
            Task first = RunAsync(binary, sample, scenario, origin, root, deadline.Token);
            try
            {
                if (scenario == "isolated")
                {
                    await firstLogin.Task.WaitAsync(deadline.Token);
                    await RunAsync(binary, sample, scenario: "allowed", origin, root, deadline.Token, actor: "peer-canary");
                }
            }
            finally
            {
                resume.TrySetResult();
                await first;
            }
            string[] expected = scenario switch
            {
                "missing" or "malformed-key" or "untrusted" => [],
                "login-denied" => ["login"],
                "isolated" => ["login", "peer-login", "peer-read", "read"],
                _ => ["login", "read"]
            };
            await Assert.That(observed.SequenceEqual(expected)).IsTrue();
        }
        finally
        {
            directory.Delete(recursive: true);
            await provider.StopAsync();
        }
    }

    private static async Task RunAsync(string binary, string sample, string scenario, string origin, string root, CancellationToken token,
        string actor = "canary")
    {
        if (!File.Exists(binary)) throw new InvalidOperationException("Build the sample projects before running hosting tests.");
        var start = new ProcessStartInfo("dotnet")
        {
            ArgumentList = { binary },
            WorkingDirectory = Path.GetDirectoryName(root)!,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        start.Environment.Clear();
        start.Environment["DOTNET_PROCESSOR_COUNT"] = "2";
        foreach (string name in new[] { "PATH", "SystemRoot", "DOTNET_ROOT" })
            start.Environment[name] = Environment.GetEnvironmentVariable(name);
        if (scenario != "untrusted") start.Environment["SSL_CERT_FILE"] = root;
        start.Environment["SECRETKIT_ORIGIN"] = origin;
        start.Environment["SECRETKIT_PROJECT_ID"] = actor + "-project";
        start.Environment["SECRETKIT_ENVIRONMENT"] = "canary-env";
        start.Environment["SECRETKIT_CLIENT_ID"] = actor + "-client";
        start.Environment["SECRETKIT_CLIENT_SECRET"] = actor + "-credential";
        if (scenario != "missing")
            start.Environment["SECRETKIT_KEY"] = scenario == "malformed-key" ? "canary/key" : "canary-key";

        using var process = Process.Start(start)!;
        var listening = new TaskCompletionSource<Uri>(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<string> output = CaptureAsync(process.StandardOutput, listening, token);
        Task<string> error = CaptureAsync(process.StandardError, null, token);
        try
        {
            var exited = process.WaitForExitAsync(token);
            await Task.WhenAny(task1: exited, task2: listening.Task).WaitAsync(token);
            if (sample == "AspNetCore" && scenario == "allowed")
            {
                await Assert.That(listening.Task.IsCompletedSuccessfully).IsTrue();
                using var client = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
                { BaseAddress = await listening.Task };
                foreach (string route in new[] { "/live", "/ready", "/ready" })
                {
                    using var response = await client.GetAsync(route, token);
                    await Assert.That(response.StatusCode).IsEqualTo(HttpStatusCode.OK);
                }
            }
            else
            {
                await Assert.That(exited.IsCompletedSuccessfully).IsTrue();
                await Assert.That(process.ExitCode == 0).IsEqualTo(scenario == "allowed");
                await Assert.That((await output).Contains("completed", StringComparison.Ordinal)).IsEqualTo(scenario == "allowed");
            }
        }
        finally
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync();
            string[] captured = await Task.WhenAll(output, error);
            await Assert.That(captured.Any(text => text.Contains("canary", StringComparison.Ordinal))).IsFalse();
        }
    }

    private static async Task<string> CaptureAsync(StreamReader stream, TaskCompletionSource<Uri>? listening, CancellationToken token)
    {
        char[] buffer = new char[2048];
        int used = 0;
        while (await stream.ReadAsync(buffer.AsMemory(used), token) is > 0 and var count)
        {
            used += count;
            if (used == buffer.Length) throw new InvalidOperationException("Excessive sample output.");
            if (listening is null || buffer[used - 1] != '\n') continue;
            if (Uri.TryCreate(new string(buffer, startIndex: 0, length: used).Trim(), UriKind.Absolute, out var address) &&
                address.Scheme == "http" && address.Host == "127.0.0.1")
                listening.TrySetResult(address);
        }
        return new string(buffer, startIndex: 0, length: used);
    }
}

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SecretKit.Core;
using SecretKit.Extensions.Hosting.Infisical;
using SecretKit.Infisical;

internal static class Program
{
    private static Task<int> Main(string[] args) => RunAsync(args, InfisicalTransportOptions.SafeDefault);

    internal static async Task<int> RunAsync(string[] args, InfisicalTransportOptions transport)
    {
        string? origin = Environment.GetEnvironmentVariable("SECRETKIT_ORIGIN");
        string? clientId = Environment.GetEnvironmentVariable("SECRETKIT_CLIENT_ID");
        string? project = Environment.GetEnvironmentVariable("SECRETKIT_PROJECT_ID");
        string? environment = Environment.GetEnvironmentVariable("SECRETKIT_ENVIRONMENT");
        string? clientSecret = Environment.GetEnvironmentVariable("SECRETKIT_CLIENT_SECRET");
        string? key = Environment.GetEnvironmentVariable("SECRETKIT_KEY");
        if (new[] { origin, clientId, project, environment, clientSecret, key }.Any(string.IsNullOrWhiteSpace))
        {
            Console.Error.WriteLine("Missing required SecretKit settings. See the sample README.");
            return 1;
        }

        try
        {
            var address = new InfisicalSecretAddress(project!, environment!, folder: "/", key!);
            var builder = Host.CreateApplicationBuilder(args);
            builder.Logging.ClearProviders();
            builder.Services.AddSecretKitInfisical(options =>
            {
                options.Runtime = new()
                {
                    Origin = new Uri(origin!),
                    ClientId = clientId!,
                    Lifetime = InfisicalTokenLifetime.Finite,
                    Network = new() { Transport = transport }
                };
                // Environment strings remain host-owned plaintext.
                options.ClientSecret = _ => ValueTask.FromResult(SecretMaterial.FromText(clientSecret!));
            }).WithDefaultScope(address.ProjectId, address.Environment).WithStartupAdmission();

            using IHost host = builder.Build();
            var stopping = host.Services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping;
            using var startup = CancellationTokenSource.CreateLinkedTokenSource(stopping);
            startup.CancelAfter(TimeSpan.FromSeconds(30));
            await host.StartAsync(startup.Token);
            try
            {
                var scope = host.Services.GetRequiredService<InfisicalSecretScope>();
                using SecretRead read = await scope.GetSecretAsync(address.Key, startup.Token);
                startup.Token.ThrowIfCancellationRequested();
                if (!host.Services.GetRequiredService<InfisicalRuntimeSession>().IsAuthenticated)
                    throw new InvalidOperationException();
                read.Material.Use(static _ => { /* Supply this borrowed span to your application operation. */ });
            }
            finally { await host.StopAsync(); }
        }
        catch (SecretKitException failure)
        {
            Console.Error.WriteLine($"Required secret unavailable ({failure.Error.Code}).");
            return 2;
        }
        catch (Exception failure) when (failure is not OutOfMemoryException)
        {
            Console.Error.WriteLine("The worker could not complete its operation or shut down safely.");
            return 1;
        }

        Console.WriteLine("One authenticated operation completed without printing secret material.");
        return 0;
    }
}

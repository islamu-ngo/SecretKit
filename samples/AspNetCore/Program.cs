using System.Net;
using SecretKit.Core;
using SecretKit.Extensions.Hosting.Infisical;
using SecretKit.Infisical;
using SecretKit.Samples.AspNetCore;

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
            var builder = WebApplication.CreateBuilder(args);
            builder.Logging.ClearProviders();
            builder.WebHost.ConfigureKestrel(server => server.Listen(IPAddress.Loopback, 0));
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
            }).WithDefaultScope(address.ProjectId, address.Environment);

            await using var app = builder.Build();
            await RequiredSecret.AdmitAsync(app, address.Key);
            await app.StartAsync();
            Console.WriteLine(app.Urls.Single());
            await app.WaitForShutdownAsync();
            return 0;
        }
        catch (SecretKitException failure)
        {
            Console.Error.WriteLine($"Required secret unavailable ({failure.Error.Code}).");
            return 2;
        }
        catch (Exception failure) when (failure is not OutOfMemoryException)
        {
            Console.Error.WriteLine("The application could not start or shut down safely.");
            return 1;
        }
    }
}

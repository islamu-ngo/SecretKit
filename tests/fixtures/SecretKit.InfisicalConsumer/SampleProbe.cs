using System.Security.Cryptography.X509Certificates;
using SecretKit.Infisical;

// Windows has no process-local SSL_CERT_FILE. Trust the fixture root only for this test host.
internal static class SampleProbe
{
    internal static async Task<int> Main(string[] args)
    {
        string? path = Environment.GetEnvironmentVariable("SSL_CERT_FILE");
        using var root = path is null ? null : X509CertificateLoader.LoadCertificateFromFile(path);
        return await Program.RunAsync(args, root is null ? InfisicalTransportOptions.SafeDefault
            : InfisicalTransportOptions.SafeWithPrivateTrust(root));
    }
}

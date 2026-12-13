using System.Reflection;
using System.Security.Cryptography;

namespace SecretKit.Release;

// A trusted build is a prerequisite. Expose only its executable closure and the
// reviewed public fixture inputs, never the checkout, settings or earlier reports.
internal sealed class OfflineSnapshot : IDisposable
{
    private readonly Dictionary<string, string> fingerprints = new(StringComparer.Ordinal);
    private readonly string source;
    private readonly string host;
    internal string Root { get; }
    internal string AssemblyPath => Path.Combine("tests", host, "bin", "Release", "net10.0", host + ".dll");

    internal OfflineSnapshot(string source, string host)
    {
        this.source = source;
        this.host = host;
        string original = Path.Combine(source, AssemblyPath);
        Guard.Require(File.Exists(original), "verification-missing");
        RequireRegularPath(original);
        Guard.Require(AssemblyName.GetAssemblyName(original).Name == host, "verification-host-identity");
        Root = Directory.CreateTempSubdirectory("secretkit-offline-").FullName;
        try
        {
            foreach (string relative in Inputs())
            {
                string destination = Path.Combine(Root, relative);
                RequireRegularPath(Path.Combine(source, relative));
                Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                File.Copy(sourceFileName: Path.Combine(source, relative), destFileName: destination);
                fingerprints.Add(relative, Fingerprint(destination));
            }
            Guard.Require(AssemblyName.GetAssemblyName(Path.Combine(Root, AssemblyPath)).Name == host,
                "verification-host-identity");
            Verify();
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    private IEnumerable<string> Inputs()
    {
        yield return "SecretKit.slnx";
        if (host == "SecretKit.Infisical.Conformance.Tests")
        {
            yield return "eng/openapi/infisical-wire-management.openapi.json";
            yield return "eng/openapi/infisical-wire-runtime.openapi.json";
        }
        yield return "docs/internal/local/infisical-runtime.json";
        yield return "docs/internal/compatibility/enterprise-hardening-profile.json";
        yield return "docs/internal/releases/admission/infisical.json";
        yield return "docs/internal/releases/admission/azure-key-vault.json";
        string output = Path.GetDirectoryName(AssemblyPath)!;
        yield return Path.Combine(output, host + ".runtimeconfig.json");
        yield return Path.Combine(output, host + ".deps.json");
        foreach (string file in Binaries(output)) yield return file;
    }

    private IEnumerable<string> Binaries(string relative)
    {
        foreach (string entry in Directory.EnumerateFileSystemEntries(Path.Combine(source, relative)))
        {
            string name = Path.GetFileName(entry);
            if (name is "TestResults" or "dev" or "artifacts") continue;
            FileAttributes attributes = File.GetAttributes(entry);
            Guard.Require(!attributes.HasFlag(FileAttributes.ReparsePoint), "verification-output-link");
            string path = Path.Combine(relative, name);
            if (attributes.HasFlag(FileAttributes.Directory))
            {
                foreach (string nested in Binaries(path)) yield return nested;
            }
            else if (Path.GetExtension(name) is ".dll" or ".so")
                yield return path;
        }
    }

    internal void Verify()
    {
        const string code = "verification-output-changed";
        Manifest.ExactSet(Inputs(), fingerprints.Keys, code);
        Manifest.ExactSet(Directory.EnumerateFiles(Root, "*", SearchOption.AllDirectories)
            .Select(path => Path.GetRelativePath(Root, path)), fingerprints.Keys, code);
        foreach ((string path, string digest) in fingerprints)
            Guard.Require(Fingerprint(Path.Combine(source, path)) == digest &&
                Fingerprint(Path.Combine(Root, path)) == digest, code);
    }

    private static void RequireRegularPath(string path)
    {
        for (string? part = path; part is not null; part = Path.GetDirectoryName(part))
            Guard.Require(!File.GetAttributes(part).HasFlag(FileAttributes.ReparsePoint), "verification-output-link");
    }

    private static string Fingerprint(string path)
    {
        RequireRegularPath(path);
        using FileStream stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    public void Dispose() => Directory.Delete(Root, recursive: true);
}

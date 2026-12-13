using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.TestFixtures;

namespace SecretKit.Package.Tests;

internal sealed class InstalledInputs
{
    private const string Consumer = "tests/fixtures/SecretKit.PackageConsumer/";
    private const string Project = Consumer + "SecretKit.PackageConsumer.csproj";
    private const string Admission = "tests/SecretKit.Package.Tests/InstalledAdmission.txt";
    private readonly Dictionary<string, string?> _links = new(StringComparer.Ordinal)
    {
        [Consumer + "Program.cs"] = null,
        [Consumer + "SqlLifecycleScenario.cs"] = null,
        [Consumer + "EnterpriseHardeningWorkflow.cs"] = null,
        [Consumer + "InstalledInfisical.cs"] = null,
        [Consumer + "NativeProgram.cs"] = null,
        ["tests/fixtures/NativeCaseContract.cs"] = "Native/NativeCaseContract.cs",
        ["tests/fixtures/NativeRunContract.cs"] = "Native/NativeRunContract.cs",
        ["tests/SecretKit.Infisical.Conformance.Tests/Infrastructure/NativeEnvironment.cs"] = "Native/NativeEnvironment.cs",
        ["tests/SecretKit.Infisical.Conformance.Tests/Infrastructure/OwnedProcess.cs"] = "Native/OwnedProcess.cs",
        ["tests/SecretKit.AzureKeyVault.Conformance.Tests/Infrastructure/OwnedAzureEnvironment.cs"] = "Native/OwnedAzureEnvironment.cs",
        ["samples/RuntimeConfiguration/BootstrapScenario.cs"] = "Consumers/BootstrapScenario.cs",
        ["samples/RuntimeConfiguration/IRuntimeIntegrationClient.cs"] = "Consumers/IRuntimeIntegrationClient.cs",
        ["samples/ProviderAssessment/AssessmentScenario.cs"] = "Consumers/AssessmentScenario.cs"
    };

    private readonly string _root;
    private readonly Original[] _originals;

    internal InstalledInputs(string root)
    {
        _root = root;
        // The reviewed list is independent of the project's recursive globs and evaluated items.
        var manifest = new Original(root, file: Admission);
        foreach (string entry in File.ReadLines(Path.Combine(root, Admission)))
        {
            string[] parts = entry.Split('/', 2);
            if (parts.Length != 2 || parts[0] is not ("Infisical" or "AzureKeyVault") ||
                !entry.EndsWith(".cs", StringComparison.Ordinal)) throw Drift();
            string provider = parts[0] == "Infisical" ? "Infisical" : "Azure";
            if (!_links.TryAdd(key: $"tests/SecretKit.{parts[0]}.Conformance.Tests/Admission/{parts[1]}",
                value: $"Native/{provider}/{parts[1]}")) throw Drift();
        }
        _originals = [manifest, new Original(root, file: Project), .. _links.Keys.Select(file => new Original(root, file))];
    }

    internal static async Task RestoreAndBuildAsync(string root, PackageCandidate candidate, ConsumerInstallation installation)
    {
        var inputs = new InstalledInputs(root);
        await inputs.VerifyAsync(candidate, installation);
        await PackageInstallTests.Run(root, ["restore", Project, "--configfile", installation.Configuration,
            "-p:Configuration=Release", .. installation.Properties]);
        string assets = Path.Combine(installation.Intermediate, "project.assets.json");
        candidate.VerifyRestored(assetsPath: assets, packagesPath: installation.Packages);
        // Restore imports can change evaluation. Recheck against the same pre-restore originals.
        await inputs.VerifyAsync(candidate, installation);
        await PackageInstallTests.Run(root, ["build", Project, "-c", "Release", "--no-restore",
            "-p:UseSharedCompilation=false", .. installation.Properties]);
        inputs.VerifyOriginals();
        candidate.VerifyRestored(assetsPath: assets, packagesPath: installation.Packages);
    }

    internal async Task VerifyAsync(PackageCandidate candidate, ConsumerInstallation installation)
    {
        string output = await PackageInstallTests.Run(_root, ["msbuild", Project, "-nologo", "-p:Configuration=Release",
            "-getItem:Compile,ProjectReference,PackageReference", .. installation.Properties]);
        using JsonDocument document = JsonDocument.Parse(output);
        JsonElement items = document.RootElement.GetProperty("Items");
        if (items.GetProperty("ProjectReference").GetArrayLength() != 0) throw Drift();
        var packages = PackageCandidate.PackageIds.ToHashSet(StringComparer.Ordinal);
        foreach (JsonElement reference in items.GetProperty("PackageReference").EnumerateArray())
        {
            string id = reference.GetProperty("Identity").GetString()!;
            if (id.StartsWith("SecretKit.", StringComparison.OrdinalIgnoreCase) &&
                (!packages.Remove(id) || reference.GetProperty("Version").GetString() != $"[{candidate.Version}]"))
                throw Drift();
        }
        if (packages.Count != 0) throw Drift();

        var remaining = new Dictionary<string, string?>(_links, StringComparer.Ordinal);
        string project = Path.GetFullPath(path: Project, basePath: _root);
        foreach (JsonElement item in items.GetProperty("Compile").EnumerateArray())
        {
            string path = item.GetProperty("FullPath").GetString()!;
            string relative = Path.GetRelativePath(relativeTo: _root, path).Replace(oldChar: '\\', newChar: '/');
            string identity = Path.GetRelativePath(relativeTo: Path.GetDirectoryName(project)!, path).Replace(oldChar: '\\', newChar: '/');
            if (!remaining.Remove(key: relative, value: out string? expected) ||
                item.GetProperty("DefiningProjectFullPath").GetString() != project ||
                item.GetProperty("Identity").GetString()!.Replace(oldChar: '\\', newChar: '/') != identity ||
                (item.TryGetProperty("Link", out JsonElement link) ? link.GetString()!.Replace(oldChar: '\\', newChar: '/') : null) != expected)
                throw Drift();
        }
        if (remaining.Count != 0) throw Drift();
        VerifyOriginals();
    }

    private void VerifyOriginals()
    {
        foreach (Original original in _originals) original.Verify();
    }

    private static InvalidDataException Drift() => new("installed-input-drift");

    internal sealed class Original(string root, string file)
    {
        private readonly byte[] _digest = Hash(root, file);

        internal void Verify()
        {
            if (!_digest.AsSpan().SequenceEqual(Hash(root, file))) throw Drift();
        }

        private static byte[] Hash(string root, string file)
        {
            string path = root;
            foreach (string part in file.Split('/'))
            {
                if (part is "" or "." or ".." || part.Contains('\\') || Path.IsPathRooted(part)) throw Drift();
                path = Path.Combine(path, part);
                if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw Drift();
            }
            using var stream = File.OpenRead(path);
            return SHA256.HashData(stream);
        }
    }
}

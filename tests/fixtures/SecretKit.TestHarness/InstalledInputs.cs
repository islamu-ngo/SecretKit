using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Release;

namespace SecretKit.TestFixtures;

public sealed class InstalledInputs
{
    private const string Consumer = "tests/fixtures/SecretKit.PackageConsumer/";
    private const string Preview = "tests/fixtures/SecretKit.InfisicalConsumer/";
    private readonly string _project;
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

    public InstalledInputs(string root, string policy = ReleaseProfile.Complete)
    {
        _root = root;
        if (policy == ReleaseProfile.Preview)
        {
            _project = Preview + "SecretKit.InfisicalConsumer.csproj";
            _links = new(StringComparer.Ordinal)
            {
                [Preview + "Program.cs"] = null,
                [Preview + "FreeReadSmoke.cs"] = null,
                [Preview + "FreePreviewWorkflow.cs"] = null,
                ["tests/fixtures/NativeCaseContract.cs"] = "Native/NativeCaseContract.cs",
                ["tests/fixtures/NativeRunContract.cs"] = "Native/NativeRunContract.cs"
            };
            _originals = [new Original(root, file: _project), .. _links.Keys.Select(file => new Original(root, file))];
            return;
        }
        if (policy != ReleaseProfile.Complete) throw Drift();
        _project = Consumer + "SecretKit.PackageConsumer.csproj";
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
        _originals = [manifest, new Original(root, file: _project), .. _links.Keys.Select(file => new Original(root, file))];
    }

    public static async Task<string> RestoreAndBuildAsync(string root, PackageCandidate candidate,
        ConsumerInstallation installation, CancellationToken token = default)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromMinutes(5));
        var inputs = new InstalledInputs(root, policy: candidate.Policy);
        if (candidate.Policy == ReleaseProfile.Preview)
            installation = installation with { Properties = [.. installation.Properties, "-p:LocalConsumerMode=infisical-free-preview"] };
        await inputs.VerifyAsync(candidate, installation, deadline.Token);
        if (await NativeConsumerLauncher.ProcessAsync(root, ["restore", inputs._project, "--configfile", installation.Configuration,
            "-p:Configuration=Release", .. installation.Properties], null, deadline.Token) != 0) throw Drift();
        string assets = Path.Combine(installation.Intermediate, "project.assets.json");
        candidate.VerifyRestored(assetsPath: assets, packagesPath: installation.Packages);
        // Restore imports can change evaluation. Recheck against the same pre-restore originals.
        await inputs.VerifyAsync(candidate, installation, deadline.Token);
        if (await NativeConsumerLauncher.ProcessAsync(root, ["build", inputs._project, "-c", "Release", "--no-restore",
            "-p:UseSharedCompilation=false", .. installation.Properties], null, deadline.Token) != 0) throw Drift();
        inputs.VerifyOriginals();
        candidate.VerifyRestored(assetsPath: assets, packagesPath: installation.Packages);
        string executable = Path.Combine(installation.Binary, "Release", "net10.0", Path.GetFileNameWithoutExtension(inputs._project) + ".dll");
        candidate.VerifyLoadedAssemblies(executable, candidate.SelectedIds);
        return executable;
    }

    public async Task VerifyAsync(PackageCandidate candidate, ConsumerInstallation installation, CancellationToken token = default)
    {
        using var output = new MemoryStream();
        if (await NativeConsumerLauncher.ProcessAsync(_root, ["msbuild", _project, "-nologo", "-p:Configuration=Release",
            "-getProperty:NETCoreSdkVersion,TargetFramework,AssemblyName", "-getItem:Compile,ProjectReference,PackageReference,FrameworkReference",
            .. installation.Properties], null, token, output) != 0) throw Drift();
        using JsonDocument document = JsonDocument.Parse(output.ToArray());
        var properties = document.RootElement.GetProperty("Properties");
        if (properties.GetProperty("NETCoreSdkVersion").GetString() != "10.0.404" ||
            properties.GetProperty("TargetFramework").GetString() != "net10.0" ||
            properties.GetProperty("AssemblyName").GetString() != Path.GetFileNameWithoutExtension(_project)) throw Drift();
        JsonElement items = document.RootElement.GetProperty("Items");
        if (items.GetProperty("ProjectReference").GetArrayLength() != 0 ||
            items.GetProperty("FrameworkReference").EnumerateArray().Any(item =>
                item.GetProperty("Identity").GetString() != "Microsoft.NETCore.App")) throw Drift();
        var packages = candidate.SelectedIds.ToDictionary(keySelector: id => id, elementSelector: _ => $"[{candidate.Version}]", StringComparer.Ordinal);
        if (candidate.Policy == ReleaseProfile.Preview)
        {
            packages.Remove("SecretKit.Extensions.Hosting");
            packages.Add(key: "Microsoft.Extensions.DependencyInjection", value: "[10.0.13]");
        }
        else
        {
            packages.Add(key: "Microsoft.IdentityModel.JsonWebTokens", value: "8.23.0");
            packages.Add(key: "Microsoft.Bcl.Cryptography", value: "10.0.16");
        }
        foreach (JsonElement reference in items.GetProperty("PackageReference").EnumerateArray())
        {
            string id = reference.GetProperty("Identity").GetString()!;
            if (!packages.Remove(key: id, value: out string? version) || reference.GetProperty("Version").GetString() != version)
                throw Drift();
        }
        if (packages.Count != 0) throw Drift();

        var remaining = new Dictionary<string, string?>(_links, StringComparer.Ordinal);
        string project = Path.GetFullPath(path: _project, basePath: _root);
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

    public sealed class Original(string root, string file)
    {
        private readonly byte[] _digest = Hash(root, file);

        public void Verify()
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

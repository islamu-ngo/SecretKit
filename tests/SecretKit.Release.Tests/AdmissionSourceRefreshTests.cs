using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Release;

namespace SecretKit.Release.Tests;

public sealed class AdmissionSourceRefreshTests
{
    [Test]
    public async Task AzureRefreshBindsOnlyReviewedGeneratorInputsAndLock()
    {
        using var fixture = new Sources("AzureKeyVault");
        var paths = new[] { "eng/ArmContracts/Bindings.txt", "eng/ArmContracts/ArmContractReader.cs",
            "eng/ArmContracts/Generate.cs", "eng/ArmContracts/LockedPackage.fsx", "eng/ArmContracts/ArmContracts.targets",
            "src/SecretKit.AzureKeyVault.Management/packages.lock.json" };
        Directory.CreateDirectory(Path.Combine(fixture.Root, "eng/ArmContracts"));
        foreach (string path in paths.Append("eng/ArmContracts/Unowned.cs"))
            File.WriteAllText(path: Path.Combine(fixture.Root, path), contents: path);
        JsonObject original = JsonNode.Parse(File.ReadAllBytes(fixture.Inventory))!.AsObject();
        original.Remove("sources");
        for (int pass = 0; pass < 2; pass++)
        {
            if (pass == 1)
                foreach (string path in paths) File.AppendAllText(path: Path.Combine(fixture.Root, path), contents: "changed");
            await Assert.That(await Program.Main(["admission-refresh-sources", fixture.Root, fixture.Inventory])).IsEqualTo(0);
            var refreshed = Manifest.Parse<AdmissionInventory>(File.ReadAllBytes(fixture.Inventory));
            foreach (string path in paths)
            {
                await Assert.That(refreshed.Sources.SingleOrDefault(s => s.File == path)?.Sha256)
                    .IsEqualTo(Manifest.Hash(File.ReadAllBytes(Path.Combine(fixture.Root, path))));
                await Assert.That(() => Admission.Validate(refreshed with
                {
                    Sources = refreshed.Sources.Where(s => s.File != path).ToArray()
                }, refreshed.Operations.Select(o => o.Member).ToArray())).Throws<ReleaseException>();
            }
            await Assert.That(refreshed.Sources.Any(s => s.File.EndsWith("Unowned.cs", StringComparison.Ordinal))).IsFalse();
            JsonObject current = JsonNode.Parse(File.ReadAllBytes(fixture.Inventory))!.AsObject();
            current.Remove("sources");
            await Assert.That(JsonNode.DeepEquals(node1: original, node2: current)).IsTrue();
        }
        byte[] before = File.ReadAllBytes(fixture.Inventory);
        string bindings = Path.Combine(fixture.Root, paths[0]);
        File.Delete(bindings);
        await Assert.That(await Program.Main(["admission-refresh-sources", fixture.Root, fixture.Inventory])).IsEqualTo(1);
        File.CreateSymbolicLink(path: bindings, pathToTarget: Path.Combine(fixture.Root, paths[1]));
        await Assert.That(await Program.Main(["admission-refresh-sources", fixture.Root, fixture.Inventory])).IsEqualTo(1);
        await Assert.That(File.ReadAllBytes(fixture.Inventory).SequenceEqual(before)).IsTrue();
    }

    [Test]
    public async Task RefreshDiscoversChangedAndAddedSourcesWithoutChangingContractRows()
    {
        using var fixture = new Sources();
        JsonObject before = JsonNode.Parse(File.ReadAllBytes(fixture.Inventory))!.AsObject();
        fixture.WriteSource(path: "Secrets/Added.cs", content: "added");
        fixture.WriteSource(path: "Client.cs", content: "changed");

        int exit = await Program.Main(["admission-refresh-sources", fixture.Root, fixture.Inventory]);

        await Assert.That(exit).IsEqualTo(0);
        AdmissionInventory inventory = Manifest.Parse<AdmissionInventory>(File.ReadAllBytes(fixture.Inventory));
        AdmissionSourceCoverage.Verify(fixture.Root, fixture.SourceRoots, inventory.Sources, Admission.InfisicalContractInputs);
        JsonObject after = JsonNode.Parse(File.ReadAllBytes(fixture.Inventory))!.AsObject();
        before.Remove("sources");
        after.Remove("sources");
        await Assert.That(JsonNode.DeepEquals(node1: before, node2: after)).IsTrue();
    }

    [Test]
    public async Task RefreshIncludesSharedSourceBytesWithoutChangingContractRows()
    {
        using var fixture = new Sources();
        string shared = Path.Combine(fixture.Root, "src", "Shared", "Http", "Policy.cs");
        Directory.CreateDirectory(Path.GetDirectoryName(shared)!);
        File.WriteAllText(path: shared, contents: "shared-policy-original");
        JsonObject before = JsonNode.Parse(File.ReadAllBytes(fixture.Inventory))!.AsObject();

        int exit = await Program.Main(["admission-refresh-sources", fixture.Root, fixture.Inventory]);

        await Assert.That(exit).IsEqualTo(0);
        AdmissionInventory inventory = Manifest.Parse<AdmissionInventory>(File.ReadAllBytes(fixture.Inventory));
        AdmissionSourceCoverage.Verify(fixture.Root,
            [.. fixture.SourceRoots, Path.Combine(fixture.Root, "src", "Shared")], inventory.Sources, Admission.InfisicalContractInputs);
        JsonObject after = JsonNode.Parse(File.ReadAllBytes(fixture.Inventory))!.AsObject();
        before.Remove("sources");
        after.Remove("sources");
        await Assert.That(JsonNode.DeepEquals(node1: before, node2: after)).IsTrue();

        File.WriteAllText(path: shared, contents: "shared-policy-changed");
        await Assert.That(await Program.Main(["admission-refresh-sources", fixture.Root, fixture.Inventory])).IsEqualTo(0);
        AdmissionInventory refreshed = Manifest.Parse<AdmissionInventory>(File.ReadAllBytes(fixture.Inventory));
        AdmissionSourceCoverage.Verify(fixture.Root,
            [.. fixture.SourceRoots, Path.Combine(fixture.Root, "src", "Shared")], refreshed.Sources, Admission.InfisicalContractInputs);
    }

    [Test]
    public async Task UnchangedRefreshPreservesExactInventoryBytes()
    {
        using var fixture = new Sources();
        byte[] before = File.ReadAllBytes(fixture.Inventory);

        int exit = await Program.Main(["admission-refresh-sources", fixture.Root, fixture.Inventory]);

        await Assert.That(exit).IsEqualTo(0);
        await Assert.That(File.ReadAllBytes(fixture.Inventory).SequenceEqual(before)).IsTrue();
    }

    [Test]
    [Arguments("foreign")]
    [Arguments("foreign-generator")]
    [Arguments("missing")]
    [Arguments("link")]
    [Arguments("directory-link")]
    [Arguments("shared-link")]
    [Arguments("member-drift")]
    [Arguments("empty-cases")]
    [Arguments("duplicate-operation")]
    public async Task InvalidSourcesOrContractsRejectWithoutWriting(string fault)
    {
        using var fixture = new Sources();
        JsonObject inventory = JsonNode.Parse(File.ReadAllBytes(fixture.Inventory))!.AsObject();
        switch (fault)
        {
            case "foreign":
                inventory["sources"]![0]!["file"] = "src/SecretKit.Core/Client.cs";
                break;
            case "foreign-generator":
                inventory["sources"]![0]!["file"] = "eng/ArmContracts/Generate.cs";
                break;
            case "missing":
                inventory["sources"]![0]!["file"] = "src/SecretKit.Infisical/Missing.cs";
                break;
            case "link":
                File.CreateSymbolicLink(path: Path.Combine(fixture.SourceRoots[0], "Link.cs"),
                    pathToTarget: Path.Combine(fixture.SourceRoots[0], "Client.cs"));
                break;
            case "directory-link":
                Directory.CreateSymbolicLink(path: Path.Combine(fixture.SourceRoots[0], "Linked"), pathToTarget: fixture.SourceRoots[1]);
                break;
            case "shared-link":
                Directory.CreateSymbolicLink(path: Path.Combine(fixture.Root, "src", "Shared"), pathToTarget: fixture.SourceRoots[0]);
                break;
            case "member-drift":
                inventory["operations"]![0]!["member"] = "SecretKit.Infisical.Client.NewRemoteAsync()";
                break;
            case "empty-cases":
                inventory["operations"]![0]!["requiredCases"] = new JsonArray();
                break;
            case "duplicate-operation":
                inventory["operations"]!.AsArray().Add(inventory["operations"]![0]!.DeepClone());
                break;
        }
        File.WriteAllText(path: fixture.Inventory, contents: inventory.ToJsonString(Manifest.JsonOptions));
        byte[] before = File.ReadAllBytes(fixture.Inventory);

        int exit = await Program.Main(["admission-refresh-sources", fixture.Root, fixture.Inventory]);

        await Assert.That(exit).IsEqualTo(1);
        await Assert.That(File.ReadAllBytes(fixture.Inventory).SequenceEqual(before)).IsTrue();
    }

    [Test]
    public async Task OnlyExplicitRetirementsRefreshToCurrentSourcesWithUnchangedPolicy()
    {
        using var fixture = new Sources();
        static byte[] WithPolicyFormatting(string inventory) => System.Text.Encoding.UTF8.GetBytes(
            inventory.Replace(oldValue: "\"complete-live\"", newValue: "\"complete\\u002dlive\"", StringComparison.Ordinal) + "\n");
        byte[] expected = WithPolicyFormatting(File.ReadAllText(fixture.Inventory));
        string[] retired = ["src/SecretKit.Infisical/Removed/Api.cs", "src/Shared/Old.cs",
            "eng/openapi/templates/Previous.liquid", "eng/openapi/PreviousDerivation.cs"];
        AdmissionInventory current = Manifest.Parse<AdmissionInventory>(expected);
        // A replacement fixed input is on disk but has never been inventoried.
        var previous = current.Sources.Where(s =>
            s.File is not ("eng/openapi/templates/WireShape.liquid" or "eng/openapi/DeriveWire.cs"));
        fixture.SetSources([.. previous, .. retired.Select(p => new FileDigest(File: p, Sha256: Manifest.Hash([1])))]);
        byte[] before = WithPolicyFormatting(File.ReadAllText(fixture.Inventory));
        File.WriteAllBytes(fixture.Inventory, before);
        string[] command = ["admission-refresh-sources", fixture.Root, fixture.Inventory];

        await Assert.That(await Program.Main(command)).IsEqualTo(1);
        await Assert.That(await Program.Main([.. command, "--retire", retired[0], retired[2]])).IsEqualTo(1);
        await Assert.That(File.ReadAllBytes(fixture.Inventory).SequenceEqual(before)).IsTrue();
        await Assert.That(await Program.Main([.. command, "--retire", .. retired])).IsEqualTo(0);
        await Assert.That(File.ReadAllBytes(fixture.Inventory).SequenceEqual(expected)).IsTrue();
    }

    [Test]
    [Arguments("unknown")]
    [Arguments("duplicate")]
    [Arguments("required")]
    [Arguments("missing-replacement")]
    [Arguments("present")]
    [Arguments("foreign")]
    [Arguments("foreign-template")]
    [Arguments("nested-template")]
    [Arguments("traversal")]
    [Arguments("dangling-leaf")]
    [Arguments("linked-ancestor")]
    [Arguments("malformed-digest")]
    [Arguments("duplicate-inventory")]
    [Arguments("foreign-generator")]
    [Arguments("nested-generator")]
    [Arguments("generator-configuration")]
    [Arguments("required-generator")]
    [Arguments("present-generator")]
    [Arguments("linked-generator")]
    public async Task InvalidRetirementRejectsWithoutWriting(string fault)
    {
        using var fixture = new Sources();
        var rows = Manifest.Parse<AdmissionInventory>(File.ReadAllBytes(fixture.Inventory)).Sources.ToList();
        string required = fault == "required-generator" ? "eng/openapi/DeriveWire.cs" :
            "eng/openapi/templates/WireShape.liquid";
        string path = fault switch
        {
            "required" or "required-generator" => required,
            "present" => "src/SecretKit.Infisical/Client.cs",
            "foreign" => "src/SecretKit.AzureKeyVault/Old.cs",
            "foreign-template" => "eng/unowned/Old.liquid",
            "nested-template" => "eng/openapi/templates/sub/Old.liquid",
            "foreign-generator" => "eng/ArmContracts/Old.cs",
            "nested-generator" => "eng/openapi/sub/Old.cs",
            "generator-configuration" => "eng/openapi/Old.json",
            "present-generator" or "linked-generator" => "eng/openapi/Old.cs",
            "traversal" => "src/Shared/../SecretKit.Core/Old.cs",
            "linked-ancestor" or "dangling-leaf" => "eng/openapi/templates/Old.liquid",
            _ => "src/SecretKit.Infisical/Old.cs"
        };
        if (fault is not ("unknown" or "present" or "required" or "required-generator"))
            rows.Add(new(File: path, Sha256: fault == "malformed-digest" ? "invalid" : Manifest.Hash([1])));
        if (fault == "duplicate-inventory") rows.Add(rows[^1]);
        if (fault is "required" or "required-generator" or "missing-replacement")
            File.Delete(Path.Combine(fixture.Root, required));
        if (fault == "missing-replacement") rows.RemoveAll(s => s.File == required);
        if (fault is "dangling-leaf" or "linked-generator")
            File.CreateSymbolicLink(path: Path.Combine(fixture.Root, path), pathToTarget: Path.Combine(fixture.Root, "absent"));
        if (fault == "present-generator") File.WriteAllText(path: Path.Combine(fixture.Root, path), contents: "existing");
        if (fault == "linked-ancestor")
        {
            string templates = Path.Combine(fixture.Root, "eng/openapi/templates");
            Directory.Move(sourceDirName: templates, destDirName: templates + "-target");
            Directory.CreateSymbolicLink(path: templates, pathToTarget: templates + "-target");
        }
        fixture.SetSources([.. rows]);
        byte[] before = File.ReadAllBytes(fixture.Inventory);
        string[] selection = fault == "duplicate" ? [path, path] : [path];

        int exit = await Program.Main(["admission-refresh-sources", fixture.Root, fixture.Inventory, "--retire", .. selection]);

        await Assert.That(exit).IsEqualTo(1);
        await Assert.That(File.ReadAllBytes(fixture.Inventory).SequenceEqual(before)).IsTrue();
    }

    private sealed class Sources : IDisposable
    {
        internal string Root { get; } = Path.Combine(Path.GetTempPath(), "secretkit-admission-" + Guid.NewGuid().ToString("N"));
        private readonly string _provider;
        private string FileName => _provider == "AzureKeyVault" ? "azure-key-vault.json" : "infisical.json";
        internal string Inventory => Path.Combine(Root, "docs/internal/releases/admission", FileName);
        internal string[] SourceRoots => [Path.Combine(Root, "src/SecretKit." + _provider),
            Path.Combine(Root, "src/SecretKit." + _provider + ".Management")];

        internal Sources(string provider = "Infisical")
        {
            _provider = provider;
            foreach (string source in SourceRoots) Directory.CreateDirectory(source);
            Directory.CreateDirectory(Path.GetDirectoryName(Inventory)!);
            WriteSource(path: "Client.cs", content: "original");
            File.WriteAllText(path: Path.Combine(SourceRoots[1], "Client.cs"), contents: "management");
            System.Reflection.Assembly[] assemblies = provider == "AzureKeyVault" ?
                [typeof(SecretKit.AzureKeyVault.AzureKeyVaultClient).Assembly,
                    typeof(SecretKit.AzureKeyVault.Management.VaultAdministration).Assembly] :
                [typeof(SecretKit.Infisical.InfisicalConnection).Assembly,
                    typeof(SecretKit.Infisical.Management.ManagementClient).Assembly];
            foreach (System.Reflection.Assembly assembly in assemblies)
            {
                string name = assembly.GetName().Name!;
                string output = Path.Combine(Root, "src", name, "bin", "Release", "net10.0");
                Directory.CreateDirectory(output);
                File.Copy(sourceFileName: assembly.Location, destFileName: Path.Combine(output, name + ".dll"));
            }
            AdmissionInventory original = Manifest.Parse<AdmissionInventory>(File.ReadAllBytes(
                Path.Combine(VerificationTests.Repository.Source, "docs/internal/releases/admission", FileName)));
            string[] fixedFiles = provider == "Infisical" ? Admission.InfisicalContractInputs.Select(p => Path.Combine(Root, p)).ToArray() : [];
            foreach (string path in fixedFiles)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                File.WriteAllText(path, contents: "build input");
            }
            FileDigest[] sources = SourceRoots.Select(directory => Path.Combine(directory, "Client.cs")).Concat(fixedFiles)
                .Select(path => new FileDigest(File: Path.GetRelativePath(relativeTo: Root, path).Replace(oldChar: '\\', newChar: '/'),
                    Sha256: Manifest.Hash(File.ReadAllBytes(path)))).OrderBy(item => item.File, StringComparer.Ordinal).ToArray();
            File.WriteAllBytes(Inventory, JsonSerializer.SerializeToUtf8Bytes(original with { Sources = sources }, Manifest.JsonOptions));
        }

        internal void WriteSource(string path, string content)
        {
            string destination = Path.Combine(SourceRoots[0], path);
            Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
            File.WriteAllText(path: destination, contents: content);
        }

        internal void SetSources(FileDigest[] sources)
        {
            var inventory = Manifest.Parse<AdmissionInventory>(File.ReadAllBytes(Inventory));
            File.WriteAllBytes(Inventory, JsonSerializer.SerializeToUtf8Bytes(inventory with { Sources = sources }, Manifest.JsonOptions));
        }

        public void Dispose() => Directory.Delete(Root, recursive: true);
    }
}

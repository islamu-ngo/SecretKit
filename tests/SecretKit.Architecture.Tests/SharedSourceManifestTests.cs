using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Xml.Linq;

namespace SecretKit.Architecture.Tests;

[NotInParallel]
public sealed class SharedSourceManifestTests
{
    private static readonly string Root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
    private const string Manifest = "src/Shared/Shared.props";
    private const string Telemetry = "SecretKitTelemetry FatalException";
    private const string Azure = "TransferLimits BoundedResponseStream SecretKitSocketsHandlerFactory OperationBudget OperationTiming HttpStatusClassifier";
    private const string Management = Azure + " OriginPolicy HttpTransportBinding BoundedJson StreamingJson StreamingJsonValidator BoundedRequestBuffer BearerHeader HttpFailureResponse";
    private const string Wire = "WireJson WireUuidConverters";
    private const string Retry = "HttpAttemptLimit HttpOperationMetadata";
    private const string AzureManagement = Telemetry + " TransferLimits OriginPolicy HttpStatusClassifier AzureFailureClassification";

    [Test]
    [Arguments("omit", "membership")]
    [Arguments("extra-importer", "membership")]
    [Arguments("peer", "owner")]
    [Arguments("peer", "path")]
    [Arguments("substitute", "sha256")]
    public async Task AzureClassifierRequiresAnExactSharedSource(string change, string expectedDifference)
    {
        const string file = "AzureFailureClassification.cs";
        const string shared = "Shared/SecretKit.Azure.Internal/" + file;
        bool extra = change == "extra-importer";
        var directory = Directory.CreateTempSubdirectory("secretkit-azure-input-");
        try
        {
            var items = new XElement("ItemGroup");
            if (!extra) items.Add(new XElement("Compile", new XAttribute("Remove", "../" + shared)));
            if (change != "omit")
            {
                string source = Path.Combine(Root, "src", shared);
                if (!extra)
                {
                    var peer = directory.CreateSubdirectory("SecretKit.AzureKeyVault/Internal");
                    string copy = Path.Combine(peer.FullName, file);
                    if (change == "peer") File.Copy(sourceFileName: source, destFileName: copy);
                    else File.WriteAllText(path: copy, contents: "// different physical bytes");
                    source = copy;
                }
                items.Add(new XElement("Compile", new XAttribute("Include", source),
                    new XAttribute("Link", "Internal/" + file)));
            }
            string overlay = Path.Combine(directory.FullName, "drift.targets");
            new XDocument(new XElement("Project", items)).Save(overlay);
            string[] differences = extra
                ? await Differences(package: "SecretKit.Extensions.Hosting.Infisical", names: Telemetry, overlay)
                : await Differences(package: "SecretKit.AzureKeyVault.Management", names: AzureManagement, overlay);
            await Assert.That(differences.Contains(expectedDifference)).IsTrue();
        }
        finally { directory.Delete(recursive: true); }
    }

    [Test]
    [Arguments("SecretKit.Core", "")]
    [Arguments("SecretKit.Core.Tests", Telemetry + " " + Management + " " + Retry + " AsyncOperationDrain")]
    [Arguments("SecretKit.Extensions.Hosting.AzureKeyVault", "")]
    [Arguments("SecretKit.Extensions.Hosting.Infisical", Telemetry)]
    [Arguments("SecretKit.Extensions.Configuration", Telemetry + " TransferLimits")]
    [Arguments("SecretKit.Extensions.Hosting", "FatalException " + Retry)]
    [Arguments("SecretKit.AzureKeyVault.Management", AzureManagement)]
    [Arguments("SecretKit.AzureKeyVault", Telemetry + " " + Azure + " AzureFailureClassification")]
    [Arguments("SecretKit.Infisical.Management", Telemetry + " " + Management + " " + Wire)]
    [Arguments("SecretKit.Infisical", Telemetry + " " + Management + " " + Wire + " " + Retry + " AsyncOperationDrain")]
    public async Task EvaluatedCompileLinksUseOnlyAdmittedSources(string package, string names)
    {
        string[] differences = await Differences(package, names);
        await Assert.That(string.Join("; ", differences)).IsEqualTo("");
    }

    [Test]
    [Arguments("omit", "membership")]
    [Arguments("duplicate", "membership")]
    [Arguments("relink", "link")]
    [Arguments("substitute", "sha256")]
    public async Task EvaluatedDriftIsRejected(string change, string expectedDifference)
    {
        // Change evaluation through a temporary late import, never the canonical checkout.
        var directory = Directory.CreateTempSubdirectory("secretkit-shared-input-");
        try
        {
            const string original = "../Shared/SecretKit.Telemetry.Internal/SecretKitTelemetry.cs";
            string copy = Path.Combine(directory.FullName, Path.GetFileName(original));
            string overlay = Path.Combine(directory.FullName, "drift.targets");
            var items = new XElement("ItemGroup");
            if (change is "omit" or "substitute") items.Add(new XElement("Compile", new XAttribute("Remove", original)));
            if (change == "duplicate") items.Add(new XElement("Compile", new XAttribute("Include", original)));
            if (change == "relink") items.Add(new XElement("Compile", new XAttribute("Update", original),
                new XAttribute("Link", "Wrong.cs")));
            if (change == "substitute")
            {
                File.WriteAllText(path: copy, contents: "// different physical bytes");
                items.Add(new XElement("Compile", new XAttribute("Include", copy),
                    new XAttribute("Link", "Internal/SecretKitTelemetry.cs")));
            }
            new XDocument(new XElement("Project", items)).Save(overlay);
            var differences = await Differences(package: "SecretKit.Extensions.Hosting.Infisical", names: Telemetry, overlay);
            await Assert.That(differences.Contains(expectedDifference)).IsTrue();
        }
        finally { directory.Delete(recursive: true); }
    }

    private static async Task<string[]> Differences(string package, string names, string? overlay = null)
    {
        // Admission binds source hashes independently of MSBuild evaluation and the new manifest.
        using var admission = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(Root, "docs/internal/releases/admission/infisical.json")));
        var canonical = admission.RootElement.GetProperty("sources").EnumerateArray()
            .Select(s => (Path: s.GetProperty("file").GetString()!, Hash: s.GetProperty("sha256").GetString()!))
            .Where(s => s.Path.StartsWith("src/Shared/", StringComparison.Ordinal) && s.Path.EndsWith(".cs", StringComparison.Ordinal))
            .ToDictionary(s => Path.GetFileNameWithoutExtension(s.Path), StringComparer.Ordinal);
        bool fixture = package == "SecretKit.Core.Tests";
        string project = $"{(fixture ? "tests" : "src")}/{package}/{package}.csproj";
        string owner = fixture ? project : Manifest;
        string folder = fixture ? "Shared" : "Internal";
        using var evaluation = await ProjectEvaluation.Items(project, item: "Compile", overlay);
        var actual = evaluation.RootElement.GetProperty("Items").GetProperty("Compile").EnumerateArray()
            .Where(item => Relative(item, "FullPath").StartsWith("src/Shared/", StringComparison.Ordinal) ||
                Relative(item, "DefiningProjectFullPath") == Manifest ||
                (item.TryGetProperty("Link", out var link) && canonical.ContainsKey(Path.GetFileNameWithoutExtension(link.GetString()!))))
            .ToArray();
        string[] expected = names.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var differences = new List<string>();
        if (!actual.Select(i => i.GetProperty("Filename").GetString()).Order(StringComparer.Ordinal)
            .SequenceEqual(expected.Order(StringComparer.Ordinal))) differences.Add("membership");
        foreach (var item in actual)
        {
            string name = item.GetProperty("Filename").GetString()!;
            if (!canonical.TryGetValue(name, out var source)) { differences.Add("unadmitted"); continue; }
            if (Relative(item, "DefiningProjectFullPath") != owner) differences.Add("owner");
            if (Relative(item, "FullPath") != source.Path) differences.Add("path");
            if (!item.TryGetProperty("Link", out var link) || link.GetString()!.Replace(oldChar: '\\', newChar: '/') != $"{folder}/{name}.cs")
                differences.Add("link");
            using var input = File.OpenRead(item.GetProperty("FullPath").GetString()!);
            if (Convert.ToHexStringLower(SHA256.HashData(input)) != source.Hash) differences.Add("sha256");
        }
        return differences.ToArray();
    }

    private static string Relative(JsonElement item, string key) =>
        Path.GetRelativePath(Root, item.GetProperty(key).GetString()!).Replace(oldChar: '\\', newChar: '/');

}

internal static class ProjectEvaluation
{
    internal static async Task<JsonDocument> Items(string project, string item, string? overlay = null, string? properties = null)
    {
        var start = new ProcessStartInfo("dotnet")
        {
            WorkingDirectory = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory),
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            ArgumentList = { "msbuild", project, "-nologo", "-p:Configuration=Release", "-getItem:" + item }
        };
        if (overlay is not null) start.ArgumentList.Add("-p:CustomAfterMicrosoftCommonTargets=" + overlay);
        if (properties is not null) start.ArgumentList.Add("-getProperty:" + properties);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("MSBuild did not start.");
        var output = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        if (process.ExitCode != 0) throw new InvalidOperationException(await errors + await output);
        return JsonDocument.Parse(await output);
    }
}

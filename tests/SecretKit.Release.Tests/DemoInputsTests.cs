using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace SecretKit.Release.Tests;

public sealed class DemoInputsTests
{
    [Test]
    public async Task TimestampOnlyRepackStillInvalidatesSelectedOriginalAndDemoLocks()
    {
        using var fixture = new DemoFixture();
        await Assert.That(await fixture.CheckAsync()).IsEqualTo(0);
        string path = Path.Combine(fixture.Bundle, $"originals/SecretKit.Core.{TestBundle.Version}.nupkg");
        ArchiveContent original = PackageArchive.Read(File.ReadAllBytes(path));
        byte[] repacked = ArchiveTests.ZipAt(new DateTimeOffset(year: 2025, month: 1, day: 1, hour: 0, minute: 0, second: 0, TimeSpan.Zero),
            original.Files.Select(f => (f.Key, System.Text.Encoding.UTF8.GetString(f.Value))).ToArray());
        await Assert.That(PackageArchive.Read(repacked).Files.All(f =>
            original.Files[f.Key].SequenceEqual(f.Value))).IsTrue();
        await Assert.That(Manifest.Hash(repacked) == Manifest.Hash(File.ReadAllBytes(path))).IsFalse();
        File.WriteAllBytes(path, repacked);
        await Assert.That(await fixture.CheckAsync()).IsEqualTo(1);
        await Assert.That(fixture.SourceLocksUnchanged()).IsTrue();
    }

    [Test]
    public async Task ExactTemporaryBundleChecksWithoutPublicationAuthority()
    {
        using var fixture = new DemoFixture();
        await Assert.That(await fixture.CheckAsync()).IsEqualTo(0);
        await Assert.That(fixture.SourceLocksUnchanged()).IsTrue();
    }

    [Test]
    [Arguments("missing-app")]
    [Arguments("extra-app")]
    [Arguments("duplicate-app")]
    [Arguments("missing-lock")]
    [Arguments("missing-qualification")]
    [Arguments("extra-root")]
    [Arguments("duplicate-field")]
    [Arguments("missing-input")]
    [Arguments("duplicate-input")]
    [Arguments("input-traversal")]
    [Arguments("traversal")]
    [Arguments("lock-link")]
    [Arguments("directory-link")]
    [Arguments("qualification")]
    [Arguments("source")]
    [Arguments("commit")]
    [Arguments("version")]
    [Arguments("archive")]
    [Arguments("source-lock")]
    [Arguments("staged-lock")]
    [Arguments("external-hash")]
    [Arguments("dependency")]
    [Arguments("framework")]
    [Arguments("range")]
    [Arguments("input")]
    [Arguments("extra-input")]
    [Arguments("run")]
    [Arguments("attempt")]
    [Arguments("sdk")]
    [Arguments("unknown")]
    public async Task SubstitutionCannotBeAdmitted(string fault)
    {
        using var fixture = new DemoFixture();
        string app = fault == "external-hash" ? "worker" : "console";
        string staged = Path.Combine(fixture.Bundle, "locks", app, "packages.lock.json");
        switch (fault)
        {
            case "missing-lock": File.Delete(staged); break;
            case "missing-qualification":
                File.Delete(Path.Combine(fixture.Bundle, "qualification/local-qualification.json"));
                break;
            case "extra-root": File.WriteAllText(path: Path.Combine(fixture.Bundle, "unexpected"), contents: "extra"); break;
            case "duplicate-field":
                string path = Path.Combine(fixture.Bundle, "demo-inputs.json");
                File.WriteAllText(path, contents: File.ReadAllText(path).Replace(oldValue: "\"schemaVersion\": 1",
                    newValue: "\"schemaVersion\": 1, \"schemaVersion\": 1", StringComparison.Ordinal));
                break;
            case "qualification":
                File.AppendAllText(path: Path.Combine(fixture.Bundle, "qualification/local-qualification.json"), contents: " ");
                break;
            case "source": File.AppendAllText(path: Path.Combine(fixture.Local.Source, "input.cs"), contents: "changed"); break;
            case "archive":
                File.AppendAllText(path: Path.Combine(fixture.Bundle, $"originals/SecretKit.Core.{TestBundle.Version}.nupkg"), contents: " ");
                break;
            case "source-lock":
                File.AppendAllText(path: Path.Combine(fixture.Local.Source, "tests/PackageQualification/Infisical.ConsoleDemo/packages.lock.json"), contents: " ");
                break;
            case "input":
                File.AppendAllText(path: Path.Combine(fixture.Local.Source, "tests/PackageQualification/Infisical.ConsoleDemo/Program.cs"), contents: "changed");
                break;
            case "extra-input": File.WriteAllText(path: Path.Combine(fixture.Bundle, "locks/console/extra"), contents: "extra"); break;
            case "lock-link":
                File.Move(sourceFileName: staged, destFileName: Path.Combine(fixture.Local.Root, "original-lock"));
                File.CreateSymbolicLink(path: staged, pathToTarget: Path.Combine(fixture.Local.Root, "original-lock"));
                break;
            case "directory-link":
                Directory.Move(Path.GetDirectoryName(staged)!, Path.Combine(fixture.Local.Root, "original-directory"));
                Directory.CreateSymbolicLink(Path.GetDirectoryName(staged)!, Path.Combine(fixture.Local.Root, "original-directory"));
                break;
            case "staged-lock": File.AppendAllText(path: staged, contents: " "); break;
            case "external-hash":
            case "dependency":
            case "framework":
            case "range":
                JsonObject graph = JsonNode.Parse(File.ReadAllBytes(staged))!.AsObject();
                JsonNode framework = graph["dependencies"]!["net10.0"]!;
                if (fault == "external-hash") framework["Microsoft.Extensions.Hosting"]!["contentHash"] = Convert.ToBase64String(new byte[64]);
                if (fault == "dependency") framework["SecretKit.Infisical"]!["dependencies"]!["SecretKit.Core"] = "99.0.0";
                if (fault == "range") framework["SecretKit.Core"]!["requested"] = "[0.0.0, )";
                if (fault == "framework") graph["dependencies"]!["net9.0"] = framework.DeepClone();
                File.WriteAllText(path: staged, contents: graph.ToJsonString());
                fixture.ChangeManifest(m => m["apps"]!.AsArray().Single(a => a!["id"]!.GetValue<string>() == app)!
                    ["lockSha256"] = Manifest.Hash(File.ReadAllBytes(staged)));
                break;
            default:
                fixture.ChangeManifest(m =>
                {
                    JsonArray apps = m["apps"]!.AsArray();
                    switch (fault)
                    {
                        case "missing-app": apps.RemoveAt(0); break;
                        case "extra-app":
                            JsonNode other = apps[0]!.DeepClone();
                            other["id"] = "other";
                            apps.Add(other);
                            break;
                        case "duplicate-app": apps.Add(apps[0]!.DeepClone()); break;
                        case "missing-input": apps[0]!["inputs"]!.AsArray().RemoveAt(0); break;
                        case "duplicate-input":
                            apps[0]!["inputs"]!.AsArray().Add(apps[0]!["inputs"]![0]!.DeepClone());
                            break;
                        case "input-traversal": apps[0]!["inputs"]![0]!["file"] = "../Program.cs"; break;
                        case "traversal": apps[0]!["id"] = "../console"; break;
                        case "commit": m["sourceCommit"] = new string('b', 40); break;
                        case "version": m["version"] = "0.2.0"; break;
                        case "run": m["workflowRunId"] = 99; break;
                        case "attempt": m["workflowRunAttempt"] = 99; break;
                        case "sdk": m["sdk"] = "10.0.999"; break;
                        case "unknown": m["approval"] = "not-authority"; break;
                        default: throw new InvalidOperationException();
                    }
                });
                break;
        }
        await Assert.That(await fixture.CheckAsync()).IsEqualTo(1);
    }

    [Test]
    public async Task PreparationRejectsMixedBaselineWithoutRegeneratingSourceLocks()
    {
        using var fixture = new DemoFixture();
        string path = Path.Combine(fixture.Local.Source, "tests/PackageQualification/Infisical.ConsoleDemo/packages.lock.json");
        JsonNode mixed = JsonNode.Parse(File.ReadAllBytes(path))!;
        mixed["dependencies"]!["net10.0"]!["SecretKit.Core"]!["resolved"] = "0.2.0";
        mixed["dependencies"]!["net10.0"]!["SecretKit.Core"]!["requested"] = "[0.2.0, 0.2.0]";
        File.WriteAllText(path, contents: mixed.ToJsonString());
        string qualification = Path.Combine(fixture.Local.Root, "changed-record");
        LocalQualification.Prepare(fixture.Local.Source, originals: fixture.Local.Packages, output: qualification);
        byte[] baseline = File.ReadAllBytes(path);
        string output = Path.Combine(fixture.Local.Root, "new-bundle");
        await Assert.That(await Program.Main(["local-demo-prepare", fixture.Local.Source, fixture.Local.Packages,
            qualification, output, TestBundle.Commit, "12", "1", "10.0.404"])).IsEqualTo(1);
        await Assert.That(Directory.Exists(output)).IsFalse();
        await Assert.That(File.ReadAllBytes(path).SequenceEqual(baseline)).IsTrue();
    }

    internal sealed class DemoFixture : IDisposable
    {
        internal LocalQualificationTests.LocalFixture Local { get; } = new();
        internal string Bundle => Path.Combine(Local.Root, "bundle");
        private readonly Dictionary<string, byte[]> _locks = [];
        internal static readonly string[] Kinds = ["Console", "Worker", "Web"];

        internal DemoFixture()
        {
            string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
            foreach (string kind in Kinds)
            {
                string relative = $"tests/PackageQualification/Infisical.{kind}Demo";
                Directory.CreateDirectory(Path.Combine(Local.Source, relative));
                foreach (string path in Directory.GetFiles(Path.Combine(root, relative)))
                    File.Copy(sourceFileName: path, destFileName: Path.Combine(Local.Source, relative, Path.GetFileName(path)));
                string sourceLock = Path.Combine(Local.Source, relative, "packages.lock.json");
                // Fixture versions are independent of the parent's current local candidate.
                JsonObject graph = JsonNode.Parse(File.ReadAllBytes(sourceLock))!.AsObject();
                foreach (var entry in graph["dependencies"]!["net10.0"]!.AsObject())
                {
                    if (!entry.Key.StartsWith("SecretKit.", StringComparison.Ordinal)) continue;
                    string previous = entry.Value!["resolved"]!.GetValue<string>();
                    graph = JsonNode.Parse(graph.ToJsonString().Replace(oldValue: previous, newValue: TestBundle.Version,
                        StringComparison.Ordinal))!.AsObject();
                }
                File.WriteAllText(path: sourceLock, contents: graph.ToJsonString());
                _locks.Add(kind, File.ReadAllBytes(sourceLock));
            }
            foreach (string relative in new[]
            {
                "tests/PackageQualification/Infisical.Demos/DemoInput.cs", "tests/PackageQualification/Infisical.Demos/DemoInputReader.cs",
                "tests/PackageQualification/Infisical.Demos/DemoOutput.cs", "tests/PackageQualification/Infisical.Demos/DemoTokenSource.cs",
                "tests/PackageQualification/Infisical.Demos/MutationInput.cs", "tests/PackageQualification/Infisical.Demos/WorkerInput.cs",
                "global.json"
            })
            {
                Directory.CreateDirectory(Path.GetDirectoryName(Path.Combine(Local.Source, relative))!);
                File.Copy(sourceFileName: Path.Combine(root, relative), destFileName: Path.Combine(Local.Source, relative));
            }
            LocalQualification.Prepare(Local.Source, originals: Local.Packages, Local.Output);
            Directory.CreateDirectory(Path.Combine(Bundle, "qualification"));
            Directory.CreateDirectory(Path.Combine(Bundle, "originals"));
            File.Copy(sourceFileName: Local.RecordPath, destFileName: Path.Combine(Bundle, "qualification/local-qualification.json"));
            foreach (string path in Directory.GetFiles(Local.Packages))
                File.Copy(sourceFileName: path, destFileName: Path.Combine(Bundle, "originals", Path.GetFileName(path)));
            var apps = new List<object>();
            foreach (string kind in Kinds)
            {
                string id = kind.ToLowerInvariant();
                JsonObject graph = JsonNode.Parse(_locks[kind])!.AsObject();
                foreach (var entry in graph["dependencies"]!["net10.0"]!.AsObject())
                    if (entry.Key.StartsWith("SecretKit.", StringComparison.Ordinal))
                        entry.Value!["contentHash"] = Convert.ToBase64String(SHA512.HashData(
                            File.ReadAllBytes(Path.Combine(Local.Packages, $"{entry.Key}.{TestBundle.Version}.nupkg"))));
                string directory = Path.Combine(Bundle, "locks", id);
                Directory.CreateDirectory(directory);
                byte[] staged = JsonSerializer.SerializeToUtf8Bytes(graph);
                File.WriteAllBytes(Path.Combine(directory, "packages.lock.json"), staged);
                string[] inputs =
                [
                    $"tests/PackageQualification/Infisical.{kind}Demo/Infisical.{kind}Demo.csproj",
                    $"tests/PackageQualification/Infisical.{kind}Demo/Program.cs",
                    $"tests/PackageQualification/Infisical.{kind}Demo/README.md",
                    "tests/PackageQualification/Infisical.Demos/DemoInput.cs", "tests/PackageQualification/Infisical.Demos/DemoInputReader.cs",
                    "tests/PackageQualification/Infisical.Demos/DemoOutput.cs",
                    .. kind == "Worker" ? new[] { "tests/PackageQualification/Infisical.Demos/WorkerInput.cs" } :
                        new[] { "tests/PackageQualification/Infisical.Demos/DemoTokenSource.cs" },
                    .. kind switch
                    {
                        "Console" => new[]
                        {
                            "tests/PackageQualification/Infisical.Demos/MutationInput.cs",
                            "tests/PackageQualification/Infisical.ConsoleDemo/ConsoleDemoApplication.cs",
                            "tests/PackageQualification/Infisical.ConsoleDemo/ConsoleDemoCommand.cs",
                            "tests/PackageQualification/Infisical.ConsoleDemo/ConsoleDemoOutcomes.cs"
                        },
                        "Worker" => new[] { "tests/PackageQualification/Infisical.WorkerDemo/WorkerDemoApplication.cs",
                            "tests/PackageQualification/Infisical.WorkerDemo/SecretWorker.cs" },
                        "Web" => new[] { "tests/PackageQualification/Infisical.WebDemo/WebDemoApplication.cs",
                            "tests/PackageQualification/Infisical.WebDemo/WebDemoRuntime.cs", "tests/PackageQualification/Infisical.WebDemo/WebDemoEndpoints.cs",
                            "tests/PackageQualification/Infisical.WebDemo/WebDemoOptions.cs", "tests/PackageQualification/Infisical.WebDemo/JobClient.cs" },
                        _ => throw new InvalidOperationException()
                    }
                ];
                apps.Add(new
                {
                    id,
                    sourceLockSha256 = Manifest.Hash(_locks[kind]),
                    lockSha256 = Manifest.Hash(staged),
                    inputs = inputs.Select(path => new FileDigest(File: path, Sha256: Manifest.Hash(
                        File.ReadAllBytes(Path.Combine(Local.Source, path))))).ToArray()
                });
            }
            File.WriteAllBytes(Path.Combine(Bundle, "demo-inputs.json"), JsonSerializer.SerializeToUtf8Bytes(new
            {
                schemaVersion = 1,
                purpose = "ci-temporary-verification",
                workflowRunId = 12,
                workflowRunAttempt = 1,
                sourceCommit = TestBundle.Commit,
                sdk = "10.0.404",
                version = TestBundle.Version,
                qualificationSha256 = Manifest.Hash(File.ReadAllBytes(Local.RecordPath)),
                apps
            }, Manifest.JsonOptions));
        }

        internal Task<int> CheckAsync() => Program.Main(["local-demo-check", Local.Source, Bundle,
            TestBundle.Commit, "12", "1", "10.0.404"]);

        internal bool SourceLocksUnchanged() => Kinds.All(kind => _locks[kind].SequenceEqual(
            File.ReadAllBytes(Path.Combine(Local.Source, $"tests/PackageQualification/Infisical.{kind}Demo/packages.lock.json"))));

        internal void ChangeManifest(Action<JsonObject> change)
        {
            string path = Path.Combine(Bundle, "demo-inputs.json");
            JsonObject manifest = JsonNode.Parse(File.ReadAllBytes(path))!.AsObject();
            change(manifest);
            File.WriteAllText(path, contents: manifest.ToJsonString(Manifest.JsonOptions));
        }

        public void Dispose() => Local.Dispose();
    }
}

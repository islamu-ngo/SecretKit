using System.Text;
using SecretKit.Release;

namespace SecretKit.Release.Tests;

public sealed class SourceCoverageTests
{
    [Test]
    public async Task NestedHandwrittenSourceCannotBeOmitted()
    {
        using var fixture = new SourceTree();
        FileDigest top = fixture.Add(relative: "Client.cs", content: "top");
        _ = fixture.Add(relative: "Secrets/Reads.cs", content: "nested");

        await Assert.That(() => fixture.Verify([top])).Throws<ReleaseException>();
    }

    [Test]
    public async Task ChangedNestedSourceBytesCannotReuseAnEarlierDigest()
    {
        using var fixture = new SourceTree();
        FileDigest source = fixture.Add(relative: "Secrets/Reads.cs", content: "original");
        fixture.Verify([source]);
        _ = fixture.Add(relative: "Secrets/Reads.cs", content: "changed");

        await Assert.That(() => fixture.Verify([source])).Throws<InvalidDataException>();
    }

    [Test]
    public void GeneratedDirectoriesDoNotEnterHandwrittenSourceCoverage()
    {
        using var fixture = new SourceTree();
        FileDigest source = fixture.Add(relative: "Secrets/Reads.cs", content: "handwritten");
        _ = fixture.Add(relative: "obj/Release/net10.0/Generated.cs", content: "generated");
        _ = fixture.Add(relative: "bin/Release/net10.0/Generated.cs", content: "generated");
        _ = fixture.Add(relative: "Secrets/obj/Generated.cs", content: "generated");

        fixture.Verify([source]);
    }

    [Test]
    public async Task DuplicateSourceEntriesCannotReplaceCompleteCoverage()
    {
        using var fixture = new SourceTree();
        FileDigest source = fixture.Add(relative: "Client.cs", content: "handwritten");

        await Assert.That(() => fixture.Verify([source, source])).Throws<ReleaseException>();
    }

    private sealed class SourceTree : IDisposable
    {
        private readonly string _root = Path.Combine(Path.GetTempPath(), "secretkit-source-" + Guid.NewGuid().ToString("N"));
        private string SourceRoot => Path.Combine(_root, "src", "Provider");

        internal FileDigest Add(string relative, string content)
        {
            string path = Path.Combine(SourceRoot, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            byte[] bytes = Encoding.UTF8.GetBytes(content);
            File.WriteAllBytes(path, bytes);
            return new(File: Path.GetRelativePath(relativeTo: _root, path).Replace(oldChar: '\\', newChar: '/'), Sha256: Manifest.Hash(bytes));
        }

        internal void Verify(IEnumerable<FileDigest> sources) =>
            AdmissionSourceCoverage.Verify(_root, [SourceRoot], sources);

        public void Dispose() => Directory.Delete(_root, recursive: true);
    }
}

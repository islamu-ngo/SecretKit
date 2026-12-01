using System.Text.Json;

namespace SecretKit.Release;

public static class AdmissionSourceRefresh
{
    public static void Refresh(string source, string inventoryPath, params string[] retiredPaths)
    {
        source = Path.GetFullPath(source);
        inventoryPath = Path.GetFullPath(inventoryPath);
        NoLinks(source);
        NoLinks(inventoryPath);
        byte[] original = Manifest.ReadLocalFile(inventoryPath, 4 * 1024 * 1024);
        AdmissionInventory inventory = Manifest.Parse<AdmissionInventory>(original);
        string file = inventory.Provider switch
        {
            "Infisical" => "infisical.json",
            "AzureKeyVault" => "azure-key-vault.json",
            _ => throw new ReleaseException("admission-provider")
        };
        Guard.Require(inventoryPath == Path.Combine(source, "docs", "internal", "releases", "admission", file),
            "admission-inventory-owner");
        string[] owners = ["SecretKit." + inventory.Provider, "SecretKit." + inventory.Provider + ".Management"];
        string[] members = owners.SelectMany(owner =>
        {
            string assembly = Path.Combine(source, "src", owner, "bin", "Release", "net10.0", owner + ".dll");
            NoLinks(assembly);
            return Admission.PublicRemoteMembers(assembly);
        }).ToArray();
        IReadOnlyList<string> fixedInputs = inventory.Provider == "AzureKeyVault" ? Admission.ArmContractInputs : Admission.InfisicalContractInputs;
        var retired = retiredPaths.ToHashSet(StringComparer.Ordinal);
        Guard.Require(retired.Count == retiredPaths.Length && retired.IsSubsetOf(inventory.Sources.Select(s => s.File)),
            "admission-retirement-selection");
        var originalPaths = new HashSet<string>(StringComparer.Ordinal);
        Guard.Require(inventory.Sources.Length > 0, "admission-sources");
        foreach (FileDigest item in inventory.Sources)
        {
            Guard.Require(originalPaths.Add(item.File) && Manifest.IsHash(item.Sha256), "admission-sources");
            string[] segments = item.File.Split('/');
            bool required = fixedInputs.Contains(item.File, StringComparer.Ordinal);
            bool retiring = retired.Contains(item.File);
            bool ownedSource = segments.Length >= 3 && segments[0] == "src" &&
                (owners.Contains(segments[1]) || segments[1] == "Shared") && item.File.EndsWith(".cs", StringComparison.Ordinal);
            bool ownedTemplate = inventory.Provider == "Infisical" && segments is ["eng", "openapi", "templates", string name] &&
                name.Length > ".liquid".Length && name.EndsWith(".liquid", StringComparison.Ordinal);
            bool ownedGenerator = inventory.Provider == "Infisical" && segments is ["eng", "openapi", string generator] &&
                generator.Length > ".cs".Length && generator.EndsWith(".cs", StringComparison.Ordinal);
            Guard.Require(required || ((ownedSource || (retiring && (ownedTemplate || ownedGenerator))) &&
                !item.File.Contains("..", StringComparison.Ordinal) && segments.All(s => s.Length > 0 && s != "." &&
                    !s.Contains('\\') && !s.Contains(':') && !s.Equals("obj", StringComparison.OrdinalIgnoreCase) &&
                    !s.Equals("bin", StringComparison.OrdinalIgnoreCase))), "admission-source-owner");
            string path = Path.Combine(source, item.File);
            if (retiring)
            {
                Guard.Require(!required && segments.All(s => !s.EndsWith('.') && !s.EndsWith(' ') &&
                    s.All(c => !char.IsControl(c) && c is not ('*' or '?' or '"' or '<' or '>' or '|'))),
                    "admission-retirement-path");
                Guard.Require(!ExistsWithoutLinks(path), "admission-retirement-present");
            }
            else
            {
                NoLinks(path);
                Guard.Require(File.Exists(path), "admission-source-missing");
            }
        }
        var roots = owners.Select(owner => Path.Combine(source, "src", owner)).ToList();
        string shared = Path.Combine(source, "src", "Shared");
        if (Directory.EnumerateFileSystemEntries(Path.Combine(source, "src"), "Shared").Any())
        {
            NoLinks(shared);
            Guard.Require(Directory.Exists(shared), "admission-source-owner");
            roots.Add(shared);
        }
        foreach (string fileName in fixedInputs) NoLinks(Path.Combine(source, fileName));
        FileDigest[] sources = roots.SelectMany(Discover).Concat(fixedInputs.Select(fileName => Path.Combine(source, fileName)))
            .Select(path => new FileDigest(Path.GetRelativePath(source, path).Replace('\\', '/'),
                Manifest.Hash(Manifest.ReadLocalFile(path, 4 * 1024 * 1024))))
            .OrderBy(item => item.File, StringComparer.Ordinal).ToArray();
        Admission.Validate(inventory with { Sources = sources }, members);
        if (inventory.Sources.SequenceEqual(sources)) return;

        // Replace only the array token: even the original policy's whitespace and escapes survive.
        byte[] generated = JsonSerializer.SerializeToUtf8Bytes(new { sources }, Manifest.JsonOptions);
        Range oldArray = SourceArray(original);
        byte[] updated = [.. original.AsSpan(..oldArray.Start), .. generated.AsSpan(SourceArray(generated)),
            .. original.AsSpan(oldArray.End..)];
        foreach (string relative in retired)
            Guard.Require(!ExistsWithoutLinks(Path.Combine(source, relative)), "admission-retirement-present");
        NoLinks(inventoryPath);
        Guard.Require(File.ReadAllBytes(inventoryPath).SequenceEqual(original), "admission-inventory-changed");
        string temporary = inventoryPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            output.Write(updated);
            output.Flush(flushToDisk: true);
        }
        File.Move(temporary, inventoryPath, overwrite: true);
    }

    private static IEnumerable<string> Discover(string directory)
    {
        NoLinks(directory);
        foreach (string path in Directory.EnumerateFileSystemEntries(directory))
        {
            string name = Path.GetFileName(path);
            if (name.Equals("bin", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("obj", StringComparison.OrdinalIgnoreCase)) continue;
            NoLinks(path);
            if (Directory.Exists(path))
                foreach (string child in Discover(path)) yield return child;
            else if (path.EndsWith(".cs", StringComparison.Ordinal))
                yield return path;
        }
    }

    private static Range SourceArray(byte[] document)
    {
        var reader = new Utf8JsonReader(document);
        while (reader.Read())
        {
            if (reader.CurrentDepth != 1 || reader.TokenType != JsonTokenType.PropertyName ||
                !reader.ValueTextEquals("sources"u8)) continue;
            reader.Read();
            int start = checked((int)reader.TokenStartIndex);
            reader.Skip();
            return start..checked((int)reader.BytesConsumed);
        }
        throw new ReleaseException("admission-sources");
    }

    private static void NoLinks(string path) => Guard.Require(ExistsWithoutLinks(path), "admission-source-missing");

    private static bool ExistsWithoutLinks(string path)
    {
        var ancestors = new Stack<string>();
        for (string? current = Path.GetFullPath(path); current is not null; current = Path.GetDirectoryName(current))
            ancestors.Push(current);
        while (ancestors.TryPop(out string? entry))
        {
            FileAttributes attributes;
            try { attributes = File.GetAttributes(entry); }
            catch (FileNotFoundException) { return false; }
            catch (DirectoryNotFoundException) { return false; }
            Guard.Require((attributes & FileAttributes.ReparsePoint) == 0, "admission-source-link");
            Guard.Require(ancestors.Count == 0 || (attributes & FileAttributes.Directory) != 0, "admission-source-owner");
        }
        return true;
    }
}

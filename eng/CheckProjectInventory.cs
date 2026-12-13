#!/usr/bin/env dotnet
#:property PublishAot=false
using System.Xml;
using System.Xml.Linq;

const string main = "SecretKit.slnx";
const string conformance = "SecretKit.Conformance.slnx";
string root = Directory.GetCurrentDirectory();
string[] imports = [
    "Directory.Build.props", "Directory.Build.targets", "Directory.Packages.props", "src/Shared/Shared.props",
    "src/Directory.Build.props", "src/Directory.Build.targets", "tests/Directory.Build.props",
    "eng/ArmContracts/ArmContracts.targets", "eng/SecurityAnalyzers.props",
    "eng/openapi/InfisicalWire.targets", "eng/openapi/ManagementDescriptors.targets"
];

try
{
    var inventory = new Dictionary<string, string>(StringComparer.Ordinal);
    foreach (string line in File.ReadLines("eng/projects.tsv"))
    {
        string[] fields = line.Split('\t');
        if (fields.Length != 4 || fields[0] is not ("M" or "C" or "MC" or "-") ||
            fields[1] is not ("test" or "package" or "support") ||
            !fields[2].EndsWith(".csproj", StringComparison.Ordinal) || !inventory.TryAdd(fields[2], fields[0]))
            throw new InvalidDataException("Invalid project inventory.");
    }
    if (args is not ([] or ["--self-test"])) return 2;
    // Validate every path against the checkout before copying any self-test fixture.
    Check(inventory);
    if (args.Length != 0) Exercise(inventory);
    Console.WriteLine($"Verified {inventory.Count} project paths and both solution memberships.");
    return 0;
}
catch (InvalidDataException failure)
{
    Console.Error.WriteLine(failure.Message);
}
catch (Exception error) when (error is IOException or XmlException or ArgumentException or UnauthorizedAccessException)
{
    Console.Error.WriteLine("Project inventory could not be verified.");
}
return 1;

void Check(Dictionary<string, string> inventory)
{
    var files = new HashSet<string>(StringComparer.Ordinal);
    Collect("", files);
    Exact(files, inventory.Keys.Concat(imports).Append(main).Append(conformance), "unreviewed build input");
    foreach (var (solution, key) in new[] { (main, 'M'), (conformance, 'C') })
    {
        var listed = Read(solution).Descendants().Where(p => p.Name.LocalName == "Project")
            .Select(p => (string?)p.Attribute("Path") ?? "");
        Exact(listed, inventory.Where(pair => pair.Value.Contains(key)).Select(pair => pair.Key), solution);
    }
    foreach (string file in imports.Concat(inventory.Keys))
    {
        var xml = Read(file);
        if (xml.Descendants().Any(element => element.Name.Namespace != XNamespace.None))
            throw new InvalidDataException($"Unsupported XML namespace in {file}");
        foreach (var import in xml.Descendants("Import"))
            if (!imports.Contains(Resolve(file, (string?)import.Attribute("Project") ?? "")))
                throw new InvalidDataException($"Unreviewed import in {file}");
        if (inventory.GetValueOrDefault(file) == "-") continue;
        foreach (var reference in xml.Descendants("ProjectReference"))
        {
            string target = Resolve(file, (string?)reference.Attribute("Include") ?? "");
            if (!inventory.TryGetValue(target, out string? group) || group == "-")
                throw new InvalidDataException($"Unapproved project dependency in {file}");
        }
        foreach (var package in xml.Descendants("PackageReference"))
        {
            string name = (string?)package.Attribute("Include") ?? "";
            if (name.Length == 0 || name.StartsWith("SecretKit.", StringComparison.OrdinalIgnoreCase) ||
                name.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('.' or '-' or '_')))
                throw new InvalidDataException($"Unapproved package input in {file}");
        }
    }
}

void Collect(string directory, HashSet<string> files)
{
    foreach (string entry in Directory.EnumerateFileSystemEntries(Path.Combine(root, directory)))
    {
        string relative = Path.GetRelativePath(root, entry).Replace('\\', '/');
        if (relative is ".git" or ".worktrees" or "dev" or "artifacts" ||
            Path.GetFileName(entry) is "bin" or "obj" or "TestResults") continue;
        var attributes = File.GetAttributes(entry);
        if (attributes.HasFlag(FileAttributes.ReparsePoint)) throw new InvalidDataException("Linked source input");
        if (attributes.HasFlag(FileAttributes.Directory)) Collect(relative, files);
        else if (Path.GetExtension(entry).ToLowerInvariant() is ".csproj" or ".fsproj" or ".vbproj" or ".props" or ".targets" or ".slnx")
            files.Add(relative);
    }
}

string Resolve(string owner, string value)
{
    const string prefix = "$(MSBuildThisFileDirectory)";
    string path = value.StartsWith(prefix, StringComparison.Ordinal) ? value[prefix.Length..] : value;
    if (Path.IsPathRooted(path) || SafePath(path) != path || path.Contains("//", StringComparison.Ordinal))
        throw new InvalidDataException($"Unsupported path in {owner}");
    return Path.GetRelativePath(root, Path.Combine(root, Path.GetDirectoryName(owner)!, path)).Replace('\\', '/');
}

XDocument Read(string path)
{
    using var reader = XmlReader.Create(Path.Combine(root, path),
        new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, MaxCharactersInDocument = 2_000_000 });
    return XDocument.Load(reader);
}

static void Exact(IEnumerable<string> actual, IEnumerable<string> expected, string scope)
{
    var remaining = expected.ToHashSet(StringComparer.Ordinal);
    foreach (string item in actual)
        if (!remaining.Remove(item))
            throw new InvalidDataException($"{scope}: unexpected or repeated path {SafePath(item)}");
    if (remaining.Count > 0) throw new InvalidDataException($"{scope}: missing {SafePath(remaining.First())}");
}

static string SafePath(string path) => path.Length <= 200 &&
    path.All(c => char.IsAsciiLetterOrDigit(c) || c is '/' or '.' or '-' or '_') ? path : "[invalid]";

void Exercise(Dictionary<string, string> inventory)
{
    string original = root;
    root = Directory.CreateTempSubdirectory("project-controls-").FullName;
    try
    {
        foreach (string file in inventory.Keys.Concat(imports).Append(main).Append(conformance))
        {
            Directory.CreateDirectory(Path.Combine(root, Path.GetDirectoryName(file)!));
            File.Copy(Path.Combine(original, file), Path.Combine(root, file));
        }
        Check(inventory);
        string extra = Path.Combine(root, "tests", "nested.csproj");
        File.WriteAllText(extra, "<Project />");
        Reject("unreviewed build input");
        File.Delete(extra);
        if (!OperatingSystem.IsWindows())
        {
            string link = Path.Combine(root, "tests", "cycle");
            Directory.CreateSymbolicLink(link, root);
            Reject("Linked source");
            Directory.Delete(link);
        }
        var swapped = Read(main);
        swapped.Descendants("Project").First().SetAttributeValue("Path", inventory.First(p => p.Value == "-").Key);
        swapped.Save(Path.Combine(root, main));
        Reject(main);
        File.Copy(Path.Combine(original, main), Path.Combine(root, main), true);
        foreach (string path in new[] { inventory.First(p => p.Value == "-").Key, "../outside.csproj", inventory.First(p => p.Value == "M").Key })
        {
            var solution = Read(main);
            solution.Root!.Add(new XElement("Project", new XAttribute("Path", path)));
            solution.Save(Path.Combine(root, main));
            Reject(main);
            File.Copy(Path.Combine(original, main), Path.Combine(root, main), true);
        }
        foreach (var (element, reason) in new[]
        {
            (new XElement("Import", new XAttribute("Project", "extra.targets")), "Unreviewed import"),
            (new XElement("ProjectReference", new XAttribute("Include", inventory.First(p => p.Value == "-").Key)), "Unapproved project"),
            (new XElement("ProjectReference", new XAttribute("Include", "$(Unknown)")), "Unsupported path"),
            (new XElement("PackageReference", new XAttribute("Include", "SecretKit.Core")), "Unapproved package")
        })
        {
            const string file = "Directory.Build.props";
            var props = Read(file);
            props.Root!.Add(element.Name == "Import" ? element : new XElement("ItemGroup", element));
            props.Save(Path.Combine(root, file));
            Reject(reason);
            File.Copy(Path.Combine(original, file), Path.Combine(root, file), true);
        }
    }
    finally
    {
        Directory.Delete(root, true);
        root = original;
    }

    void Reject(string reason)
    {
        try { Check(inventory); }
        catch (InvalidDataException e) when (e.Message.StartsWith(reason, StringComparison.Ordinal)) { return; }
        throw new InvalidOperationException("Project drift went undetected.");
    }
}

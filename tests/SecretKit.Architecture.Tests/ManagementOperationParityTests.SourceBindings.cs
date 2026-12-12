using System.Text.Json;
using System.Text.RegularExpressions;

namespace SecretKit.Architecture.Tests;

public sealed partial class ManagementOperationParityTests
{
    private const string ManagementSource = "src/SecretKit.Infisical.Management";

    // The artifact records source expressions, not result types or page projections.
    // Independently enumerate the reader constructor expressions at their source sites.
    private static Dictionary<string, SourceBinding> SourceBindings()
    {
        var sites = new Dictionary<string, SourceBinding>(StringComparer.Ordinal);
        foreach (string file in Directory.EnumerateFiles(path: Path.Combine(Root, ManagementSource), searchPattern: "*.cs",
            SearchOption.AllDirectories))
        {
            string relative = Path.GetRelativePath(relativeTo: Root, path: file).Replace(oldChar: '\\', newChar: '/');
            if (relative.Split('/').Any(part => part is "bin" or "obj"))
                continue;
            string source = File.ReadAllText(file);
            Match[] declarations = Regex.Matches(input: source,
                pattern: @"^    (?:public|internal|private) [^\r\n(]*\b(?<member>\w+)(?:<[^()\r\n]+>)?\(",
                RegexOptions.Multiline).ToArray();
            foreach (Match match in Regex.Matches(input: source,
                pattern: """new\s+(?<reader>[\w.]+\.Reader)\s*\((?<args>[^()]*)\)"""))
            {
                string member = declarations.Last(declaration => declaration.Index < match.Index).Groups["member"].Value;
                if (!sites.TryGetValue(member, out var site))
                    sites.Add(member, site = new(relative));
                Require(site.File == relative, $"ambiguous source binding: {member}");
                Require(site.Reader is null, $"duplicate reader binding: {member}");
                site.Reader = new(match.Groups["reader"].Value, Expressions(match.Groups["args"].Value));
            }
        }
        return sites;
    }

    private static string[] Expressions(string list)
    {
        string[] arguments = list.Split(',', StringSplitOptions.RemoveEmptyEntries)
            .Select(expression => Regex.Replace(input: expression.Trim(), pattern: @"\s+", replacement: " ")).ToArray();
        // The independent acknowledgement descriptor stores values. Match both
        // labels and their order before comparing those fixed arguments.
        return arguments is ["offset: 0", "limit: 100"] ? ["0", "100"] : arguments;
    }

    private static string BindingMember(string publicName) => publicName switch
    {
        "ListPostgresSubset" or "ListMySqlSubset" or "ListMsSqlSubset" => "ListSubset",
        "PostgresOptionsSubset" or "MySqlOptionsSubset" or "MsSqlOptionsSubset" => "OptionsSubset",
        _ => publicName
    };

    private static void RequireSourceBinding(JsonElement branch, string publicName,
        Dictionary<string, SourceBinding> source, HashSet<string> observed)
    {
        string member = BindingMember(publicName);
        source.TryGetValue(member, out var site);
        JsonElement response = branch.GetProperty("response");
        Require(response.TryGetProperty("configuredReader", out var reader), $"configured reader: {publicName}");
        if (site?.Reader is { } expected)
        {
            Require(reader.ValueKind == JsonValueKind.Object && Text(reader, "type") == expected.Type &&
                Texts(reader, "arguments").SequenceEqual(expected.Arguments), $"configured reader: {publicName}: type or arguments");
        }
        else
        {
            Require(reader.ValueKind == JsonValueKind.Null, $"configured reader: {publicName}: expected no constructor");
        }
        if (site is not null)
        {
            JsonElement binding = branch.GetProperty("binding");
            Require(Text(binding, "file") == site.File && Text(binding, "member") == member,
                $"reader source binding: {publicName}");
            observed.Add(member);
        }
    }

    private sealed class SourceBinding(string file)
    {
        internal string File { get; } = file;
        internal ReaderBinding? Reader { get; set; }
    }

    private sealed record ReaderBinding(string Type, string[] Arguments);
}

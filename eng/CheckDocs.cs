#!/usr/bin/env dotnet
#:property PublishAot=false
using System.Text.RegularExpressions;

// Only Git-visible targets count. A developer's private documents cannot satisfy CI.
string root = Directory.GetCurrentDirectory();
var files = Console.In.ReadToEnd().Split('\0', StringSplitOptions.RemoveEmptyEntries)
    .Where(path => File.Exists(path) && new FileInfo(path).LinkTarget is null)
    .ToHashSet(StringComparer.Ordinal);
var anchors = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
var links = new List<(string Source, int Line, string Target)>();
// The repository uses single-line links, reference definitions and HTML href/src attributes.
var destination = new Regex(
    """(?:\]\(|^ {0,3}\[[^\]]+\]:\s*)(?:<(?<target>[^>]+)>|(?<target>[^\s)]+))|\b(?:href|src)=["'](?<target>[^"']+)["']""");

foreach (string file in files.Where(path => path.EndsWith(".md", StringComparison.OrdinalIgnoreCase)))
{
    var ids = new HashSet<string>(StringComparer.Ordinal);
    anchors.Add(file, ids);
    int number = 0;
    string? fence = null;
    foreach (string line in File.ReadLines(file))
    {
        number++;
        if (fence is not null)
        {
            if (line.Trim().StartsWith(fence, StringComparison.Ordinal)) fence = null;
            continue;
        }
        Match block = Regex.Match(line, @"^ {0,3}(\x60{3,}|~{3,})");
        if (block.Success)
        {
            fence = block.Groups[1].Value;
            continue;
        }

        Match heading = Regex.Match(line, @"^ {0,3}#{1,6}\s+(.+)");
        if (heading.Success)
        {
            string title = Regex.Replace(heading.Groups[1].Value, @"\[([^\]]+)\]\([^)]+\)", "$1");
            string slug = Regex.Replace(title.Trim().ToLowerInvariant(), @"[^\p{L}\p{M}\p{N}_ -]", "").Replace(' ', '-');
            int suffix = 0;
            string id = slug;
            while (!ids.Add(id))
                id = $"{slug}-{++suffix}";
        }

        string prose = Regex.Replace(line, @"(\x60+).*?\1", "");
        foreach (Match tag in Regex.Matches(prose, """<a\s+(?:name|id)=["']([^"']+)["']"""))
            ids.Add(tag.Groups[1].Value);
        foreach (Match match in destination.Matches(prose))
        {
            string target = match.Groups["target"].Value;
            if (!Regex.IsMatch(target, @"^(?:[a-zA-Z][\w+.-]*:|//)"))
                links.Add((file, number, target));
        }
    }
}

bool Valid(string source, string target)
{
    string[] parts = target.Split('#', 2);
    string path = Uri.UnescapeDataString(parts[0].Split('?', 2)[0]);
    string file = path.Length == 0 ? source : Path.GetRelativePath(root,
        Path.Combine(Path.GetDirectoryName(source)!, path)).Replace('\\', '/').TrimEnd('/');
    string fragment = parts.Length == 2 ? Uri.UnescapeDataString(parts[1]) : "";
    if (fragment.Length == 0)
        return file == "." || files.Contains(file) || files.Any(path => path.StartsWith(file + "/", StringComparison.Ordinal));
    if (!files.Contains(file)) return false;
    Match range = Regex.Match(fragment, @"^L(\d+)(?:-L(\d+))?$");
    if (range.Success && int.TryParse(range.Groups[1].Value, out int first))
    {
        int last = first;
        if (range.Groups[2].Success && !int.TryParse(range.Groups[2].Value, out last)) return false;
        return first > 0 && first <= last && File.ReadLines(file).Take(last).Count() == last;
    }
    return anchors.TryGetValue(file, out var ids) && ids.Contains(fragment);
}

int failures = 0;
foreach (var link in links.Where(link => !Valid(link.Source, link.Target)))
{
    Console.Error.WriteLine($"{link.Source}:{link.Line}: broken link {link.Target}");
    failures++;
}
Console.WriteLine($"Checked {links.Count} local links in {anchors.Count} Markdown files, {failures} failures.");
return failures == 0 && links.Count > 0 ? 0 : 1;

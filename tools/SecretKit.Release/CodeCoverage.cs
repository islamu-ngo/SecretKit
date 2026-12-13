using System.Globalization;
using System.Xml;
using System.Xml.Linq;

namespace SecretKit.Release;

internal sealed class CodeCoverage(string source)
{
    // A report may also cover dependencies. Only the designated host owns a product's result.
    private static readonly Dictionary<string, string[]> ProductsByHost = new(StringComparer.Ordinal)
    {
        ["SecretKit.Core.Tests"] = ["SecretKit.Core"],
        ["SecretKit.Infisical.Tests"] = ["SecretKit.Infisical"],
        ["SecretKit.Infisical.Management.Tests"] = ["SecretKit.Infisical.Management"],
        ["SecretKit.AzureKeyVault.Tests"] = ["SecretKit.AzureKeyVault"],
        ["SecretKit.AzureKeyVault.Management.Tests"] = ["SecretKit.AzureKeyVault.Management"],
        ["SecretKit.Configuration.Tests"] = ["SecretKit.Extensions.Configuration"],
        ["SecretKit.Hosting.Tests"] =
            ["SecretKit.Extensions.Hosting", "SecretKit.Extensions.Hosting.Infisical", "SecretKit.Extensions.Hosting.AzureKeyVault"]
    };

    // Keep retries separate so a missing collector cannot reuse an earlier report.
    private readonly long started = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    private readonly string directory = Directory.CreateDirectory(Path.Combine(
        source, "artifacts", "verification", "coverage", Guid.NewGuid().ToString("N"))).FullName;

    private string Report(string host) => Path.Combine(directory, host + ".cobertura.xml");

    internal void Configure(string host, List<string> arguments)
    {
        if (!ProductsByHost.ContainsKey(host)) return;
        arguments.AddRange(["--coverage", "--coverage-output-format", "cobertura",
            "--coverage-settings", Path.Combine(source, "eng", "code-coverage.xml"),
            "--coverage-output", Report(host)]);
    }

    internal bool Verify()
    {
        bool passed = true;
        foreach (var (host, products) in ProductsByHost)
        {
            try
            {
                using var reader = XmlReader.Create(Report(host), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit });
                XElement report = XElement.Load(reader);
                if (!long.TryParse((string?)report.Attribute("timestamp"), NumberStyles.None, CultureInfo.InvariantCulture,
                        out long timestamp) || timestamp < started || timestamp > DateTimeOffset.UtcNow.ToUnixTimeSeconds())
                {
                    Console.WriteLine($"coverage:{host}:invalid-timestamp");
                    passed = false;
                    continue;
                }
                foreach (string product in products)
                {
                    if (MeetsFloors(report, product)) continue;
                    Console.WriteLine($"coverage:{product}:failed");
                    passed = false;
                }
            }
            catch (Exception error) when (error is IOException or XmlException)
            {
                Console.WriteLine($"coverage:{host}:report-unavailable");
                passed = false;
            }
        }
        return passed;
    }

    internal static bool MeetsFloors(XElement report, string product)
    {
        XElement[] matches = report.Elements("packages").Elements("package")
            .Where(item => (string?)item.Attribute("name") == product).ToArray();
        if (report.Name != "coverage" || matches.Length != 1 ||
            !Count((string?)report.Attribute("lines-valid"), out int totalLines) ||
            !Count((string?)report.Attribute("branches-valid"), out int totalBranches) ||
            !Rate("line-rate", out double line) || !Rate("branch-rate", out double branch))
            return false;

        // Cobertura repeats source lines under methods. Count only the class-level entries
        // to confirm that both rates represent measured code in this assembly.
        long lines = 0, hits = 0, branches = 0, covered = 0;
        foreach (XElement entry in matches[0].Elements("classes").Elements("class").Elements("lines").Elements("line"))
        {
            if (!Count((string?)entry.Attribute("hits"), out int visits) ||
                !bool.TryParse((string?)entry.Attribute("branch"), out bool hasBranch)) return false;
            lines++;
            if (visits > 0) hits++;
            if (!hasBranch) continue;
            if (!BranchCounts((string?)entry.Attribute("condition-coverage"), out int taken, out int valid)) return false;
            branches += valid;
            covered += taken;
        }
        if (lines == 0 || lines > totalLines || branches == 0 || branches > totalBranches ||
            line != (double)hits / lines || branch != (double)covered / branches) return false;

        Console.WriteLine(FormattableString.Invariant($"coverage:{product}:line={line:P2}:branch={branch:P2}"));
        return line >= 0.80 && branch >= 0.70;

        bool Rate(string name, out double rate) =>
            double.TryParse((string?)matches[0].Attribute(name), NumberStyles.AllowDecimalPoint,
                CultureInfo.InvariantCulture, out rate) && rate is >= 0 and <= 1;
    }

    private static bool BranchCounts(ReadOnlySpan<char> evidence, out int covered, out int valid)
    {
        // The collector emits e.g. "33.33% (1/3)". Only the integer counts are exact.
        covered = valid = 0;
        int separator = evidence.IndexOf("% (", StringComparison.Ordinal);
        int slash = evidence.IndexOf('/');
        return separator > 0 && slash > separator + 3 && evidence[^1] == ')' &&
            double.TryParse(evidence[..separator], NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture,
                out double percent) && percent is >= 0 and <= 100 &&
            Count(evidence[(separator + 3)..slash], out covered) && Count(evidence[(slash + 1)..^1], out valid) &&
            valid > 0 && covered <= valid;
    }

    private static bool Count(ReadOnlySpan<char> value, out int count) =>
        int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out count);
}

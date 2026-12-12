using System.Globalization;
using System.Xml;
using System.Xml.Linq;

namespace SecretKit.Release;

internal sealed class CodeCoverage(string source)
{
    private static readonly string[] Products =
    [
        "SecretKit.Core", "SecretKit.Infisical", "SecretKit.Infisical.Management",
        "SecretKit.AzureKeyVault", "SecretKit.AzureKeyVault.Management"
    ];

    // Keep retries separate so a missing collector cannot reuse an earlier report.
    private readonly string directory = Directory.CreateDirectory(Path.Combine(
        source, "artifacts", "verification", "coverage", Guid.NewGuid().ToString("N"))).FullName;

    private string Report(string product) => Path.Combine(directory, product + ".cobertura.xml");

    internal void Configure(string host, List<string> arguments)
    {
        string? product = Products.SingleOrDefault(name => host == name + ".Tests");
        if (product is null) return;
        arguments.AddRange(["--coverage", "--coverage-output-format", "cobertura",
            "--coverage-settings", Path.Combine(source, "eng", "code-coverage.xml"),
            "--coverage-output", Report(product)]);
    }

    internal bool Verify()
    {
        bool passed = true;
        foreach (string product in Products)
        {
            try
            {
                using var reader = XmlReader.Create(Report(product), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit });
                if (MeetsFloors(XElement.Load(reader), product)) continue;
            }
            catch (Exception error) when (error is IOException or XmlException)
            {
                Console.WriteLine($"coverage:{product}:report-unavailable");
            }
            Console.WriteLine($"coverage:{product}:failed");
            passed = false;
        }
        return passed;
    }

    internal static bool MeetsFloors(XElement report, string product)
    {
        XElement[] matches = report.Elements("packages").Elements("package")
            .Where(item => (string?)item.Attribute("name") == product).ToArray();
        if (report.Name != "coverage" || matches.Length != 1 ||
            !Rate("line-rate", out double line) || !Rate("branch-rate", out double branch))
            return false;

        Console.WriteLine(FormattableString.Invariant($"coverage:{product}:line={line:P2}:branch={branch:P2}"));
        return line >= 0.80 && branch >= 0.70;

        bool Rate(string name, out double rate) =>
            double.TryParse((string?)matches[0].Attribute(name), NumberStyles.AllowDecimalPoint,
                CultureInfo.InvariantCulture, out rate) && rate is >= 0 and <= 1;
    }
}

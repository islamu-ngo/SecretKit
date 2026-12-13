using System.Xml.Linq;
using SecretKit.Release;

namespace SecretKit.Release.Tests;

public sealed class CodeCoverageTests
{
    private const string Configuration = "SecretKit.Extensions.Configuration";
    private const string Hosting = "SecretKit.Extensions.Hosting";

    [Test]
    public async Task EachHostMustProduceItsOwnFreshPassingReport()
    {
        using var repository = new VerificationTests.Repository();
        var coverage = new CodeCoverage(repository.Root);
        string WriteReport(string host, params XElement[] packages)
        {
            var arguments = new List<string>();
            coverage.Configure(host, arguments);
            string path = arguments[arguments.IndexOf("--coverage-output") + 1];
            Report(packages).Save(path);
            return path;
        }

        string[] dedicated = ["SecretKit.Core", "SecretKit.Infisical", "SecretKit.Infisical.Management",
            "SecretKit.AzureKeyVault", "SecretKit.AzureKeyVault.Management"];
        foreach (string product in dedicated) WriteReport(product + ".Tests", Package(product));
        await Assert.That(coverage.Verify()).IsFalse();
        string configuration = WriteReport("SecretKit.Configuration.Tests", Package(Configuration));
        await Assert.That(coverage.Verify()).IsFalse();

        XElement[] hosting = [Package(Hosting), Package(Hosting + ".Infisical"), Package(Hosting + ".AzureKeyVault")];
        string path = WriteReport("SecretKit.Hosting.Tests", [.. hosting, Package("SecretKit.Core", coveredBranches: 1)]);
        await Assert.That(coverage.Verify()).IsTrue();
        await Assert.That(new CodeCoverage(repository.Root).Verify()).IsFalse();

        foreach (XElement omitted in hosting)
        {
            Report(hosting.Except([omitted]).ToArray()).Save(path);
            await Assert.That(coverage.Verify()).IsFalse();
        }
        Report([.. hosting, hosting[0]]).Save(path);
        await Assert.That(coverage.Verify()).IsFalse();
        Report(Package(Configuration)).Save(path);
        Report(hosting).Save(configuration);
        await Assert.That(coverage.Verify()).IsFalse();
        Report(Package(Configuration)).Save(configuration);

        XElement stale = Report(hosting);
        stale.SetAttributeValue("timestamp", 1);
        stale.Save(path);
        await Assert.That(coverage.Verify()).IsFalse();
        Report(Package(Hosting), Package(Hosting + ".Infisical", coveredBranches: 6),
            Package(Hosting + ".AzureKeyVault")).Save(path);
        await Assert.That(coverage.Verify()).IsFalse();
        Report(Package(Hosting, coveredLines: 3), Package(Hosting + ".Infisical"),
            Package(Hosting + ".AzureKeyVault")).Save(path);
        await Assert.That(coverage.Verify()).IsFalse();
        File.WriteAllText(path, contents: "<coverage>");
        await Assert.That(coverage.Verify()).IsFalse();
    }

    [Test]
    [Arguments("0.8", "0.7", true)]
    [Arguments("0.799999", "1", false)]
    [Arguments("1", "0.699999", false)]
    [Arguments("NaN", "1", false)]
    [Arguments("1", "1.01", false)]
    [Arguments("1", null, false)]
    [Arguments(null, "1", false)]
    public async Task BothFloorsApplyToTheExactAssembly(string? line, string? branch, bool expected)
    {
        XElement product = Package("SecretKit.Core", coveredBranches: 7, coveredLines: 4);
        product.SetAttributeValue("line-rate", line);
        product.SetAttributeValue("branch-rate", branch);
        XElement report = Report(Package("SecretKit.Testing"), product);

        await Assert.That(CodeCoverage.MeetsFloors(report, "SecretKit.Core")).IsEqualTo(expected);
    }

    [Test]
    public async Task MissingAndDuplicateReportsCannotPass()
    {
        XElement report = Report(Package("SecretKit.Testing"));
        await Assert.That(CodeCoverage.MeetsFloors(report, "SecretKit.Core")).IsFalse();
        report = Report(Package("SecretKit.Core"), Package("SecretKit.Core"));
        await Assert.That(CodeCoverage.MeetsFloors(report, "SecretKit.Core")).IsFalse();
    }

    [Test]
    [Arguments("lines-valid", "0")]
    [Arguments("branches-valid", "0")]
    [Arguments("branches-valid", "invalid")]
    [Arguments("lines-valid", null)]
    public async Task ValidDenominatorsAreRequired(string attribute, string? value)
    {
        XElement report = Report(Package(Configuration));
        report.SetAttributeValue(attribute, value);
        await Assert.That(CodeCoverage.MeetsFloors(report, Configuration)).IsFalse();
    }

    [Test]
    [Arguments("100% (0/0)")]
    [Arguments("100% (1/invalid)")]
    [Arguments("100% (11/10)")]
    [Arguments("60% (6/10)")]
    [Arguments(null)]
    public async Task OtherProductsCannotSupplyMissingOrContradictoryBranchEvidence(string? evidence)
    {
        XElement product = Package(Hosting, coveredBranches: 7);
        product.Descendants("line").First().SetAttributeValue("condition-coverage", evidence);
        XElement report = Report(product, Package("SecretKit.Core"));
        await Assert.That(CodeCoverage.MeetsFloors(report, Hosting)).IsFalse();
    }

    [Test]
    public async Task UnmeasuredAssemblyCannotUseOtherProductsLines()
    {
        XElement product = Package(Hosting, coveredBranches: 7);
        product.Element("classes")!.Remove();
        await Assert.That(CodeCoverage.MeetsFloors(Report(product, Package("SecretKit.Core")), Hosting)).IsFalse();
    }

    private static XElement Report(params XElement[] packages) =>
        new("coverage", new XAttribute("timestamp", DateTimeOffset.UtcNow.ToUnixTimeSeconds()),
            new XAttribute("lines-valid", 5 * packages.Length), new XAttribute("branches-valid", 10 * packages.Length),
            new XElement("packages", packages));

    private static XElement Package(string name, int coveredBranches = 10, int coveredLines = 5) =>
        XElement.Parse(FormattableString.Invariant($"""
            <package name="{name}" line-rate="{coveredLines / 5d}" branch-rate="{coveredBranches / 10d}">
              <classes><class><lines>
                <line number="1" hits="1" branch="True" condition-coverage="{coveredBranches * 10}% ({coveredBranches}/10)" />
                <line number="2" hits="1" branch="False" />
                <line number="3" hits="1" branch="False" />
                <line number="4" hits="{(coveredLines >= 4 ? 1 : 0)}" branch="False" />
                <line number="5" hits="{(coveredLines == 5 ? 1 : 0)}" branch="False" />
              </lines></class></classes>
            </package>
            """));
}

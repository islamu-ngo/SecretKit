using System.Xml.Linq;
using SecretKit.Release;

namespace SecretKit.Release.Tests;

public sealed class CodeCoverageTests
{
    [Test]
    public async Task EachHostMustProduceItsOwnFreshPassingReport()
    {
        using var repository = new VerificationTests.Repository();
        var coverage = new CodeCoverage(repository.Root);
        string[] products = ["SecretKit.Core", "SecretKit.Infisical", "SecretKit.Infisical.Management",
            "SecretKit.AzureKeyVault", "SecretKit.AzureKeyVault.Management"];
        string WriteReport(string product, string branch)
        {
            var arguments = new List<string>();
            coverage.Configure(product + ".Tests", arguments);
            string path = arguments[arguments.IndexOf("--coverage-output") + 1];
            var report = XElement.Parse($"""
                <coverage><packages>
                  <package name="{product}" line-rate="0.8" branch-rate="{branch}" />
                </packages></coverage>
                """);
            report.Save(path);
            return path;
        }

        foreach (string product in products) WriteReport(product, branch: "0.7");
        await Assert.That(coverage.Verify()).IsTrue();
        await Assert.That(new CodeCoverage(repository.Root).Verify()).IsFalse();
        string last = WriteReport(product: products[^1], branch: "0.69999");
        await Assert.That(coverage.Verify()).IsFalse();
        File.WriteAllText(path: last, contents: "<coverage>");
        await Assert.That(coverage.Verify()).IsFalse();
    }

    [Test]
    [Arguments("0.8", "0.7", true)]
    [Arguments("0.799999", "1", false)]
    [Arguments("1", "0.699999", false)]
    [Arguments("NaN", "1", false)]
    [Arguments("1", "1.01", false)]
    [Arguments("1", null, false)]
    public async Task BothFloorsApplyToTheExactAssembly(string line, string? branch, bool expected)
    {
        XElement report = XElement.Parse("""
            <coverage line-rate="1" branch-rate="1">
              <packages>
                <package name="SecretKit.Testing" line-rate="1" branch-rate="1" />
                <package name="SecretKit.Core" />
              </packages>
            </coverage>
            """);
        XElement product = report.Descendants("package").Last();
        product.SetAttributeValue("line-rate", line);
        product.SetAttributeValue("branch-rate", branch);

        await Assert.That(CodeCoverage.MeetsFloors(report, "SecretKit.Core")).IsEqualTo(expected);
    }

    [Test]
    public async Task MissingAndDuplicateReportsCannotPass()
    {
        XElement report = XElement.Parse("<coverage><packages /></coverage>");
        await Assert.That(CodeCoverage.MeetsFloors(report, "SecretKit.Core")).IsFalse();
        XElement product = XElement.Parse("""<package name="SecretKit.Core" line-rate="1" branch-rate="1" />""");
        report.Element("packages")!.Add(product, product);
        await Assert.That(CodeCoverage.MeetsFloors(report, "SecretKit.Core")).IsFalse();
    }
}

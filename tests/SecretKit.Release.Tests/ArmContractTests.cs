using System.Xml.Linq;
using SecretKit.Build;

namespace SecretKit.Release.Tests;

public sealed class ArmContractTests
{
    private const string Member = "M:Example.Client.ListAsync(System.Threading.CancellationToken)";

    private static XElement Item(string label, string value) =>
        new("item", new XElement("term", $" {label}. "), new XElement("description", $" {value}. "));

    private static XElement Route(string path, string operation, string version) =>
        new("list", Item(label: "Request Path", value: path), Item(label: "Operation Id", value: operation), Item(label: "Default Api Version", value: version));

    private static XDocument Doc(params XElement[] lists) =>
        new(new XElement("doc", new XElement("members",
            new XElement("member", new XAttribute("name", Member), new XElement("summary", lists)))));

    [Test]
    public async Task UpstreamRouteAndRevisionChangeWithoutRebinding()
    {
        ArmMethod Read(string path, string version) => ArmContractReader.Select(Doc(
            Route(path: "/other", operation: "Other_List", version: "1"), Route(path, operation: "Example_List", version)), Member, operation: "Example_List");
        await Assert.That(Read(path: "/one/{name}", version: "1")).IsEqualTo(new ArmMethod(RequestPath: "/one/{name}", ApiVersion: "1"));
        await Assert.That(Read(path: "/two/{name}", version: "2")).IsEqualTo(new ArmMethod(RequestPath: "/two/{name}", ApiVersion: "2"));
    }

    [Test]
    [Arguments("missing")]
    [Arguments("duplicate")]
    [Arguments("wrong-member")]
    [Arguments("incomplete")]
    public async Task MissingOrAmbiguousMetadataIsRejected(string defect)
    {
        XElement first = Route(path: "/one", operation: "Example_List", version: "1");
        if (defect == "incomplete") first.Elements().Last().Remove();
        XDocument input = defect == "duplicate" ? Doc(first, new XElement(first)) : Doc(first);
        await Assert.That(() => ArmContractReader.Select(input, member: defect == "wrong-member" ? "M:Other" : Member,
            operation: defect == "missing" ? "Other_List" : "Example_List")).Throws<InvalidDataException>();
    }

    [Test]
    [Arguments("2", "hash")]
    [Arguments("1", "other")]
    public async Task MismatchedPackageBindingIsRejected(string version, string hash)
    {
        ArmContractReader.VerifyLock(version: "1", hash: "hash", lockedVersion: "1", lockedHash: "hash");
        await Assert.That(() => ArmContractReader.VerifyLock(version, hash, lockedVersion: "1", lockedHash: "hash")).Throws<InvalidDataException>();
    }

    [Test]
    public async Task NoRewriteForIdenticalBytesButOlderTimestampDoesNotHideChange()
    {
        string file = Path.GetTempFileName();
        try
        {
            ArmContractReader.WriteChanged(file, text: "one\n");
            File.SetLastWriteTimeUtc(file, DateTime.UnixEpoch);
            ArmContractReader.WriteChanged(file, text: "one\n");
            await Assert.That(File.GetLastWriteTimeUtc(file)).IsEqualTo(DateTime.UnixEpoch);
            ArmContractReader.WriteChanged(file, text: "two\n");
            await Assert.That(File.ReadAllText(file)).IsEqualTo("two\n");
        }
        finally { File.Delete(file); }
    }
}

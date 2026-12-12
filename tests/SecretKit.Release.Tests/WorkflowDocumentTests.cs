using System.Text;
using System.Text.Json;

namespace SecretKit.Release.Tests;

public sealed class WorkflowDocumentTests
{
    [Test]
    public async Task YamlAndJsonPreserveTheSameWorkflowTree()
    {
        const string yaml = """
            # Document markers and comments do not affect the tree.
            ---
            on:
              pull_request: {}
            jobs:
              verify:
                runs-on: ubuntu-24.04
                timeout-minutes: 45
                continue-on-error: false
                steps:
                  - run: |
                      echo "true"
                      echo '# not a comment'
                      printf '%%YAML 1.2\n'
                    with:
                      enabled: true
                      missing: null
                      quoted: 'false'
                      version: 10.0.x
            ...
            """;
        const string json = """
            {"jobs":{"verify":{"steps":[{"with":{"version":"10.0.x","quoted":"false","missing":null,"enabled":true},"run":"echo \"true\"\necho '# not a comment'\nprintf '%%YAML 1.2\\n'\n"}],"continue-on-error":false,"timeout-minutes":45,"runs-on":"ubuntu-24.04"}},"on":{"pull_request":{}}}
            """;

        JsonElement yamlTree = Parse(yaml);
        JsonElement jsonTree = Parse(json);
        using var expected = JsonDocument.Parse(json);

        await Assert.That(JsonElement.DeepEquals(element1: yamlTree, element2: expected.RootElement)).IsTrue();
        await Assert.That(JsonElement.DeepEquals(element1: yamlTree, element2: jsonTree)).IsTrue();
    }

    [Test]
    public async Task IntegersKeepTheirDecimalDigitsAndQuotedKeysStayOrdinal()
    {
        JsonElement doc = Parse("""
            VALUE: -90071992547409931234567890
            value: "00045"
            'true': 'null'
            """);

        await Assert.That(doc.GetProperty("VALUE").GetRawText()).IsEqualTo("-90071992547409931234567890");
        await Assert.That(doc.GetProperty("value").GetString()).IsEqualTo("00045");
        await Assert.That(doc.GetProperty("true").GetString()).IsEqualTo("null");
    }

    [Test]
    [Arguments("value: 1\n'value': 2", "workflow-duplicate-key")]
    [Arguments("""{"jobs":{"verify":{},"ver\u0069fy":{}}}""", "workflow-duplicate-key")]
    [Arguments("? [on, push]\n: true", "workflow-key")]
    [Arguments("true: value", "workflow-key")]
    [Arguments("123: value", "workflow-key")]
    [Arguments("<<: {permissions: write-all}", "workflow-key")]
    [Arguments("'<<': {}", "workflow-key")]
    [Arguments("jobs: &jobs {}", "workflow-node")]
    [Arguments("jobs: *jobs", "workflow-node")]
    [Arguments("jobs: !!str false", "workflow-node")]
    [Arguments("jobs: ! {}", "workflow-node")]
    [Arguments("%YAML 1.2\n---\njobs: {}", "workflow-directive")]
    [Arguments("%TAG !! tag:yaml.org,2002:\n---\njobs: {}", "workflow-directive")]
    [Arguments("%RESERVED example\n---\njobs: {}", "workflow-directive")]
    [Arguments("jobs: {}\n---\non: {}", "workflow-document")]
    [Arguments("- on", "workflow-root")]
    [Arguments("null", "workflow-root")]
    [Arguments("jobs: [", "workflow-document")]
    [Arguments("jobs: {}\0\npermissions: write-all", "workflow-encoding")]
    public async Task RejectsUnsupportedDocumentShapes(string text, string code)
    {
        await Assert.That(() => { _ = Parse(text); }).Throws<ReleaseException>().WithMessage(code);
    }

    [Test]
    [Arguments("")]
    [Arguments("True")]
    [Arguments("FALSE")]
    [Arguments("Null")]
    [Arguments("~")]
    [Arguments("yes")]
    [Arguments("on")]
    [Arguments("off")]
    [Arguments("014")]
    [Arguments("+14")]
    [Arguments("0xE")]
    [Arguments("0o16")]
    [Arguments("1_4")]
    [Arguments("1:14")]
    [Arguments("14.0")]
    [Arguments(".5")]
    [Arguments("14e0")]
    [Arguments(".INF")]
    [Arguments("2026-11-29")]
    public async Task RejectsPlainScalarsOutsideTheUnambiguousSchema(string value)
    {
        await Assert.That(() => { _ = Parse($"value: {value}"); }).Throws<ReleaseException>()
            .WithMessage("workflow-scalar");
    }

    [Test]
    public async Task RejectsOversizeInputBeforeReadingIt()
    {
        byte[] bytes = Encoding.UTF8.GetBytes($"value: '{new string('x', 256 * 1024)}'");

        await Assert.That(() => { _ = WorkflowDocument.Parse(bytes); }).Throws<ReleaseException>()
            .WithMessage("workflow-size");
    }

    [Test]
    public async Task RejectsNestingBeyondTheWorkflowBudget()
    {
        string text = $"value: {new string('[', 32)}null{new string(']', 32)}";

        await Assert.That(() => { _ = Parse(text); }).Throws<ReleaseException>()
            .WithMessage("workflow-depth");
    }

    [Test]
    public async Task RejectsInvalidUtf8InsteadOfReplacingBytes()
    {
        byte[] bytes = [.. "value: "u8, 0xc3, 0x28];

        await Assert.That(() => { _ = WorkflowDocument.Parse(bytes); }).Throws<ReleaseException>()
            .WithMessage("workflow-encoding");
    }

    private static JsonElement Parse(string text) => WorkflowDocument.Parse(Encoding.UTF8.GetBytes(text));
}

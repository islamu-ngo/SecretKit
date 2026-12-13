using System.Text;
using System.Text.Json;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Tests;

public sealed class WireUuidWriteTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task WritesPreserveCanonicalCaseAndRejectSurroundingWhitespace(bool optional)
    {
        const string lower = "abcdefab-abcd-4abc-8abc-abcdefabcdef";
        using var scope = new WireMaterialScope(32);
        var context = InfisicalManagementJsonContext.WithCustody(scope);
        string Encode(string value)
        {
            using var buffer = new MemoryStream();
            using (var writer = new Utf8JsonWriter(buffer))
            {
                if (optional) new WireOptionalUuidConverter().Write(writer, WireOptional<string>.From(value), context.Options);
                else new WireUuidStringConverter().Write(writer, value, context.Options);
            }
            return Encoding.UTF8.GetString(buffer.ToArray());
        }
        foreach (string value in new[] { lower, lower.ToUpperInvariant() })
            await Assert.That(Encode(value)).IsEqualTo("\"" + value + "\"");
        await Assert.That(() => Encode(" " + lower + " ")).Throws<JsonException>();
    }
}

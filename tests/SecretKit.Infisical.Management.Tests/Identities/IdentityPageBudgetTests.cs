using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Tests;

public sealed class IdentityPageBudgetTests
{
    [Test]
    [Arguments(1, "1", 1)]
    [Arguments(2, "2", 0)]
    [Arguments(1, "1.0", 0)]
    [Arguments(1001, "1001", 0)]
    public async Task PagePreflightRejectsWithoutConvertingAnyRow(int count, string total, int expectedReads)
    {
        const string org = "11111111-1111-4111-8111-111111111111";
        const string row = """{"orgId":"11111111-1111-4111-8111-111111111111","projectId":"opaque"}""";
        var counter = new CountingRow();
        using var scope = new WireMaterialScope(32);
        scope.Options.Converters.Add(counter);
        scope.Options.Converters.Add(new ListProjectMachineIdentitiesEvidence.Reader(offset: 0, limit: 1));
        var context = InfisicalManagementJsonContext.WithCustody(scope);
        using var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("{\"identities\":[" + string.Join(',', Enumerable.Repeat(row, count)) + "],\"totalCount\":" + total + "}")
        };
        var wire = await WireMaterialScope.ReadAsync(response, 1024 * 1024, context.ListProjectMachineIdentitiesEvidence, CancellationToken.None);
        await Assert.That(counter.Count).IsEqualTo(expectedReads);
        if (expectedReads == 0)
        {
            var rejection = await Assert.That(() => wire!.Body.Page(
                new() { Org = new(org), Project = new("opaque") }, static value => value.Name, 0, 1))
                .Throws<ManagementContractException>();
            await Assert.That(rejection!.Error.Code).IsEqualTo(SecretErrorCode.Unknown);
        }
    }

    private sealed class CountingRow : JsonConverter<CreateProjectMachineIdentityResultIdentity>
    {
        internal int Count { get; private set; }
        public override CreateProjectMachineIdentityResultIdentity Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
        {
            Count++;
            throw new JsonException();
        }
        public override void Write(Utf8JsonWriter writer, CreateProjectMachineIdentityResultIdentity value, JsonSerializerOptions options) =>
            throw new NotSupportedException();
    }
}

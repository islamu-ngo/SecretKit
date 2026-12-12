using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Tests;

public sealed class RuntimeCoordinateValidationTests
{
    [Test]
    [Arguments(" ")]
    [Arguments("client\u0085")]
    [Arguments("oversized")]
    public async Task InvalidUniversalClientCannotDispatch(string input)
    {
        string clientId = input == "oversized" ? new string('c', 1025) : input;
        using var wire = new FailureEvidenceTests.Wire(_ => throw new InvalidOperationException("Unexpected dispatch."));
        using var login = new InfisicalUniversalAuthentication(new("https://auth.test"),
            new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire) });
        using var material = SecretMaterial.FromText("login-canary");
        var receipt = login.CreateReceipt();

        await Assert.That(async () => await login.LoginAsync(clientId, material, receipt)).Throws<ArgumentException>();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(wire.Requests).IsEqualTo(0);
    }

    [Test]
    [Arguments(" ")]
    [Arguments("..")]
    [Arguments("bad\nname")]
    public async Task InvalidNativeTextCannotBecomeASelector(string input)
    {
        await Assert.That(() => new InfisicalEnvironmentAddress(projectId: "project", selector: input)).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalTagAddress(projectId: "project", selector: input)).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalSecretMetadata(input)).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalImportSource(environment: input, path: "/")).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalImportSource(environment: "dev", path: "/", sourceProjectId: input)).Throws<ArgumentException>();
    }

    [Test]
    public async Task FolderIdentityAndChildNameCannotBeInterchanged()
    {
        await Assert.That(() => new InfisicalFolderUpdate(id: "child", name: "name")).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalFolderUpdate(id: Phase5TestSupport.Id, name: "a/b")).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalFolderAddress(projectId: "project", environment: "dev",
            environmentId: "dev", parentPath: "/")).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalFolderAddress(projectId: "project", environment: "dev",
            environmentId: Phase5TestSupport.EnvironmentId, parentPath: "/", id: "child")).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalFolderAddress(projectId: "project", environment: "dev",
            environmentId: Phase5TestSupport.EnvironmentId, parentPath: "/", name: "a/b")).Throws<ArgumentException>();
    }

    [Test]
    public async Task MetadataAndConstraintBoundsApplyBeforeSerialization()
    {
        await Assert.That(() => new InfisicalSecretMetadata(new string('k', 256))).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalSecretMetadata(key: "key", value: new string('v', 1021))).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalTextConstraints(uniqueAcrossLastVersions: 0)).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalTextConstraints(uniqueAcrossLastVersions: 26)).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalTextConstraints(regexPattern: new string('x', 4097))).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalTextConstraints(requiredPrefix: "")).Throws<ArgumentException>();
        await Assert.That(() => new InfisicalTextConstraints(requiredSuffix: new string('x', 1025))).Throws<ArgumentException>();
    }

    [Test]
    public async Task InvalidOrganizationMutationFieldsCannotDispatch()
    {
        using var wire = new FailureEvidenceTests.Wire(_ => throw new InvalidOperationException("Unexpected dispatch."));
        await using var connection = Phase5TestSupport.Client(wire);
        var policy = new InfisicalPolicyClient(connection);
        var admin = new InfisicalNativeAuthority(connection.Authority, new Phase5TestSupport.Tokens("unused", forbidden: true), "project");
        var createEnvironment = new SecretReference(connection.Authority,
            new InfisicalEnvironmentAddress(projectId: "project", selector: "dev", InfisicalOrganizationSelector.Slug));
        var updateEnvironment = new SecretReference(connection.Authority,
            new InfisicalEnvironmentAddress(projectId: "project", selector: Phase5TestSupport.EnvironmentId));
        var createTag = new SecretReference(connection.Authority,
            new InfisicalTagAddress(projectId: "project", selector: "tag", InfisicalOrganizationSelector.Slug));
        var updateTag = new SecretReference(connection.Authority,
            new InfisicalTagAddress(projectId: "project", selector: Phase5TestSupport.Id));
        string name = new('n', 256);
        string oversizedSlug = new('s', 65);

        await Assert.That(async () => await policy.CreateEnvironmentAsync(createEnvironment, name,
            admin, connection.CreateReceipt(createEnvironment))).Throws<ArgumentException>();
        await Assert.That(async () => await policy.UpdateEnvironmentAsync(updateEnvironment, admin,
            connection.CreateReceipt(updateEnvironment), name)).Throws<ArgumentException>();
        await Assert.That(async () => await policy.UpdateEnvironmentAsync(updateEnvironment, admin,
            connection.CreateReceipt(updateEnvironment), slug: oversizedSlug)).Throws<ArgumentException>();
        await Assert.That(async () => await policy.CreateTagAsync(createTag, " ", admin,
            connection.CreateReceipt(createTag))).Throws<ArgumentException>();
        await Assert.That(async () => await policy.UpdateTagAsync(updateTag, slug: oversizedSlug, color: "#123456", admin,
            connection.CreateReceipt(updateTag))).Throws<ArgumentException>();
        await Assert.That(async () => await policy.UpdateTagAsync(updateTag, slug: "tag", color: " ", admin,
            connection.CreateReceipt(updateTag))).Throws<ArgumentException>();
        await Assert.That(wire.Requests).IsEqualTo(0);
    }

    [Test]
    [Arguments(" ", null)]
    [Arguments(null, "relative")]
    [Arguments(null, "/up/../other")]
    public async Task InvalidImportCoordinatesCannotDispatch(string? environment, string? path)
    {
        await Assert.That(() => new InfisicalImportSource(environment: environment ?? "dev", path: path ?? "/"))
            .Throws<ArgumentException>();
        using var wire = new FailureEvidenceTests.Wire(_ => throw new InvalidOperationException("Unexpected dispatch."));
        await using var connection = Phase5TestSupport.Client(wire);
        var target = ImportTarget(connection);
        var receipt = connection.CreateReceipt(target);
        var imports = new InfisicalImportClient(connection);

        await Assert.That(async () => await imports.UpdateImportAsync(target, Phase5TestSupport.Admin(connection), receipt,
            sourceEnvironment: environment, sourcePath: path)).Throws<ArgumentException>();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(wire.Requests).IsEqualTo(0);
    }

    [Test]
    [Arguments("source", "/shared", true)]
    [Arguments("other", "/shared", false)]
    [Arguments("source", "/other", false)]
    [Arguments("source", "relative", false)]
    public async Task ImportUpdateRequiresTheSelectedSource(string environment, string path, bool matches)
    {
        using var wire = new ImportReply(environment, path);
        await using var connection = Phase5TestSupport.Client(wire);
        var target = ImportTarget(connection);
        var receipt = connection.CreateReceipt(target);
        var result = await new InfisicalImportClient(connection).UpdateImportAsync(target, Phase5TestSupport.Admin(connection),
            receipt, sourceEnvironment: "source", sourcePath: "/shared");

        await Assert.That(wire.Environment).IsEqualTo("source");
        await Assert.That(wire.Path).IsEqualTo("/shared");
        await Assert.That(result.IsSuccess).IsEqualTo(matches);
        await Assert.That(receipt.Evidence).IsEqualTo(matches ? DispatchEvidence.Applied : DispatchEvidence.PossiblyDispatched);
        if (matches)
        {
            await Assert.That(result.Value.SourceEnvironment).IsEqualTo(wire.Environment);
            await Assert.That(result.Value.SourcePath).IsEqualTo(wire.Path);
        }
        else
            await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.UncertainResponse);
    }

    private static SecretReference ImportTarget(InfisicalConnection connection) => new(connection.Authority,
        new InfisicalImportAddress(projectId: "project", environment: "dev", folder: "/",
            folderId: Phase5TestSupport.Id, importId: Phase5TestSupport.OtherId));

    private sealed class ImportReply(string environment, string path) : HttpMessageHandler
    {
        internal string? Environment { get; private set; }
        internal string? Path { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            using var body = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(cancellationToken));
            var source = body.RootElement.GetProperty("import");
            Environment = source.GetProperty("environment").GetString();
            Path = source.GetProperty("path").GetString();
            return Phase5TestSupport.Json(200, new
            {
                message = "acknowledged",
                secretImport = new
                {
                    id = Phase5TestSupport.OtherId,
                    folderId = Phase5TestSupport.Id,
                    importEnv = new { id = Phase5TestSupport.EnvironmentId, name = "source", slug = environment },
                    importPath = path,
                    position = 1,
                    createdAt = Phase5TestSupport.Date,
                    updatedAt = Phase5TestSupport.Date,
                    isReplication = false,
                    isReplicationSuccess = true,
                    replicationStatus = "observed"
                }
            });
        }
    }
}

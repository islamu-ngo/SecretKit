using System.Collections;
using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Tests;

public sealed class PolicyInputTests
{
    [Test]
    [Arguments(InfisicalValidationClearFields.Description)]
    [Arguments(InfisicalValidationClearFields.Environment)]
    [Arguments(InfisicalValidationClearFields.KeyConstraints)]
    [Arguments(InfisicalValidationClearFields.ValueConstraints)]
    [Arguments((InfisicalValidationClearFields)16)]
    public async Task UnknownOrContradictoryClearsAreRejected(InfisicalValidationClearFields clear)
    {
        await Assert.That(() => new InfisicalValidationInput(description: "rule", environment: "dev",
            keyConstraints: new(1), valueConstraints: new(2), clear: clear)).Throws<ArgumentException>();
    }

    [Test]
    public async Task ClearingTheEnvironmentCannotExpandAuthorityThroughAPairedPathChange()
    {
        await using InfisicalConnection client = Phase5TestSupport.Client(new FolderBackend());
        var target = new SecretReference(client.Authority, new InfisicalValidationAddress("project",
            InfisicalValidationKind.StaticSecrets, ruleId: Phase5TestSupport.Id, environment: "dev", secretPath: "/"));
        MutationReceipt receipt = client.CreateReceipt(target);
        var authority = new InfisicalNativeAuthority(client.Authority,
            new Phase5TestSupport.Tokens("admin", forbidden: true), projectId: "project", environment: "dev");
        var input = new InfisicalValidationInput(secretPath: "/new", clear: InfisicalValidationClearFields.Environment);

        var result = await new InfisicalPolicyClient(client).UpdateValidationRuleAsync(target, input, authority, receipt);

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
    }

    [Test]
    public async Task ProviderSelectionFreezesTheValidatedObservation()
    {
        var providers = new ChangingList<InfisicalValidationProvider>(
            first: InfisicalValidationProvider.SqlDatabase, subsequent: (InfisicalValidationProvider)int.MaxValue);

        var input = new InfisicalValidationInput(providers: providers);

        await Assert.That(input.Providers!.Single()).IsEqualTo(InfisicalValidationProvider.SqlDatabase);
    }

    [Test]
    public async Task UnderreportedSelectionSizeCannotEnlargeARequest()
    {
        var providers = new ChangingList<InfisicalValidationProvider>(
            first: InfisicalValidationProvider.SqlDatabase, subsequent: InfisicalValidationProvider.Milvus, extra: true);
        await Assert.That(() => new InfisicalValidationInput(providers: providers)).Throws<ArgumentException>();

        await using InfisicalConnection client = Phase5TestSupport.Client(new FolderBackend());
        var target = new SecretReference(client.Authority, new InfisicalFolderAddress(
            projectId: "project", environment: "dev", Phase5TestSupport.EnvironmentId, parentPath: "/"));
        MutationReceipt receipt = client.CreateReceipt(target);
        var updates = new ChangingList<InfisicalFolderUpdate>(
            first: new(Phase5TestSupport.Id, name: "first"), subsequent: new(id: Phase5TestSupport.OtherId, name: "extra"), extra: true);
        var authority = new InfisicalNativeAuthority(client.Authority,
            new Phase5TestSupport.Tokens("admin", forbidden: true), "project");

        var result = await new InfisicalPolicyClient(client).UpdateFoldersAsync(target, updates, authority, receipt);

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
    }

    [Test]
    public async Task FolderMutationSendsTheSameSelectionThatPassedValidation()
    {
        var backend = new FolderBackend();
        await using InfisicalConnection client = Phase5TestSupport.Client(backend);
        var target = new SecretReference(client.Authority, new InfisicalFolderAddress(
            projectId: "project", environment: "dev", Phase5TestSupport.EnvironmentId, parentPath: "/"));
        var updates = new ChangingList<InfisicalFolderUpdate>(
            first: new(Phase5TestSupport.Id, name: "first"), subsequent: new(id: Phase5TestSupport.OtherId, name: "changed"));
        MutationReceipt receipt = client.CreateReceipt(target);

        var result = await new InfisicalPolicyClient(client).UpdateFoldersAsync(
            target, updates, Phase5TestSupport.Admin(client), receipt);

        await Assert.That(backend.FolderId).IsEqualTo(Phase5TestSupport.Id);
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Rejected);
    }

    private sealed class FolderBackend : HttpMessageHandler
    {
        internal string? FolderId { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            using var json = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(cancellationToken));
            FolderId = json.RootElement.GetProperty("folders")[0].GetProperty("id").GetString();
            return Phase5TestSupport.Json(403, new { });
        }
    }

    private sealed class ChangingList<T>(T first, T subsequent, bool extra = false) : IReadOnlyList<T>
    {
        private bool _observed;
        public int Count => 1;
        public T this[int index] => index == 0 ? first : throw new ArgumentOutOfRangeException(nameof(index));

        public IEnumerator<T> GetEnumerator()
        {
            T item = _observed ? subsequent : first;
            _observed = true;
            yield return item;
            if (extra) yield return subsequent;
        }

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }
}

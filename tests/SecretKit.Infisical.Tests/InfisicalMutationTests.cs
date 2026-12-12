using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Tests;

public sealed class InfisicalMutationTests
{
    [Test]
    public async Task ForeignReceiptIsRejectedBeforeCredentialAcquisition()
    {
        var backend = new Backend();
        await using var client = new InfisicalConnection(new Uri("https://infisical.test"),
            new UnavailableTokens(), new InfisicalNetworkOptions(), null, backend);
        SecretReference target = Target(client);
        var receipt = new MutationReceiptIssuer().Create(target);
        using SecretMaterial material = SecretMaterial.FromText(Material());

        SecretOutcome<InfisicalStaticChange> result = await new InfisicalSecretClient(client).CreateAsync(target, material, receipt);

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(backend.Committed.Task.IsCompleted).IsFalse();
    }

    private sealed class UnavailableTokens : IInfisicalTokenSource
    {
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Failure(new SecretError(SecretErrorCode.Denied)));
    }

    [Test]
    public async Task IssuedReceiptRejectsForeignWritersAndClients()
    {
        var backend = new Backend();
        await using InfisicalConnection owner = Client(backend);
        await using var other = new InfisicalConnection(new Uri("https://infisical.test"),
            new UnavailableTokens(), new InfisicalNetworkOptions(), null, new Backend());
        SecretReference target = Target(owner);
        MutationReceipt receipt = owner.CreateReceipt(target);
        var foreign = new MutationReceiptIssuer();

        await Assert.That(() => foreign.BeginDispatch(receipt, target)).Throws<InvalidOperationException>();
        await Assert.That(() => foreign.Record(receipt, DispatchEvidence.Applied)).Throws<InvalidOperationException>();
        await Assert.That(() => other.CreateReceipt(target)).Throws<ArgumentException>();
        using SecretMaterial material = SecretMaterial.FromText(Material());
        var rejected = await new InfisicalSecretClient(other).CreateAsync(Target(other), material, receipt);
        await Assert.That(rejected.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(backend.Committed.Task.IsCompleted).IsFalse();

        var accepted = await new InfisicalSecretClient(owner).CreateAsync(target, material, receipt);
        await Assert.That(accepted.IsSuccess).IsTrue();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
    }

    [Test]
    public async Task ConcurrentReceiptAttemptsProduceOneAppliedVersion()
    {
        var backend = new Backend();
        var tokens = new BarrierTokens();
        await using var client = new InfisicalConnection(new Uri("https://infisical.test"), tokens,
            new InfisicalNetworkOptions(), null, backend);
        SecretReference target = Target(client);
        MutationReceipt receipt = client.CreateReceipt(target);
        using SecretMaterial material = SecretMaterial.FromText(Material());
        Task<bool> first = AttemptAsync();
        Task<bool> second = AttemptAsync();
        await tokens.BothEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        tokens.Release.TrySetResult();

        bool[] outcomes = await Task.WhenAll(first, second);
        await Assert.That(outcomes.Count(success => success)).IsEqualTo(1);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        using SecretRead observed = (await new InfisicalSecretClient(client).ReadAsync(target)).Value;
        await Assert.That(observed.Observation.Version).IsEqualTo("1");
        await Assert.That(observed.Material.Reveal()).IsEqualTo(material.Reveal());

        async Task<bool> AttemptAsync()
        {
            try { return (await new InfisicalSecretClient(client).CreateAsync(target, material, receipt)).IsSuccess; }
            catch (InvalidOperationException) { return false; }
        }
    }

    private sealed class BarrierTokens : IInfisicalTokenSource
    {
        private int _entered;
        public TaskCompletionSource BothEntered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken)
        {
            if (Interlocked.Increment(ref _entered) == 2) BothEntered.TrySetResult();
            await Release.Task.WaitAsync(cancellationToken);
            return SecretOutcome<InfisicalAccessToken>.Success(new(SecretMaterial.FromText(Material())));
        }
    }

    [Test]
    [Arguments("secretKey", "\"foreign\"", SecretErrorCategory.Unknown)]
    [Arguments("secretKey", "\"KEY\"", SecretErrorCategory.Unknown)]
    [Arguments("workspace", "\"foreign\"", SecretErrorCategory.Unknown)]
    [Arguments("environment", "\"foreign\"", SecretErrorCategory.Unknown)]
    [Arguments("secretPath", "\"/foreign\"", SecretErrorCategory.Unknown)]
    [Arguments("type", "\"personal\"", SecretErrorCategory.Unknown)]
    [Arguments("version", "0", SecretErrorCategory.Unknown)]
    [Arguments("version", "-1", SecretErrorCategory.Unknown)]
    [Arguments("version", "1.0", SecretErrorCategory.Unknown)]
    [Arguments("version", "1e0", SecretErrorCategory.Unknown)]
    [Arguments("version", "2147483648", SecretErrorCategory.Unknown)]
    [Arguments("secretKey", null, SecretErrorCategory.Unknown)]
    [Arguments("workspace", null, SecretErrorCategory.Unknown)]
    [Arguments("environment", null, SecretErrorCategory.Unknown)]
    [Arguments("version", null, SecretErrorCategory.Unknown)]
    [Arguments("version", "\"1\"", SecretErrorCategory.Unknown)]
    [Arguments("secretPath", null, null)]
    [Arguments("type", null, null)]
    [Arguments("secretPath", "null", SecretErrorCategory.Unknown)]
    [Arguments("secretPath", "1", SecretErrorCategory.Unknown)]
    [Arguments("type", "null", SecretErrorCategory.Unknown)]
    [Arguments("type", "1", SecretErrorCategory.Unknown)]
    public async Task MutationEvidenceDistinguishesContradictionsFromMissingFields(
        string field, string? wireValue, SecretErrorCategory? expected)
    {
        JsonElement template = JsonSerializer.SerializeToElement(new
        {
            secretKey = "key",
            workspace = "project",
            environment = "env",
            secretPath = "/",
            type = "shared",
            version = 1
        });
        var fields = template.EnumerateObject().ToDictionary(property => property.Name,
            property => property.Value.Clone(), StringComparer.Ordinal);
        if (wireValue is null) fields.Remove(field);
        else
        {
            using var replacement = JsonDocument.Parse(wireValue);
            fields[field] = replacement.RootElement.Clone();
        }
        var backend = new Backend { MutationResponse = JsonSerializer.Serialize(new { secret = fields }) };
        await using InfisicalConnection client = Client(backend);
        SecretReference target = Target(client);
        var receipt = client.CreateReceipt(target);
        using SecretMaterial material = SecretMaterial.FromText(Material());
        var result = await new InfisicalSecretClient(client).CreateAsync(target, material, receipt);
        await Assert.That(result.Error?.Category).IsEqualTo(expected);
        await Assert.That(receipt.Evidence).IsEqualTo(expected == null
            ? DispatchEvidence.Applied : DispatchEvidence.PossiblyDispatched);
        // The backend committed once even when its response cannot prove the
        // selected effect. A read does not rewrite that receipt's evidence.
        using SecretRead read = (await new InfisicalSecretClient(client).ReadAsync(target)).Value;
        await Assert.That(read.Material.Reveal()).IsEqualTo(material.Reveal());
        await Assert.That((await new InfisicalSecretClient(client).CreateAsync(target, material, receipt)).Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task SelectedCreateAndUpdatePreserveBytesAndReturnObservedVersion(bool update)
    {
        string value = Material() + "\n\n";
        var backend = new Backend();
        await using InfisicalConnection client = Client(backend);
        SecretReference target = Target(client);
        var receipt = client.CreateReceipt(target);
        using SecretMaterial material = SecretMaterial.FromText(value);

        SecretOutcome<InfisicalStaticChange> result = update
            ? await new InfisicalSecretClient(client).UpdateValueAsync(target, material, receipt)
            : await new InfisicalSecretClient(client).CreateAsync(target, material, receipt);

        await Assert.That(result.Value.Disposition).IsEqualTo(InfisicalChangeDisposition.Applied);
        await Assert.That(result.Value.Version).IsEqualTo("1");
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        using SecretRead observed = (await new InfisicalSecretClient(client).ReadAsync(target)).Value;
        await Assert.That(observed.Material.Reveal()).IsEqualTo(value);
        await Assert.That(material.Reveal()).IsEqualTo(value);
        await Assert.That(JsonSerializer.Serialize(result).Contains(value, StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    public async Task CommittedLostResponseRemainsUnknownWithoutReplay()
    {
        var backend = new Backend { DropResponse = true };
        await using InfisicalConnection client = Client(backend);
        SecretReference target = Target(client);
        var receipt = client.CreateReceipt(target);
        string value = Material();
        using SecretMaterial material = SecretMaterial.FromText(value);

        SecretOutcome<InfisicalStaticChange> result = await new InfisicalSecretClient(client).CreateAsync(target, material, receipt);

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        using SecretRead observed = (await new InfisicalSecretClient(client).ReadAsync(target)).Value;
        await Assert.That(observed.Material.Reveal()).IsEqualTo(value);
        await Assert.That(observed.Observation.Version).IsEqualTo("1");
        SecretOutcome<InfisicalStaticChange> replay = await new InfisicalSecretClient(client).CreateAsync(target, material, receipt);
        await Assert.That(replay.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        using SecretRead unchanged = (await new InfisicalSecretClient(client).ReadAsync(target)).Value;
        await Assert.That(unchanged.Observation.Version).IsEqualTo("1");
    }

    [Test]
    public async Task DuplicateMutationResponseRetainsUncertaintyWithoutReplay()
    {
        var backend = new Backend { AmbiguousResponse = true };
        await using InfisicalConnection client = Client(backend);
        SecretReference target = Target(client);
        var receipt = client.CreateReceipt(target);
        using SecretMaterial material = SecretMaterial.FromText(Material());

        SecretOutcome<InfisicalStaticChange> result = await new InfisicalSecretClient(client).CreateAsync(target, material, receipt);

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That(() => result.Value).Throws<InvalidOperationException>();
        using SecretRead observed = (await new InfisicalSecretClient(client).ReadAsync(target)).Value;
        await Assert.That(observed.Material.Reveal()).IsEqualTo(material.Reveal());
        await Assert.That(observed.Observation.Version).IsEqualTo("1");

        SecretOutcome<InfisicalStaticChange> replay = await new InfisicalSecretClient(client).CreateAsync(target, material, receipt);

        await Assert.That(replay.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        using SecretRead unchanged = (await new InfisicalSecretClient(client).ReadAsync(target)).Value;
        await Assert.That(unchanged.Observation.Version).IsEqualTo("1");
    }

    [Test]
    public async Task SubmittedApprovalIsNotAppliedMaterial()
    {
        var backend = new Backend { Approval = true };
        await using InfisicalConnection client = Client(backend);
        SecretReference target = Target(client);
        var receipt = client.CreateReceipt(target);
        using SecretMaterial material = SecretMaterial.FromText(Material());

        SecretOutcome<InfisicalStaticChange> result = await new InfisicalSecretClient(client).UpdateValueAsync(target, material, receipt);

        await Assert.That(result.Value.Disposition).IsEqualTo(InfisicalChangeDisposition.SubmittedForApproval);
        await Assert.That(result.Value.Version is null).IsTrue();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Pending);
        await Assert.That((await new InfisicalSecretClient(client).ReadAsync(target)).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(JsonSerializer.Serialize(result.Value).Contains(result.Value.ApprovalId!, StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task DefiniteRejectionIsNotAnUnknownWriteAndCannotReuseItsReceipt(bool update)
    {
        var backend = new Backend { Reject = true };
        await using InfisicalConnection client = Client(backend);
        SecretReference target = Target(client);
        var receipt = client.CreateReceipt(target);
        using SecretMaterial material = SecretMaterial.FromText(Material());

        SecretOutcome<InfisicalStaticChange> result = update
            ? await new InfisicalSecretClient(client).UpdateValueAsync(target, material, receipt)
            : await new InfisicalSecretClient(client).CreateAsync(target, material, receipt);

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Rejected);
        await Assert.That(() => result.Value).Throws<InvalidOperationException>();
        await Assert.That((await new InfisicalSecretClient(client).ReadAsync(target)).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        SecretOutcome<InfisicalStaticChange> replay = await new InfisicalSecretClient(client).CreateAsync(target, material, receipt);
        await Assert.That(replay.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Rejected);
    }

    [Test]
    public async Task CancelBeforeDispatchDoesNotAcquireCredentialsOrChangeState()
    {
        var backend = new Backend();
        await using InfisicalConnection client = Client(backend);
        SecretReference target = Target(client);
        var receipt = client.CreateReceipt(target);
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        using SecretMaterial material = SecretMaterial.FromText(Material());

        await Assert.That(async () => await new InfisicalSecretClient(client).CreateAsync(target, material, receipt, cancellation.Token))
            .Throws<OperationCanceledException>();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That((await new InfisicalSecretClient(client).ReadAsync(target)).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
    }

    [Test]
    public async Task CancelAfterCommitPropagatesAndRetainsUncertainEffect()
    {
        var backend = new Backend { HoldResponse = true };
        await using InfisicalConnection client = Client(backend);
        SecretReference target = Target(client);
        var receipt = client.CreateReceipt(target);
        using var cancellation = new CancellationTokenSource();
        using SecretMaterial material = SecretMaterial.FromText(Material());
        Task<SecretOutcome<InfisicalStaticChange>> pending = new InfisicalSecretClient(client).CreateAsync(target, material, receipt, cancellation.Token).AsTask();
        await backend.Committed.Task.WaitAsync(TimeSpan.FromSeconds(5));

        cancellation.Cancel();

        await Assert.That(async () => await pending).Throws<OperationCanceledException>();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        using SecretRead observed = (await new InfisicalSecretClient(client).ReadAsync(target)).Value;
        await Assert.That(observed.Observation.Version).IsEqualTo("1");
        await Assert.That(observed.Material.Reveal()).IsEqualTo(material.Reveal());
        SecretOutcome<InfisicalStaticChange> replay = await new InfisicalSecretClient(client).CreateAsync(target, material, receipt);
        await Assert.That(replay.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        using SecretRead unchanged = (await new InfisicalSecretClient(client).ReadAsync(target)).Value;
        await Assert.That(unchanged.Observation.Version).IsEqualTo("1");
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task CancellationAtResponseEofPreservesAppliedSingleWriteEvidence(bool update)
    {
        using var cancellation = new CancellationTokenSource();
        using var backend = new Backend { AtResponseEof = cancellation.Cancel };
        await using InfisicalConnection client = Client(backend);
        SecretReference target = Target(client);
        var receipt = client.CreateReceipt(target);
        using SecretMaterial material = SecretMaterial.FromText(Material());

        await Assert.That(async () =>
        {
            _ = update
                ? await new InfisicalSecretClient(client).UpdateValueAsync(target, material, receipt, cancellation.Token)
                : await new InfisicalSecretClient(client).CreateAsync(target, material, receipt, cancellation.Token);
        }).Throws<OperationCanceledException>();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
    }

    [Test]
    public async Task VersionSelectorCannotPretendToBeAWritePrecondition()
    {
        var backend = new Backend();
        await using InfisicalConnection client = Client(backend);
        var target = new SecretReference(client.Authority, new InfisicalSecretAddress(projectId: "project", environment: "env", folder: "/", key: "key", 7));
        var receipt = client.CreateReceipt(target);
        using SecretMaterial material = SecretMaterial.FromText(Material());

        SecretOutcome<InfisicalStaticChange> result = await new InfisicalSecretClient(client).UpdateValueAsync(target, material, receipt);

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unsupported);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That((await new InfisicalSecretClient(client).ReadAsync(Target(client))).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
    }

    private static string Material() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    private static SecretReference Target(InfisicalConnection client) =>
        new(client.Authority, new InfisicalSecretAddress(projectId: "project", environment: "env", folder: "/", key: "key"));
    private static InfisicalConnection Client(Backend backend) =>
        new(new Uri("https://infisical.test"), new Tokens(), new InfisicalNetworkOptions(), null, backend);

    private sealed class Tokens : IInfisicalTokenSource
    {
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(new(SecretMaterial.FromText(Material()))));
        }
    }

    private sealed class Backend : HttpMessageHandler
    {
        private string? _value;
        private int _version;
        public bool DropResponse { get; init; }
        public bool Approval { get; init; }
        public bool HoldResponse { get; init; }
        public bool AmbiguousResponse { get; init; }
        public bool Reject { get; init; }
        public string? MutationResponse { get; init; }
        public Action? AtResponseEof { get; init; }
        public TaskCompletionSource Committed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _never = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            if (request.Method == HttpMethod.Get)
            {
                return _value is null ? Json(404, new { }) : Json(200, new
                {
                    secret = new { id = "resource", workspace = "project", environment = "env", secretPath = "/", type = "shared", _id = "resource", secretComment = "", createdAt = "2026-01-01T00:00:00Z", updatedAt = "2026-01-01T00:00:00Z", secretKey = "key", secretValue = _value, secretValueHidden = false, version = _version }
                });
            }

            await Assert.That(request.Options.TryGetValue(SecretKit.Internal.HttpOperationMetadata.Key, out var semantics) &&
                semantics == SecretOperationSemantics.MayMutate).IsTrue();
            using JsonDocument body = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(token));
            if (body.RootElement.GetProperty("projectId").GetString() != "project" ||
                body.RootElement.GetProperty("environment").GetString() != "env" ||
                body.RootElement.GetProperty("secretPath").GetString() != "/" ||
                !body.RootElement.GetProperty("skipMultilineEncoding").GetBoolean())
            {
                return Json(400, new { });
            }

            if (Reject)
            {
                return Json(403, new { });
            }

            if (Approval)
            {
                return Json(200, new { approval = new { id = Guid.NewGuid(), hasMerged = false } });
            }

            _value = body.RootElement.GetProperty("secretValue").GetString();
            _version++;
            Committed.TrySetResult();
            if (HoldResponse)
            {
                await _never.Task.WaitAsync(token);
            }

            if (DropResponse)
            {
                throw new HttpRequestException("Fixture response lost after commit.");
            }

            if (MutationResponse is { } response)
                return new(HttpStatusCode.OK)
                {
                    Content = new StringContent(response, Encoding.UTF8, "application/json")
                };

            if (AmbiguousResponse)
            {
                return new(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        """{"secret":{"secretKey":"other-key","secretKey":"key","workspace":"project","environment":"env","version":1}}""",
                        Encoding.UTF8, "application/json")
                };
            }

            var acknowledgement = new
            {
                secret = new { secretKey = "key", workspace = "project", environment = "env", version = _version }
            };
            return AtResponseEof is { } atEof
                ? new(HttpStatusCode.OK)
                {
                    Content = new StreamContent(new EofSignalStream(
                        JsonSerializer.SerializeToUtf8Bytes(acknowledgement), atEof))
                }
                : Json(200, acknowledgement);
        }

        private static HttpResponseMessage Json<T>(int status, T body) => new((HttpStatusCode)status)
        {
            Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json")
        };
    }

    private sealed class EofSignalStream(byte[] body, Action atEof) : MemoryStream(body, writable: false)
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int count = await base.ReadAsync(buffer, cancellationToken);
            if (count == 0) atEof();
            return count;
        }
    }
}

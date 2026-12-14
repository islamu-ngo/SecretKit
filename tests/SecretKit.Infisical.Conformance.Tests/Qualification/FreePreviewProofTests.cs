using System.Security.Cryptography;
using System.Text.Json;
using SecretKit.Release;
using SecretKit.TestFixtures;
using static SecretKit.Infisical.Conformance.Tests.FreePreviewProof;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class FreePreviewProofTests
{
    [Test]
    public async Task LedgerProtectsTheExactTargetWithoutCredentialFingerprints()
    {
        var selected = JsonSerializer.SerializeToElement(new { key = "alpha", token = "secret-canary" });
        var other = JsonSerializer.SerializeToElement(new { key = "beta", token = "secret-canary" });
        var fresh = JsonSerializer.SerializeToElement(new { key = "alpha", token = "new" });
        await Assert.That(Target("write-create", selected)).IsNotEqualTo(Target("write-create", other));
        await Assert.That(Target("write-create", selected)).IsNotEqualTo(Target("write-update", selected));
        await Assert.That(Target("write-create", selected)).IsEqualTo(Target("write-create", fresh));
    }

    [Test]
    [Arguments("edition")]
    [Arguments("deployment")]
    [Arguments("attempt")]
    [Arguments("unsigned")]
    [Arguments("observer")]
    [Arguments("expiry")]
    [Arguments("recreation")]
    [Arguments("write")]
    public async Task ForeignOrIncompleteOwnershipCannotStart(string fault)
    {
        using var fixture = new Fixture();
        var grant = fixture.Grant;
        grant = fault switch
        {
            "edition" => grant with { Edition = "enterprise" },
            "deployment" => grant with { Scope = Scope with { Deployment = "unknown" } },
            "attempt" => grant with { RequestSha256 = Hash(Request with { RunAttempt = 2 }) },
            "observer" => grant with { ObserverPublicKey = fixture.OwnerKey },
            "expiry" => grant with { ExpiresAt = DateTimeOffset.UtcNow },
            "recreation" => grant with { AllowRecreation = false },
            "write" => grant with { AllowWrites = false },
            _ => grant
        };
        fixture.Publish("grant", grant, owner: fault != "unsigned");
        await Assert.That(async () => await fixture.Reserve()).Throws<InvalidOperationException>();
        await Assert.That(File.Exists(fixture.PathFor("claim"))).IsFalse();
    }

    [Test]
    [Arguments(0)]
    [Arguments(180)]
    public async Task IntentDelayCannotAuthorizeAChildWithoutTheRemainingBudget(int secondsLeft)
    {
        using var fixture = new Fixture();
        var clock = new IntentClock(fixture.PathFor("smoke.intent"), TimeSpan.FromSeconds(secondsLeft));
        fixture.Publish("grant", fixture.Grant with { ExpiresAt = clock.Expiry }, owner: true);
        await using var claim = await fixture.Reserve(clock);
        claim.ValidateTargets(Fixture.Inputs());
        bool dispatched = false;
        var result = claim.ObserveAsync("smoke", Request with { Prerequisites = [] }, Fixture.Settings,
            (_, _, _) =>
            {
                dispatched = true;
                throw new InvalidOperationException();
            }, CancellationToken.None);
        await Assert.That(async () => await result).Throws<InvalidOperationException>();
        await Assert.That(File.Exists(fixture.PathFor("smoke.intent"))).IsTrue();
        await Assert.That(dispatched).IsFalse();
    }

    [Test]
    public async Task GrantExpiryCancelsDispatchedChildAndQuarantinesClaim()
    {
        using var fixture = new Fixture();
        var clock = new IntentClock(fixture.PathFor("smoke.intent"), TimeSpan.FromMinutes(5));
        fixture.Publish("grant", fixture.Grant with { ExpiresAt = clock.Expiry }, owner: true);
        await using var claim = await fixture.Reserve(clock);
        claim.ValidateTargets(Fixture.Inputs());
        var result = claim.ObserveAsync("smoke", Request with { Prerequisites = [] }, Fixture.Settings,
            (_, _, token) =>
            {
                clock.Fire();
                token.ThrowIfCancellationRequested();
                throw new InvalidOperationException();
            }, CancellationToken.None);
        await Assert.That(async () => await result).Throws<OperationCanceledException>();
        await Assert.That(File.Exists(fixture.PathFor("complete"))).IsFalse();
        await Assert.That(async () => await fixture.Reserve(clock)).Throws<IOException>();
    }

    private sealed class IntentClock(string path, TimeSpan remaining) : TimeProvider
    {
        internal DateTimeOffset Expiry { get; } = DateTimeOffset.UnixEpoch.AddDays(1);
        internal Action Fire { get; private set; } = () => throw new InvalidOperationException();
        public override DateTimeOffset GetUtcNow() => Expiry - (File.Exists(path) ? remaining : TimeSpan.FromMinutes(5));
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            if (dueTime == Expiry - GetUtcNow()) Fire = () => callback(state);
            return base.CreateTimer(callback, state, dueTime: Timeout.InfiniteTimeSpan, period: Timeout.InfiniteTimeSpan);
        }
    }

    [Test]
    public async Task ConcurrentOwnersAndRestartCannotAdoptClaimedFixture()
    {
        using var fixture = new Fixture();
        fixture.Publish("grant", fixture.Grant, owner: true);
        var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task<bool> Compete()
        {
            await start.Task;
            try
            {
                await using var claim = await fixture.Reserve();
                return true;
            }
            catch (IOException) { return false; }
        }
        var competing = new[] { Compete(), Compete() };
        start.SetResult();
        await Assert.That((await Task.WhenAll(competing)).Count(success => success)).IsEqualTo(1);
        await Assert.That(async () => await fixture.Reserve()).Throws<IOException>();
        await Assert.That(File.Exists(fixture.PathFor("complete"))).IsFalse();
    }

    [Test]
    [Arguments("valid")]
    [Arguments("actor")]
    [Arguments("issuer")]
    [Arguments("substituted")]
    [Arguments("controlled")]
    [Arguments("truncated")]
    [Arguments("duplicate")]
    [Arguments("reordered")]
    [Arguments("witness")]
    [Arguments("child")]
    [Arguments("after-send")]
    [Arguments("before-send")]
    public async Task IndependentReceiptBindsEveryChildCaseAndQuarantinesLoss(string fault)
    {
        using var fixture = new Fixture();
        fixture.Publish("grant", fixture.Grant, owner: true);
        await using var claim = await fixture.Reserve();
        claim.ValidateTargets(Fixture.Inputs());
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        if (fault == "before-send") cancellation.Cancel();
        var measured = claim.ObserveAsync("smoke", Request with { Prerequisites = [] }, Fixture.Settings,
            async (child, _, token) =>
            {
                string intent = Manifest.Hash(await File.ReadAllBytesAsync(fixture.PathFor("smoke.intent"), token));
                var observations = child.Expected.Select(definition => new Observation(DefinitionSha256: Hash(definition),
                    Kind: definition.ObservationKind!, ReadingSha256: Hash(Guid.NewGuid()))).ToArray();
                var evidence = new Witness
                {
                    IntentSha256 = intent,
                    Observer = Scope.ObserverIdentity,
                    Actor = Scope.RuntimeIdentity,
                    Cases = observations,
                    Lifetime = null,
                    Revision = Smoke,
                    Denied = null
                };
                evidence = fault switch
                {
                    "actor" => evidence with { Actor = Scope.ObserverIdentity },
                    "issuer" => evidence with { Observer = Scope.SetupIdentity },
                    "substituted" => evidence with { IntentSha256 = Hash("another-job") },
                    "controlled" => evidence with { Cases = [observations[0] with { Kind = "controlled-fault" }, observations[1]] },
                    "truncated" => evidence with { Cases = [observations[0]] },
                    "duplicate" => evidence with { Cases = [observations[0], observations[1] with { ReadingSha256 = observations[0].ReadingSha256 }] },
                    "reordered" => evidence with { Cases = [observations[1], observations[0]] },
                    _ => evidence
                };
                if (fault == "after-send") cancellation.Cancel();
                fixture.Publish("smoke.witness", evidence, owner: fault == "witness");
                var now = DateTimeOffset.UtcNow;
                return new()
                {
                    StartedAt = now,
                    CompletedAt = now,
                    Policy = child.Policy,
                    Purpose = child.Purpose,
                    Provider = child.Provider,
                    Kind = child.Kind,
                    Platform = child.Platform,
                    Version = child.Version,
                    SourceCommit = child.SourceCommit,
                    ScopeSha256 = child.ScopeSha256,
                    RunId = child.RunId,
                    RunAttempt = child.RunAttempt,
                    JobId = child.JobId,
                    Installation = new(OperatingSystem: "linux", Architecture: "x64", Framework: "net10.0"),
                    Prerequisites = [],
                    Cases = child.Expected.Select(d => new NativeCaseResult
                    {
                        Scope = d.Key.Scope,
                        Provider = d.Key.Provider,
                        Operation = d.Key.Operation,
                        Variant = d.Key.Variant,
                        Case = d.Key.Case,
                        Passed = true,
                        ReasonCode = "observed",
                        EffectObserved = true,
                        ObservationKind = d.ObservationKind,
                        WitnessSha256 = fault == "child" ? Hash("self") : null
                    }).ToArray()
                };
            }, cancellation.Token);
        if (fault == "valid")
        {
            var result = await measured;
            await Assert.That(result.Cases.All(c => c.FixtureSha256 == fixture.Grant.FixtureSha256 &&
                Manifest.IsHash(c.WitnessSha256!))).IsTrue();
            await Assert.That(async () => await claim.CompleteAsync(cancellation.Token)).Throws<InvalidOperationException>();
        }
        else if (fault is "after-send" or "before-send")
            await Assert.That(async () => await measured).Throws<OperationCanceledException>();
        else
            await Assert.That(async () => await measured).Throws<InvalidOperationException>();
        await Assert.That(File.Exists(fixture.PathFor("smoke.intent"))).IsEqualTo(fault != "before-send");
        await Assert.That(File.Exists(fixture.PathFor("complete"))).IsFalse();
        await Assert.That(async () => await fixture.Reserve()).Throws<IOException>();
    }

    [Test]
    [Arguments("valid")]
    [Arguments("unknown-precision")]
    [Arguments("unknown-skew")]
    [Arguments("future")]
    [Arguments("unbounded")]
    [Arguments("late")]
    [Arguments("inconsistent")]
    [Arguments("reset")]
    [Arguments("unarmed")]
    [Arguments("unrelated-issuance")]
    [Arguments("missing")]
    [Arguments("early-expiry")]
    public async Task FiniteRenewalKeepsItsOriginalAge(string fault)
    {
        var start = DateTimeOffset.UnixEpoch;
        var local = new NativeLifetimeObservation
        {
            IssuanceSha256 = Hash("issued"),
            RequestStartedAt = start,
            ReplyAt = start.AddSeconds(1),
            ExpiresAt = start.AddSeconds(10),
            RenewedExpiresAt = start.AddSeconds(15),
            ExpiryObservedAt = start.AddSeconds(15),
            MaximumTtlSeconds = 15
        };
        var witness = new Lifetime
        {
            IssuanceSha256 = Hash("issued"),
            ArmedAt = start.AddSeconds(-1),
            IssuedAt = start.AddMilliseconds(200),
            RenewedAt = start.AddSeconds(6),
            ExpiredAt = start.AddSeconds(15).AddMilliseconds(200),
            TtlSeconds = 10,
            MaximumTtlSeconds = 15,
            PrecisionMilliseconds = 50,
            SkewMilliseconds = 50
        };
        witness = fault switch
        {
            "unknown-precision" => witness with { PrecisionMilliseconds = 0 },
            "unknown-skew" => witness with { SkewMilliseconds = -1 },
            "future" => witness with { IssuedAt = start.AddSeconds(2) },
            "unbounded" => witness with { SkewMilliseconds = int.MaxValue },
            "late" => witness with { RenewedAt = start.AddSeconds(11) },
            "inconsistent" => witness with { MaximumTtlSeconds = 16 },
            "unarmed" => witness with { ArmedAt = start.AddMilliseconds(1) },
            "unrelated-issuance" => witness with { IssuanceSha256 = Hash("other") },
            "missing" => witness with { IssuanceSha256 = "" },
            "early-expiry" => witness with { ExpiredAt = start.AddSeconds(14) },
            _ => witness
        };
        if (fault == "reset") local = local with { RenewedExpiresAt = start.AddSeconds(16) };
        if (fault == "valid") VerifyLifetime(local, witness, start.AddSeconds(16));
        else await Assert.That(() => VerifyLifetime(local, witness, start.AddSeconds(16))).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("valid")]
    [Arguments("uncertain")]
    [Arguments("identity")]
    [Arguments("unchanged")]
    [Arguments("concurrent")]
    [Arguments("copied")]
    [Arguments("pin")]
    [Arguments("inventory")]
    [Arguments("recreated")]
    [Arguments("substituted-prior")]
    [Arguments("replacement")]
    [Arguments("wrong-challenge")]
    public async Task ReadbackRequiresDistinctRevisionAndOwnedRecreation(string fault)
    {
        var creation = new Revision
        {
            ResourceSha256 = Hash("initial"),
            PreviousResourceSha256 = Hash("initial"),
            Version = 1,
            PreviousVersion = 0,
            Receipt = "Applied",
            ChangedMaterial = true,
            PriorVersionRead = true,
            MetadataOnly = true
        };
        var update = creation with { Version = 2, PreviousVersion = 1 };
        update = fault switch
        {
            "uncertain" => update with { Receipt = "PossiblyDispatched" },
            "identity" => update with { ResourceSha256 = Hash("other") },
            "unchanged" => update with { Version = 1 },
            "concurrent" => update with { Version = 3 },
            "copied" => update with { ChangedMaterial = false },
            "pin" => update with { PriorVersionRead = false },
            "inventory" => update with { MetadataOnly = false },
            _ => update
        };
        if (fault == "valid") VerifyRevision("write-update", revision: update, creation);
        else if (fault is "substituted-prior" or "replacement" or "wrong-challenge")
        {
            string challenge = Hash("challenge");
            var replacement = update with
            {
                ResourceSha256 = Hash("replacement"),
                Version = 1,
                ChangedMaterial = false,
                RecreatedUseSha256 = fault == "wrong-challenge" ? Hash("foreign") : challenge,
                PreviousResourceSha256 = fault == "substituted-prior" ? Hash("unrelated") : creation.ResourceSha256
            };
            if (fault == "replacement") VerifyRevision("recreation", revision: replacement, creation, challenge);
            else await Assert.That(() => VerifyRevision("recreation", revision: replacement, creation, challenge)).Throws<InvalidOperationException>();
        }
        else if (fault == "recreated")
            await Assert.That(() => VerifyRevision("recreation", revision: update, creation)).Throws<InvalidOperationException>();
        else await Assert.That(() => VerifyRevision("write-update", revision: update, creation)).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("write-update")]
    [Arguments("recreation")]
    public async Task SubstitutedDisposableTargetFailsBeforeDispatch(string stage)
    {
        using var fixture = new Fixture();
        var grant = fixture.Grant;
        var selected = Fixture.Inputs(stage);
        grant.Targets[Array.IndexOf(NativeInfrastructureTests.Order, stage)] = Target(stage, selected.GetProperty(stage));
        fixture.Publish("grant", grant, owner: true);
        await using var claim = await fixture.Reserve();
        await Assert.That(() => claim.ValidateTargets(selected)).Throws<InvalidOperationException>();
        await Assert.That(File.Exists(fixture.PathFor("smoke.intent"))).IsFalse();
    }

    [Test]
    [Arguments("valid")]
    [Arguments("unfenced")]
    [Arguments("uncertain")]
    [Arguments("missing")]
    [Arguments("foreign")]
    [Arguments("reused")]
    [Arguments("setup")]
    [Arguments("prerequisite")]
    public async Task CleanupFencesBothResourcesAndConfirmsEffectivePrerequisites(string fault)
    {
        var created = Smoke with { ResourceSha256 = Hash("new") };
        var replacement = Smoke with { ResourceSha256 = Hash("replacement") };
        var cleanup = new Cleanup
        {
            IntentSha256 = Hash("intent"),
            Observer = Scope.ObserverIdentity,
            Setup = Scope.SetupIdentity,
            ResourceSha256 = created.ResourceSha256,
            ReplacementSha256 = replacement.ResourceSha256,
            Fenced = true,
            Removed = true,
            Prerequisites = Request.Prerequisites.Select(p =>
                new NativePrerequisiteResult(p.Provider, p.Scope, p.Prerequisite, Confirmed: true)).ToArray()
        };
        cleanup = fault switch
        {
            "unfenced" => cleanup with { Fenced = false },
            "uncertain" => cleanup with { Removed = false },
            "missing" => cleanup with { ReplacementSha256 = "" },
            "foreign" => cleanup with { ResourceSha256 = Hash("other") },
            "reused" => cleanup with { ReplacementSha256 = created.ResourceSha256 },
            "setup" => cleanup with { Setup = Scope.ObserverIdentity },
            "prerequisite" => cleanup with { Prerequisites = cleanup.Prerequisites[1..] },
            _ => cleanup
        };
        void Check() => VerifyCleanup(Request, Scope, cleanup, Hash("intent"), created, replacement);
        if (fault == "valid") Check();
        else await Assert.That(Check).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("valid")]
    [Arguments("extended")]
    [Arguments("foreign")]
    [Arguments("changed")]
    [Arguments("released")]
    public async Task RejectedRenewalCannotExtendOrReplaceTheDeniedToken(string fault)
    {
        var expires = DateTimeOffset.UnixEpoch.AddHours(1);
        string challenge = Hash("challenge");
        var evidence = new DeniedLifetime
        {
            DeniedUseSha256 = challenge,
            ExpiresBefore = expires,
            ExpiresAfter = expires,
            SameIssuance = true,
            RenewalRejected = true
        };
        evidence = fault switch
        {
            "extended" => evidence with { ExpiresAfter = expires.AddSeconds(1) },
            "foreign" => evidence with { DeniedUseSha256 = Hash("foreign") },
            "changed" => evidence with { SameIssuance = false },
            "released" => evidence with { RenewalRejected = false },
            _ => evidence
        };
        void Check() => VerifyDenied(challenge, evidence, DateTimeOffset.UnixEpoch);
        if (fault == "valid") Check();
        else await Assert.That(Check).Throws<InvalidOperationException>();
    }

    private static readonly Revision Smoke = new()
    {
        ResourceSha256 = Hash("sample"),
        PreviousResourceSha256 = "",
        Version = 1,
        PreviousVersion = 0,
        Receipt = "Observed",
        ChangedMaterial = false,
        PriorVersionRead = false,
        MetadataOnly = true
    };

    private static readonly NativeProviderScope Scope = new()
    {
        Provider = "Infisical",
        Label = "free",
        Deployment = "disposable",
        ApiVersion = "v4",
        RuntimeIdentity = "runtime",
        ObserverIdentity = "observer",
        DeniedIdentity = "denied",
        AdministrativeIdentity = "writer",
        SetupIdentity = "setup"
    };

    private static readonly NativeRunRequest Request = new()
    {
        Policy = "infisical-free-preview",
        Purpose = "release-observation",
        Provider = "Infisical",
        Kind = "native-operations",
        Platform = "linux-x64-net10.0",
        Version = "0.1.0-preview.1",
        SourceCommit = new string('b', 40),
        ScopeSha256 = Hash("scope"),
        RunId = 1,
        RunAttempt = 1,
        JobId = 2,
        Scopes = [Scope],
        Expected = new[] { "selected-contract", "independent-effect" }.Select(item =>
            new NativeCaseDefinition(new NativeCaseKey
            {
                Provider = "Infisical",
                Scope = "free",
                Operation = "i.runtime.InfisicalClient.ReadAsync",
                Variant = "latest.Raw.direct",
                Case = item
            }, "read")
            { ObservationKind = "real-provider" }).ToArray(),
        Prerequisites = Enumerable.Range(start: 1, count: 8).Select(i => new NativePrerequisiteKey(Provider: "Infisical", Scope: "free", Prerequisite: $"item-{i}")).ToArray()
    };

    private sealed class Fixture : IDisposable
    {
        private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory("preview-proof-");
        private readonly ECDsa owner = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private readonly ECDsa observer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        internal static JsonElement Settings => JsonSerializer.SerializeToElement(new { stage = "smoke", input = Inputs().GetProperty("smoke") });
        internal static JsonElement Inputs(string? substituted = null) =>
            JsonSerializer.SerializeToElement(NativeInfrastructureTests.Order.ToDictionary(stage => stage, stage => new
            {
                origin = "https://local.invalid",
                projectId = stage == "denied" ? "foreign" : "p",
                environment = "e",
                folder = "/f",
                key = stage == substituted ? "unexpected" :
                    stage.StartsWith("write-", StringComparison.Ordinal) ? "write" : "k",
                version = 1,
                previousVersion = stage == "write-update" ? 1 : 0,
                value = stage,
                expectedSha256 = Hash("sample")
            }));
        internal string OwnerKey => Convert.ToBase64String(owner.ExportSubjectPublicKeyInfo());
        private string ObserverKey => Convert.ToBase64String(observer.ExportSubjectPublicKeyInfo());
        internal Allocation Grant => new()
        {
            RequestSha256 = Hash(Request),
            Scope = Scope,
            FixtureSha256 = Hash("fixture"),
            Edition = "self-hosted-free",
            ObserverPublicKey = ObserverKey,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(15),
            AllowWrites = true,
            AllowRecreation = true,
            Targets = NativeInfrastructureTests.Order.Select(stage =>
                Target(stage, stage is "controlled" or "local-refusal" ? JsonSerializer.SerializeToElement(new { }) :
                    Inputs().GetProperty(stage))).ToArray()
        };

        internal string PathFor(string suffix) => Path.Combine(directory.FullName, $"{Grant.FixtureSha256}.{suffix}");

        internal void Publish<T>(string suffix, T value, bool owner)
        {
            byte[] data = JsonSerializer.SerializeToUtf8Bytes(value, NativeRunProtocol.JsonOptions);
            byte[] signature = (owner ? this.owner : observer).SignData(data, HashAlgorithmName.SHA256);
            File.WriteAllBytes(PathFor(suffix), JsonSerializer.SerializeToUtf8Bytes(new { data, signature }));
        }

        internal Task<FreePreviewProof> Reserve(TimeProvider? time = null) => ReserveAsync(Request, Scope,
            JsonSerializer.SerializeToElement(new
            {
                ledgerDirectory = directory.FullName,
                fixtureSha256 = Grant.FixtureSha256,
                ownerPublicKey = OwnerKey,
                observerPublicKey = ObserverKey
            }), CancellationToken.None, time);

        public void Dispose()
        {
            owner.Dispose();
            observer.Dispose();
            directory.Delete(recursive: true);
        }
    }
}

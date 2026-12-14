using System.Text.Json;
using SecretKit.Release;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class NativeInfrastructureTests
{
    [Test]
    public async Task MissingSelectedRoleFailsWithoutConstructingRemoteClients()
    {
        using JsonDocument settings = JsonDocument.Parse("""{"origin":"https://fixture.infisical.invalid","families":{}}""");
        await Assert.That(() => NativeEnvironment.Create(settings.RootElement)).Throws<InvalidOperationException>();
    }

    [Test]
    public async Task ExactInventoryRegistersEveryInfisicalCase()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        byte[] bytes = await File.ReadAllBytesAsync(Path.Combine(root,
            "docs/internal/releases/admission/infisical.json"));
        AdmissionInventory inventory = Manifest.Parse<AdmissionInventory>(bytes);
        NativeCaseDefinition[] expected = inventory.Operations.SelectMany(operation =>
            operation.Variants.SelectMany(variant => operation.RequiredCases.Select(requiredCase =>
                new NativeCaseDefinition(new()
                {
                    Provider = "Infisical",
                    Operation = operation.Id,
                    Variant = variant,
                    Scope = "offline",
                    Case = requiredCase
                },
                    operation.Member)))).ToArray();
        using JsonDocument settings = JsonDocument.Parse("""
            {"origin":"https://fixture.infisical.invalid","setup":"offline-setup","runtime":"offline-runtime",
             "denied":"offline-denied","administrative":"offline-admin","observer":"offline-observer","families":{}}
            """);
        using NativeEnvironment environment = NativeEnvironment.Create(settings.RootElement);
        var registry = new NativeCaseRegistry();

        InfisicalNativeCases.Register(registry, environment, expected);

        registry.ValidateAgainst(expected);
        await Assert.That(expected.Length).IsGreaterThan(0);
        string[] missing = expected.Where(d => registry.Find(d.Key) is null)
            .GroupBy(d => d.Key.Operation).Select(rows => $"{rows.Key} ({rows.Count()})").ToArray();
        if (missing.Length != 0)
            throw new InvalidOperationException($"Unregistered Infisical cases: {string.Join(", ", missing)}");
    }

    [Test]
    public async Task PrepareInstalledConsumerWithoutCredentials()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        await NativeConsumerLauncher.PrepareProducerAsync(root, CancellationToken.None);
    }

    [Test]
    public async Task InstalledNativeCasesRequireOwnedGateInputs()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        var report = await NativeConsumerLauncher.RunFromEnvironmentAsync(root, provider: "Infisical",
            CancellationToken.None, PreviewAsync);
        await Assert.That(report.Discovered).IsGreaterThan(0);
        await Assert.That(report.ExitCode).IsEqualTo(0).Because("Native gate failed; protected diagnostics withheld.");
        await Assert.That(report.Failed).IsEqualTo(0);
    }

    internal static string[] Order { get; } =
    [
        "smoke", "denied", "controlled", "lifetime", "auth-denied", "local-refusal",
        "write-denied", "write-create", "write-update", "recreation"
    ];

    internal static string StageFor(NativeCaseDefinition definition)
    {
        var key = definition.Key;
        if (definition.ObservationKind == "controlled-fault") return "controlled";
        if (definition.ObservationKind == "local-refusal") return "local-refusal";
        if (definition.ObservationKind != "real-provider") throw new InvalidOperationException("preview-kind");
        bool denied = key.Case == "denied-authority";
        return key.Operation switch
        {
            "i.runtime.InfisicalClient.CreateAsync" => denied ? "write-denied" : "write-create",
            "i.runtime.InfisicalClient.UpdateValueAsync" => denied ? "write-denied" : "write-update",
            "i.runtime.InfisicalMutationOperation.ExecuteAsync" => denied ? "write-denied" :
                key.Variant == "create.shared.raw.unversioned" ? "write-create" : "write-update",
            "i.runtime.InfisicalPeriodicTokenSession.GetTokenAsync" or
            "i.runtime.InfisicalPeriodicTokenSession.RenewAsync" => denied ? "denied" : "lifetime",
            "i.runtime.InfisicalUniversalAuthentication.LoginAsync" or
            "i.runtime.InfisicalRuntimeSession.OpenUniversalAsync" or
            "i.runtime.InfisicalRuntimeSession.EnsureAuthenticatedAsync" => denied ? "auth-denied" : "lifetime",
            "i.runtime.InfisicalClient.ReadAsync" or "i.runtime.InfisicalClient.ReadNativeAsync" or
            "i.runtime.InfisicalClient.InspectAsync" or "i.runtime.InfisicalSecretScope.ReadAsync" or
            "i.runtime.InfisicalSecretScope.InspectAsync" or "i.runtime.InfisicalSecretScope.GetSecretAsync" =>
                denied ? "denied" : key.Case == "resource-recreation" ? "recreation" : "smoke",
            _ => throw new InvalidOperationException("preview-operation")
        };
    }

    private static async Task<NativeRunResult> PreviewAsync(NativeRunRequest request, JsonElement settings,
        Func<NativeRunRequest, JsonElement, CancellationToken, Task<NativeRunResult>> runChild, CancellationToken token)
    {
        request.Validate();
        if (request.Policy != ReleaseProfile.Preview ||
            !request.Scopes.Select(s => s.Label).ToHashSet(StringComparer.Ordinal)
                .SetEquals(settings.EnumerateObject().Select(p => p.Name)))
            throw new InvalidOperationException("preview-scope");
        var started = DateTimeOffset.UtcNow;
        NativeRunResult? first = null;
        var results = new Dictionary<NativeCaseKey, NativeCaseResult>();
        foreach (var scope in request.Scopes)
        {
            JsonElement selected = settings.GetProperty(scope.Label);
            var cases = request.Expected.Where(d => d.Key.Scope == scope.Label).ToLookup(StageFor);
            if (cases.Count != Order.Length ||
                !selected.EnumerateObject().Select(p => p.Name).ToHashSet(StringComparer.Ordinal)
                    .SetEquals(Order.Except(["controlled", "local-refusal"]).Append("proof")))
                throw new InvalidOperationException("preview-stages");
            await using var proof = await FreePreviewProof.ReserveAsync(request, scope, selected.GetProperty("proof"), token);
            proof.ValidateTargets(selected);
            foreach (string stage in Order)
            {
                var child = request with { Scopes = [scope], Expected = cases[stage].ToArray(), Prerequisites = [] };
                child.Validate();
                JsonElement input = stage is "controlled" or "local-refusal"
                    ? JsonSerializer.SerializeToElement(new { }) : selected.GetProperty(stage);
                var measured = await proof.ObserveAsync(stage, child, JsonSerializer.SerializeToElement(new { stage, input }),
                    runChild, token);
                first ??= measured;
                if (first.Installation != measured.Installation || measured.Cases.Length != child.Expected.Length)
                    throw new InvalidOperationException("preview-child");
                for (int i = 0; i < child.Expected.Length; i++)
                    results.Add(child.Expected[i].Key, measured.Cases[i]);
            }
            await proof.CompleteAsync(token);
        }

        // Only the independent observer can confirm prerequisites and cleanup.
        return first! with
        {
            StartedAt = started,
            CompletedAt = DateTimeOffset.UtcNow,
            LifetimeObservation = null,
            DeniedUseSha256 = null,
            RecreatedUseSha256 = null,
            Cases = request.Expected.Select(d => results[d.Key]).ToArray(),
            Prerequisites = request.Prerequisites.Select(p =>
                new NativePrerequisiteResult(p.Provider, p.Scope, p.Prerequisite, Confirmed: true)).ToArray()
        };
    }
}

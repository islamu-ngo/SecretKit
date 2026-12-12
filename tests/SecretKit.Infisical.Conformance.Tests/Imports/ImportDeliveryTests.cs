using SecretKit.Core;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class ImportDeliveryTests
{
    [Test]
    public async Task NativeImportsAndReferencesAreDeliveredOnlyThroughFreshSelectedRuntimeReads() =>
        await IdentitySetupTests.RunAsync(OwnedConformanceScenario.ImportDelivery);

    internal static async Task VerifyAsync(Uri origin, IInfisicalTokenSource adminTokens,
        IInfisicalTokenSource runtimeTokens, IInfisicalTokenSource deniedTokens, string project,
        CancellationToken cancellationToken, OwnedConformanceScenario scenario = OwnedConformanceScenario.ImportDelivery)
    {
        var network = new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = true };
        await using var admin = new InfisicalConnection(origin, adminTokens, network);
        var adminImports = new InfisicalImportClient(admin);
        await using var runtime = new InfisicalConnection(origin, runtimeTokens, network);
        var runtimeSecrets = new InfisicalSecretClient(runtime);
        await using var denied = new InfisicalConnection(origin, deniedTokens, network);
        var deniedSecrets = new InfisicalSecretClient(denied);
        var administrative = new InfisicalNativeAuthority(admin.Authority, adminTokens, project);
        var dev = await Environment("dev");
        var prod = await Environment("prod");
        var first = await Folder(environment: "dev", environmentId: dev.Id, name: "sdk-source-first");
        var second = await Folder(environment: "dev", environmentId: dev.Id, name: "sdk-source-second");
        var destination = await Folder(environment: "prod", environmentId: prod.Id, name: "sdk-destination");
        using var firstValue = SecretMaterial.FromText("first-" + Guid.NewGuid().ToString("N"));
        using var secondValue = SecretMaterial.FromText("second-" + Guid.NewGuid().ToString("N"));
        using var localValue = SecretMaterial.FromText("local-" + Guid.NewGuid().ToString("N"));
        const string key = "SDK_IMPORTED_VALUE";
        await Write(environment: "dev", path: "/sdk-source-first", name: key, firstValue);
        await Write(environment: "dev", path: "/sdk-source-second", name: key, secondValue);

        var importTarget = new SecretReference(admin.Authority,
            new InfisicalImportAddress(projectId: project, environment: "prod", folder: "/sdk-destination", folderId: destination.Id));
        var destinationAuthority = new InfisicalNativeAuthority(admin.Authority, adminTokens, projectId: project, environment: "prod", folder: "/sdk-destination");
        var firstReceipt = admin.CreateReceipt(importTarget);
        var firstImport = await adminImports.CreateImportAsync(importTarget,
            new InfisicalImportSource(environment: "dev", path: "/sdk-source-first"), replication: false, destinationAuthority, firstReceipt, cancellationToken);
        Require(firstImport.Error?.Category, "first-import-create");
        await Assert.That(firstReceipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        var rawTarget = new SecretReference(runtime.Authority,
            new InfisicalSecretAddress(projectId: project, environment: "prod", folder: "/sdk-destination", key));
        await Assert.That((await runtimeSecrets.ReadAsync(rawTarget, cancellationToken)).Error?.Category).IsEqualTo(SecretErrorCategory.Absent);
        await Delivered(firstValue);
        var secondReceipt = admin.CreateReceipt(importTarget);
        var secondImport = await adminImports.CreateImportAsync(importTarget,
            new InfisicalImportSource(environment: "dev", path: "/sdk-source-second"), replication: false, destinationAuthority, secondReceipt, cancellationToken);
        Require(secondImport.Error?.Category, "second-import-create");
        await Assert.That(secondReceipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Delivered(secondValue);
        await Write(environment: "prod", path: "/sdk-destination", name: key, localValue);
        await Delivered(localValue);

        var importInspection = new SecretReference(runtime.Authority,
            new InfisicalImportAddress(projectId: project, environment: "prod", folder: "/sdk-destination", folderId: destination.Id));
        var imported = await new InfisicalImportClient(runtime).ReadImportedSecretsAsync(importInspection, cancellationToken: cancellationToken);
        Require(imported.Error?.Category, "runtime-explicit-import-lookup");
        using (var values = imported.Value)
        {
            await Assert.That(values.IsComplete).IsTrue();
            await Assert.That(values.Items.Count(item => item.Key == key)).IsEqualTo(2);
            await Assert.That(values.Items.Where(item => item.Key == key)
                .All(item => item.Material.Reveal() == firstValue.Reveal() || item.Material.Reveal() == secondValue.Reveal()))
                .IsTrue();
        }
        var deniedRead = await deniedSecrets.ReadAsync(new SecretReference(denied.Authority,
            new InfisicalSecretAddress(projectId: project, environment: "prod", folder: "/sdk-destination", key, includeImports: true)), cancellationToken);
        await Assert.That(deniedRead.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);

        const string referenceKey = "SDK_REFERENCE_VALUE";
        using var expression = SecretMaterial.FromText("${" + key + "}");
        await Write(environment: "prod", path: "/sdk-destination", name: referenceKey, expression);
        var literal = await runtimeSecrets.ReadAsync(new SecretReference(runtime.Authority,
            new InfisicalSecretAddress(projectId: project, environment: "prod", folder: "/sdk-destination", key: referenceKey)), cancellationToken);
        Require(literal.Error?.Category, "raw-reference-read");
        using (var read = literal.Value)
            await Assert.That(read.Material.Reveal() == expression.Reveal()).IsTrue();
        var expanded = await runtimeSecrets.ReadAsync(new SecretReference(runtime.Authority,
            new InfisicalSecretAddress(projectId: project, environment: "prod", folder: "/sdk-destination", key: referenceKey,
                resolution: InfisicalResolution.ExpandedReferences)), cancellationToken);
        Require(expanded.Error?.Category, "expanded-reference-read");
        using (var read = expanded.Value)
            await Assert.That(read.Material.Reveal() == localValue.Reveal()).IsTrue();
        if (scenario is OwnedConformanceScenario.ImportEffects or OwnedConformanceScenario.ImportPolicy)
        {
            var selectedImport = new SecretReference(admin.Authority,
                new InfisicalImportAddress(projectId: project, environment: "prod", folder: "/sdk-destination", folderId: destination.Id, importId: firstImport.Value.Id));
            var intended = new SecretReference(runtime.Authority,
                new InfisicalSecretAddress(projectId: project, environment: "prod", folder: "/sdk-destination", key, includeImports: true));
            var observed = await adminImports.ObserveImportEffectsAsync(selectedImport, runtimeSecrets, intended, cancellationToken);
            Require(observed.Error?.Category, "fresh-import-effect-observation");
            await Assert.That(observed.Value.VisibilityError?.Category).IsNull();
            await Assert.That(observed.Value.ImportCreated).IsEqualTo(InfisicalEffectEvidence.Observed);
            await Assert.That(observed.Value.ReplicationRequested).IsFalse();
            await Assert.That(observed.Value.FreshIntendedReadSucceeded).IsTrue();
            await Assert.That(observed.Value.DeliveredAt is not null).IsTrue();
            var deniedObservation = await adminImports.ObserveImportEffectsAsync(selectedImport, deniedSecrets,
                new SecretReference(denied.Authority, new InfisicalSecretAddress(projectId: project, environment: "prod", folder: "/sdk-destination", key)),
                cancellationToken);
            Require(deniedObservation.Error?.Category, "denied-import-effect-observation");
            await Assert.That(deniedObservation.Value.VisibilityError?.Category).IsNull();
            await Assert.That(deniedObservation.Value.DeliveryError?.Category).IsEqualTo(SecretErrorCategory.Denied);
            await Assert.That(deniedObservation.Value.FreshIntendedReadSucceeded).IsFalse();
            await Assert.That(deniedObservation.Value.DeliveredAt).IsNull();
            Console.WriteLine("OWNED_IMPORT_CREATION_AND_FRESH_DENIED_DELIVERY_OBSERVED");
            Console.WriteLine("OWNED_DESTINATION_POLICY_CONTRACT_UNESTABLISHED");
            if (scenario == OwnedConformanceScenario.ImportEffects) return;

            var replicatedFolder = await Folder(environment: "prod", environmentId: prod.Id, name: "sdk-replicated");
            var replicatedTarget = new SecretReference(admin.Authority,
                new InfisicalImportAddress(projectId: project, environment: "prod", folder: "/sdk-replicated", folderId: replicatedFolder.Id));
            var replicatedAuthority = new InfisicalNativeAuthority(admin.Authority, adminTokens, projectId: project, environment: "prod", folder: "/sdk-replicated");
            var replicationReceipt = admin.CreateReceipt(replicatedTarget);
            var replicated = await adminImports.CreateImportAsync(replicatedTarget,
                new InfisicalImportSource(environment: "dev", path: "/sdk-source-first"), replication: true, replicatedAuthority,
                replicationReceipt, cancellationToken);
            if (replicated.Error?.Category != null)
                throw new InvalidOperationException($"Owned replication request: {replicated.Error?.Category}; evidence: {replicationReceipt.Evidence}.");
            await Assert.That(replicationReceipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
            var replicationObservation = await adminImports.ObserveImportEffectsAsync(new SecretReference(admin.Authority,
                new InfisicalImportAddress(projectId: project, environment: "prod", folder: "/sdk-replicated", folderId: replicatedFolder.Id, importId: replicated.Value.Id)),
                runtimeSecrets, new SecretReference(runtime.Authority,
                    new InfisicalSecretAddress(projectId: project, environment: "prod", folder: "/sdk-replicated", key)), cancellationToken);
            Require(replicationObservation.Error?.Category, "replication-observation");
            await Assert.That(replicationObservation.Value.VisibilityError?.Category).IsNull();
            await Assert.That(replicationObservation.Value.ReplicationRequested).IsTrue();
            await Assert.That(replicationObservation.Value.DeliveredAt.HasValue).IsEqualTo(replicationObservation.Value.FreshIntendedReadSucceeded);
            // One fresh observation, not a poll or a claim that background replication converged.
            await Assert.That(replicationObservation.Value.DeliveryError?.Category is null or SecretErrorCategory.Absent).IsTrue();
            Console.WriteLine("OWNED_REPLICATION_FRESH_DELIVERY_" + replicationObservation.Value.DeliveryError?.Category);
            Console.WriteLine("OWNED_DESTINATION_POLICY_CONTRACT_UNESTABLISHED");
        }
        Console.WriteLine("OWNED_IMPORT_PRECEDENCE_AND_REFERENCE_DELIVERY_PASSED");

        async Task<InfisicalEnvironment> Environment(string slug)
        {
            var result = await new InfisicalInventoryClient(admin).GetEnvironmentAsync(new SecretReference(admin.Authority,
                new InfisicalEnvironmentAddress(projectId: project, selector: slug, InfisicalOrganizationSelector.Slug)), cancellationToken);
            Require(result.Error?.Category, "environment-inspection");
            return result.Value;
        }
        async Task<InfisicalFolder> Folder(string environment, string environmentId, string name)
        {
            var target = new SecretReference(admin.Authority,
                new InfisicalFolderAddress(projectId: project, environment, environmentId, parentPath: "/", name: name));
            var receipt = admin.CreateReceipt(target);
            var result = await new InfisicalPolicyClient(admin).CreateFolderAsync(target, administrative, receipt, cancellationToken: cancellationToken);
            Require(result.Error?.Category, "folder-create");
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
            return result.Value;
        }
        async Task Write(string environment, string path, string name, SecretMaterial material)
        {
            var target = new SecretReference(admin.Authority, new InfisicalSecretAddress(projectId: project, environment, folder: path, key: name));
            var receipt = admin.CreateReceipt(target);
            Require((await new InfisicalSecretClient(admin).CreateAsync(target, material, receipt, cancellationToken)).Error?.Category, "source-or-local-write");
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        }
        async Task Delivered(SecretMaterial expected)
        {
            var result = await runtimeSecrets.ReadAsync(new SecretReference(runtime.Authority,
                new InfisicalSecretAddress(projectId: project, environment: "prod", folder: "/sdk-destination", key, includeImports: true)), cancellationToken);
            Require(result.Error?.Category, "fresh-imported-runtime-read");
            using var read = result.Value;
            await Assert.That(read.Material.Reveal() == expected.Reveal()).IsTrue();
        }
    }
    private static void Require(SecretErrorCategory? status, string step)
    {
        if (status != null)
            throw new InvalidOperationException($"Owned import conformance {step}: {status}.");
    }
}

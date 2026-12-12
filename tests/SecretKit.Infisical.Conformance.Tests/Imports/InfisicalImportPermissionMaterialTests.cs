using System.Security.Cryptography;
using System.Text;
using SecretKit.Core;

namespace SecretKit.Infisical.Conformance.Tests;

// These controlled setup/observer secret-read prerequisites are explicitly
// UNQUALIFIED native contracts. Runtime import CRUD never grants secret reads.
public sealed class InfisicalImportPermissionMaterialTests
{
    [Test]
    [Arguments("", false)]
    [Arguments("", true)]
    [Arguments("wrong-material", false)]
    [Arguments("wrong-receiver", false)]
    public async Task ProtectedMaterialMatchesIndependentNonceSourcesAndClearsBeforeInterruptedWork(string fault, bool interrupt)
    {
        await using var fixture = new InfisicalImportPermissionFixture(fault);
        using var env = fixture.Environment();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var capability = SecretMaterial.FromText("import-capability");
        var root = fixture.Root(ImportPermissionContract.Operations[0], ImportPermissionAction.Read, "independent-effect");
        ImportPermissionTrial? retained = null;
        InfisicalImportedSecrets? owned = null;
        char[]? exported = null; byte[]? bytes = null;
        bool matched = false, interrupted = false;
        try
        {
            var trial = await ImportPermissionTrial.OpenAsync(fixture.Source.CreateClient(), root, capability,
                t => retained = t, deadline.Token);
            var row = trial.Issued.Rows.First(r => r.Principal == root.Authorities.Setup && r.Window == "before" && r.List);
            await using var setup = new InfisicalConnection(fixture.Origin, env.Tokens(SecretKit.TestFixtures.NativeIdentityRole.Setup),
                new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = true });
            var target = new SecretReference(setup.Authority, new InfisicalImportAddress(projectId: row.Project,
                row.Environment, folder: row.Path, folderId: row.FolderId.ToString()));
            var result = await new InfisicalImportClient(setup).ReadImportedSecretsAsync(target, cancellationToken: deadline.Token);
            await Assert.That(result.IsSuccess).IsTrue();
            owned = result.Value;
            var links = trial.Issued.Rows.Where(r => r.Project == row.Project && r.Environment == row.Environment &&
                r.Path == row.Path && r.Action != ImportPermissionAction.Create).ToArray();
            var expectedGroups = links.Select(r => (r.SourceFolderId.ToString(),
                ImportPermissionContract.SourcePath(r, changed: false), "source-a")).ToHashSet();
            matched = owned.IsComplete && owned.Items.Count == links.Length && links.Length > 0 &&
                owned.Items.Select(i => i.Path).Distinct().Count() == owned.Items.Count;
            matched &= owned.Groups.Count == owned.Items.Count && owned.Groups.All(g => g.Items.Count == 1) &&
                owned.Groups.Select(g => (g.FolderId, g.Path, g.Environment)).ToHashSet().SetEquals(expectedGroups);
            foreach (var item in owned.Items)
            {
                var sourceRow = links.SingleOrDefault(r => ImportPermissionContract.SourcePath(r, changed: false) == item.Path);
                exported = item.Material.ExportCharacters(); bytes = Encoding.UTF8.GetBytes(exported);
                try
                {
                    if (sourceRow is null)
                    {
                        matched = false;
                        continue;
                    }
                    byte[] independentExpected = Encoding.UTF8.GetBytes(root.Nonce + ":" + sourceRow.Id + ":source-a");
                    try
                    {
                        matched &= bytes.AsSpan().SequenceEqual(independentExpected) && item.ProjectId == sourceRow.Project &&
                            item.Environment == "source-a" && item.Key == "IMPORTED" && item.Version == "1";
                    }
                    finally { CryptographicOperations.ZeroMemory(independentExpected); }
                }
                finally { Array.Clear(exported); CryptographicOperations.ZeroMemory(bytes); }
            }
            await Assert.That(matched).IsEqualTo(fault.Length == 0);
            if (interrupt) throw new OperationCanceledException(deadline.Token);
        }
        catch (OperationCanceledException) when (interrupt) { interrupted = true; }
        finally
        {
            // Every exported copy and returned material is retired before cleanup,
            // whether assertions, comparison or interrupted continuation fail.
            if (exported is not null) Array.Clear(exported);
            if (bytes is not null) CryptographicOperations.ZeroMemory(bytes);
            owned?.Dispose();
            if (retained is not null) await retained.DisposeAsync();
        }
        await Assert.That(interrupted).IsEqualTo(interrupt);
        await Assert.That(exported!.All(c => c == '\0') && bytes!.All(b => b == 0)).IsTrue();
        foreach (var item in owned!.Items)
        {
            bool disposed = false;
            try { _ = item.Material.ExportCharacters(); } catch (ObjectDisposedException) { disposed = true; }
            await Assert.That(disposed).IsTrue();
        }
        await InfisicalImportPermissionEffectTests.Clean(fixture);
    }
    [Test]
    public async Task SetupDeliveryRequiresExplicitImportsAndEffectObservationKeepsDestinationUnknown()
    {
        await using var fixture = new InfisicalImportPermissionFixture();
        using var env = fixture.Environment();
        using var cap = SecretMaterial.FromText("import-capability");
        ImportPermissionTrial? retained = null;
        try
        {
            var root = fixture.Root(ImportPermissionContract.Operations[0], ImportPermissionAction.Read, "independent-effect");
            var trial = await ImportPermissionTrial.OpenAsync(fixture.Source.CreateClient(), root, cap,
                t => retained = t, CancellationToken.None);
            await trial.BeginAsync(after: false, CancellationToken.None);
            var row = trial.Issued.Rows.First(r => r.Window == "before" && r.Principal == root.Authorities.Setup &&
                r.Action == ImportPermissionAction.Read && !r.List);
            await using var client = new InfisicalConnection(fixture.Origin, env.Tokens(SecretKit.TestFixtures.NativeIdentityRole.Setup),
                new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = true });
            var clientSecrets = new InfisicalSecretClient(client);
            var clientImports = new InfisicalImportClient(client);
            await using var observer = new InfisicalConnection(fixture.Origin, env.Tokens(SecretKit.TestFixtures.NativeIdentityRole.Observer),
                new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = true });
            foreach (var reader in new[] { clientSecrets, new InfisicalSecretClient(observer) })
            {
                var direct = new SecretReference(reader.Authority, new InfisicalSecretAddress(projectId: row.Project, row.Environment, folder: row.Path, key: "IMPORTED"));
                var missing = await reader.ReadAsync(direct);
                using var unexpected = missing.IsSuccess ? missing.Value : null;
                await Assert.That(missing.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
                await Assert.That(missing.Error?.Code).IsEqualTo(SecretErrorCode.NotFoundOrInaccessible);
            }
            var inventory = await new InfisicalInventoryClient(observer).InspectAsync(
                new InfisicalInventoryScope(observer.Authority, projectId: row.Project, row.Environment, folder: row.Path));
            await Assert.That(inventory.IsSuccess && inventory.Value.IsComplete && inventory.Value.Items.Count == 0).IsTrue();
            var imported = new SecretReference(client.Authority,
                new InfisicalSecretAddress(projectId: row.Project, row.Environment, folder: row.Path, key: "IMPORTED", includeImports: true));
            var expectedRow = trial.Issued.Rows.First(r => r.Project == row.Project && r.Environment == row.Environment &&
                r.Path == row.Path && r.Action != ImportPermissionAction.Create);
            var delivered = await clientSecrets.ReadAsync(imported);
            await Assert.That(delivered.IsSuccess).IsTrue();
            using (var read = delivered.Value)
            {
                char[] chars = read.Material.ExportCharacters();
                byte[] bytes = Encoding.UTF8.GetBytes(chars);
                byte[] expected = Encoding.UTF8.GetBytes(root.Nonce + ":" + expectedRow.Id + ":source-a");
                try { await Assert.That(bytes.AsSpan().SequenceEqual(expected)).IsTrue(); }
                finally { Array.Clear(chars); CryptographicOperations.ZeroMemory(bytes); CryptographicOperations.ZeroMemory(expected); }
            }
            var observation = await clientImports.ObserveImportEffectsAsync(new(client.Authority,
                new InfisicalImportAddress(projectId: row.Project, row.Environment, folder: row.Path, folderId: row.FolderId.ToString(), importId: row.Id.ToString())),
                clientSecrets, imported);
            await Assert.That(observation.IsSuccess && observation.Value.FreshIntendedReadSucceeded).IsTrue();
            await Assert.That(observation.Value.VisibilityError?.Category).IsNull();
            await Assert.That(observation.Value.DeliveredAt.HasValue).IsTrue();
            await Assert.That(observation.Value.Import!.SourceProjectId).IsNull();
            var changedRow = trial.Issued.Rows.First(r => r.Window == "before" && r.Principal == root.Authorities.Setup &&
                r.Action == ImportPermissionAction.Edit);
            var changeTarget = new SecretReference(client.Authority, new InfisicalImportAddress(projectId: changedRow.Project,
                changedRow.Environment, folder: changedRow.Path, folderId: changedRow.FolderId.ToString(), importId: changedRow.Id.ToString()));
            var receipt = client.CreateReceipt(changeTarget);
            var change = await clientImports.UpdateImportAsync(changeTarget, new(client.Authority,
                env.Tokens(SecretKit.TestFixtures.NativeIdentityRole.Setup), projectId: changedRow.Project, changedRow.Environment, folder: changedRow.Path),
                receipt, sourceEnvironment: "source-b", sourcePath: ImportPermissionContract.SourcePath(changedRow, changed: true), 7.5);
            await Assert.That(change.IsSuccess && change.Value.Position == 7.5).IsTrue();
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
            var nextDelivery = await clientSecrets.ReadAsync(imported);
            await Assert.That(nextDelivery.IsSuccess).IsTrue();
            using (var read = nextDelivery.Value)
            {
                char[] chars = read.Material.ExportCharacters(); byte[] bytes = Encoding.UTF8.GetBytes(chars);
                byte[] expected = Encoding.UTF8.GetBytes(root.Nonce + ":" + changedRow.Id + ":source-b");
                try { await Assert.That(bytes.AsSpan().SequenceEqual(expected)).IsTrue(); }
                finally { Array.Clear(chars); CryptographicOperations.ZeroMemory(bytes); CryptographicOperations.ZeroMemory(expected); }
            }
            var bounded = await clientImports.ReadImportedSecretsAsync(new(client.Authority,
                new InfisicalImportAddress(projectId: row.Project, row.Environment, folder: row.Path, folderId: row.FolderId.ToString())), maximumItems: 1);
            await Assert.That(bounded.IsSuccess).IsTrue();
            using (var material = bounded.Value) await Assert.That(material.IsComplete).IsFalse();
        }
        finally { if (retained is not null) await retained.DisposeAsync(); }
        await InfisicalImportPermissionEffectTests.Clean(fixture);
    }
    [Test]
    [Arguments((int)SecretKit.TestFixtures.NativeIdentityRole.Runtime)]
    [Arguments((int)SecretKit.TestFixtures.NativeIdentityRole.Administrative)]
    [Arguments((int)SecretKit.TestFixtures.NativeIdentityRole.Denied)]
    public async Task ImportPermissionDoesNotSecretlyGrantProtectedSecretRead(int role)
    {
        await using var fixture = new InfisicalImportPermissionFixture();
        using var env = fixture.Environment();
        using var cap = SecretMaterial.FromText("import-capability");
        ImportPermissionTrial? retained = null;
        try
        {
            var root = fixture.Root(ImportPermissionContract.Operations[0], ImportPermissionAction.Read, "independent-effect");
            var trial = await ImportPermissionTrial.OpenAsync(fixture.Source.CreateClient(), root, cap, t => retained = t, CancellationToken.None);
            var row = trial.Issued.Rows[0];
            await using var client = new InfisicalConnection(fixture.Origin, env.Tokens((SecretKit.TestFixtures.NativeIdentityRole)role), new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = true });
            var result = await new InfisicalImportClient(client).ReadImportedSecretsAsync(new(client.Authority,
                new InfisicalImportAddress(projectId: row.Project, row.Environment, folder: row.Path, folderId: row.FolderId.ToString())));
            await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        }
        finally { if (retained is not null) await retained.DisposeAsync(); }
        await InfisicalImportPermissionEffectTests.Clean(fixture);
    }
}

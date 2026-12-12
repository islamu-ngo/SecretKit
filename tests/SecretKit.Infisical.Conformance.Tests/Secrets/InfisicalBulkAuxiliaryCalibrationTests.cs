using System.Text.Json;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalBulkAuxiliaryCalibrationTests
{
    internal const string EnvironmentId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    internal static NativeCaseDefinition Definition(string method, string variant, string boundary) =>
        new(new()
        {
            Provider = "Infisical",
            Operation = BulkAuxiliaryContract.Prefix + method,
            Variant = variant,
            Scope = "local",
            Case = boundary
        },
            BulkAuxiliaryContract.Member(method));
    internal static IEnumerable<(string Method, string Variant)> Variants()
    {
        string root = Path.GetFullPath(path: "../../../../../", basePath: AppContext.BaseDirectory);
        using var inventory = JsonDocument.Parse(File.ReadAllText(
            Path.Combine(root, "docs/internal/releases/admission/infisical.json")));
        foreach (var operation in inventory.RootElement.GetProperty("operations").EnumerateArray())
        {
            string id = operation.GetProperty("id").GetString()!;
            if (!BulkAuxiliaryContract.Methods.Any(m => id == BulkAuxiliaryContract.Prefix + m)) continue;
            foreach (var variant in operation.GetProperty("variants").EnumerateArray())
                yield return (id[BulkAuxiliaryContract.Prefix.Length..], variant.GetString()!);
        }
    }
    public static IEnumerable<(string Method, string Variant, string Boundary)> Cases() =>
        Variants().SelectMany(v => BulkAuxiliaryContract.Cases.Select(b => (v.Method, v.Variant, b)));

    [Test]
    public async Task AllFiftyEightVariantsRemainAccountedWithoutNativeQualification()
    {
        var variants = Variants().ToArray();
        await Assert.That(variants.Length).IsEqualTo(58);
        await Assert.That(variants.Count(v => !BulkAuxiliaryContract.Gated(v.Variant))).IsEqualTo(50);
        await Assert.That(variants.Count(v => BulkAuxiliaryContract.Gated(v.Variant))).IsEqualTo(8);
        await Assert.That(Cases().Count()).IsEqualTo(290);
    }

    [Test]
    public async Task ClosedShapeBindsOmissionEmptyValueModeAndEncryption()
    {
        var input = Input(method: "CreateSecretsAsync", variant: "metadata.encrypted", boundary: "independent-effect");
        try
        {
            var first = input.Bulk.Items[0];
            string Shape(NativeBulkEffects.BulkSecretInput item, InfisicalBulkUpdateMode mode = InfisicalBulkUpdateMode.Ignore) =>
                BulkAuxiliaryContract.Shape([item], mode);
            string[] shapes = [Shape(first with { Comment = null }), Shape(first with { Comment = "" }),
                Shape(first with { Comment = "different" }), Shape(first, InfisicalBulkUpdateMode.Upsert),
                Shape(first with { Metadata = [new(Key: "confidential", Value: "new-protected", Encrypted: false)] })];
            await Assert.That(shapes.Distinct().Count()).IsEqualTo(shapes.Length);
        }
        finally { Erase(input); }
    }

    [Test]
    public async Task PreCancelledOriginalLeavesFullAuxiliaryInventoryUnchanged()
    {
        await using var provider = new InfisicalBulkAuxiliaryFixture();
        using var env = provider.Environment(new { });
        var input = Input(method: "CreateSecretsAsync", variant: "metadata.encrypted", boundary: "independent-effect");
        var definition = Definition(method: "CreateSecretsAsync", variant: "metadata.encrypted", boundary: "independent-effect");
        var root = Root(env, definition, input, provider.Source.Kind);
        BulkAuxiliaryTrial? retained = null;
        try
        {
            var trial = await BulkAuxiliaryTrial.OpenAsync(provider.Source.CreateObserver(), root, input.Baseline,
                15, t => retained = t, CancellationToken.None);
            await using var client = env.CreateRuntimeClient();
            var target = new SecretReference(client.Authority,
                new InfisicalBulkAddress(root.ProjectId, root.Environment, root.Folder, root.FolderId));
            using var material = SecretMaterial.FromText("pre-cancelled-material");
            InfisicalBulkSecret[] items = [new("ALPHA", material)];
            var receipt = new InfisicalBulkReceipt(client, target, items, InfisicalBulkOperation.Create);
            trial.AttachReceipt(() => receipt.Evidence);
            using var cancel = new CancellationTokenSource();
            cancel.Cancel();
            bool cancelled = false;
            try
            {
                await new InfisicalSecretClient(client).CreateSecretsAsync(target, items,
                    new(client.Authority, env.Tokens(NativeIdentityRole.Runtime),
                        root.ProjectId, root.Environment, root.Folder), receipt, cancel.Token);
            }
            catch (OperationCanceledException) { cancelled = true; }
            await Assert.That(cancelled && receipt.Evidence == DispatchEvidence.NotDispatched).IsTrue();
            await trial.CompleteAsync(receipt.Evidence, CancellationToken.None);
            await trial.ObserveAsync(input.Baseline, CancellationToken.None);
            await Assert.That(provider.Requests.Count == 0 && provider.Commits.Count == 0).IsTrue();
        }
        finally
        {
            if (retained is not null) await retained.DisposeAsync();
            Erase(input);
        }
        await Assert.That(provider.ResidualCount).IsEqualTo(0);
    }

    [Test]
    [MethodDataSource(nameof(Cases))]
    public async Task DirectPublicSdkCalibratesOriginalSourceBeforeEffectHandler(
        string method, string variant, string boundary)
    {
        await using var provider = new InfisicalBulkAuxiliaryFixture();
        var input = Input(method, variant, boundary);
        try
        {
            if (BulkAuxiliaryContract.Gated(variant))
            {
                // Accounted, explicitly unavailable. A controlled local provider
                // does not establish native personal/approval/result semantics.
                await Assert.That(provider.Source.Opens).IsEqualTo(0);
                return;
            }
            using var env = provider.Environment(new { });
            await DirectAsync(provider, env, Definition(method, variant, boundary), input);
            await Assert.That(provider.Source.Opens).IsEqualTo(1);
            await Assert.That(provider.Source.Observations).IsEqualTo(1);
            await Assert.That(provider.ResidualCount).IsEqualTo(0);
            await Assert.That(provider.Source.Registrations).IsEqualTo(0);
            await Assert.That(provider.BorrowedPreserved).IsTrue();
            await Assert.That(provider.Source.Fences.Single().OriginalRequests)
                .IsEqualTo(boundary == "cancellation-boundary" ? 0 : 1);
        }
        finally { Erase(input); }
    }

    // Deliberately calls the three original public SDK methods directly. No
    // effect handler, registration hook, SDK transport substitute or replay.
    internal static async Task DirectAsync(InfisicalBulkAuxiliaryFixture provider, NativeEnvironment env,
        NativeCaseDefinition definition, BulkAuxiliaryInput input)
    {
        var root = Root(env, definition, input, provider.Source.Kind);
        BulkAuxiliaryTrial? retained = null;
        var owned = new List<SecretMaterial>();
        try
        {
            var trial = await BulkAuxiliaryTrial.OpenAsync(provider.Source.CreateObserver(), root, input.Baseline,
                15, t => retained = t, CancellationToken.None);
            await using var client = env.CreateClient(root.Role);
            var clientSecrets = new InfisicalSecretClient(client);
            var target = new SecretReference(client.Authority, new InfisicalBulkAddress(root.ProjectId,
                root.Environment, root.Folder, root.FolderId));
            var authority = new InfisicalNativeAuthority(client.Authority, env.Tokens(root.Role),
                root.ProjectId, root.Environment, root.Folder);
            var items = input.Bulk.Items.Select(i =>
            {
                SecretMaterial? material = i.Value is null ? null : SecretMaterial.FromText(i.Value);
                if (material is not null) owned.Add(material);
                return new InfisicalBulkSecret(i.Key, material, i.NewName, i.Comment,
                    i.Metadata?.Select(m => new InfisicalSecretMetadata(m.Key, m.Value, m.Encrypted)).ToArray(),
                    i.TagIds, i.SelectedFolder ? root.Folder : null, i.SkipMultilineEncoding,
                    i.ReminderNote, i.ReminderRepeatDays,
                    (i.ClearReminderNote ? InfisicalReminderClearFields.Note : 0) |
                    (i.ClearReminderRepeatDays ? InfisicalReminderClearFields.RepeatDays : 0),
                    i.CreationMetadata, i.Type);
            }).ToArray();
            var receipt = new InfisicalBulkReceipt(client, target, items, root.Method switch
            {
                "POST" => InfisicalBulkOperation.Create,
                "PATCH" => InfisicalBulkOperation.Update,
                _ => InfisicalBulkOperation.Delete
            }, root.Method == "PATCH" ? input.Bulk.Mode : InfisicalBulkUpdateMode.FailOnNotFound);
            trial.AttachReceipt(() => receipt.Evidence);
            using var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            bool interrupted = definition.Key.Case is "cancellation-boundary" or "lost-response-no-replay";
            provider.Source.LoseResponse = definition.Key.Case == "lost-response-no-replay";
            using var boundary = interrupted ? new StaticSendBoundary(env.Origin, cancel,
                provider.Source.LoseResponse) : null;
            bool cancelled = false;
            try
            {
                SecretOutcome<InfisicalBulkObservation> result = root.Method switch
                {
                    "POST" => await clientSecrets.CreateSecretsAsync(target, items, authority, receipt, cancel.Token),
                    "PATCH" => await clientSecrets.UpdateSecretsAsync(target, items, authority, receipt, input.Bulk.Mode, cancel.Token),
                    _ => await clientSecrets.DeleteSecretsAsync(target, items, authority, receipt, cancel.Token)
                };
                await Assert.That(result.Error?.Category == input.Bulk.ExpectedStatus).IsTrue();
                if (result.IsSuccess)
                    await Assert.That(result.Value.AllApplied == input.Bulk.ExpectedAllApplied &&
                        result.Value.Items.Select(i => i.Evidence).SequenceEqual(input.Bulk.ExpectedItems)).IsTrue();
            }
            catch (OperationCanceledException) when (interrupted && boundary!.Reached.Task.IsCompletedSuccessfully)
            { cancelled = true; }
            await Assert.That(cancelled == interrupted).IsTrue();
            await Assert.That(receipt.Evidence == input.Bulk.ExpectedReceipt).IsTrue();
            await trial.CompleteAsync(receipt.Evidence, CancellationToken.None);
            await trial.ObserveAsync(input.Expected, CancellationToken.None);
            await FreshConsumers(env, root, input);
        }
        finally
        {
            foreach (var material in owned) material.Dispose();
            if (retained is not null) await retained.DisposeAsync();
        }
    }

    private static async Task FreshConsumers(NativeEnvironment env, BulkAuxiliaryRoot root, BulkAuxiliaryInput input)
    {
        await using var runtime = env.CreateRuntimeClient();
        await using var denied = env.CreateDeniedClient();
        var inventory = await new InfisicalInventoryClient(runtime).InspectAsync(new InfisicalInventoryScope(runtime.Authority,
            root.ProjectId, root.Environment, root.Folder));
        await Assert.That(inventory.IsSuccess && inventory.Value.IsComplete &&
            inventory.Value.Items.Select(r => ((InfisicalSecretAddress)r.Reference.Address).Key)
                .Order(StringComparer.Ordinal).SequenceEqual(input.Expected.Select(r => r.Key).Order(StringComparer.Ordinal))).IsTrue();
        foreach (string key in input.Baseline.Select(r => r.Key).Concat(input.Bulk.Items.Select(i => i.NewName ?? i.Key)).Distinct())
        {
            var expected = input.Expected.SingleOrDefault(r => r.Key == key);
            var read = await new InfisicalSecretClient(runtime).ReadAsync(new(runtime.Authority,
                new InfisicalSecretAddress(root.ProjectId, root.Environment, root.Folder, key)));
            if (read.IsSuccess)
            {
                using var material = read.Value;
                bool matched = expected is not null && material.Material.UseUtf8(expected.Material,
                    static (actual, want) => System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(left: actual, right: want));
                await Assert.That(matched).IsTrue();
            }
            // The complete exact inventory above corroborates concealment; a 404 alone is not absence.
            else await Assert.That(expected is null && AbsenceWitness.Concealed(read)).IsTrue();
            var rejected = await new InfisicalSecretClient(denied).ReadAsync(new(denied.Authority,
                new InfisicalSecretAddress(root.ProjectId, root.Environment, root.Folder, key)));
            if (rejected.IsSuccess) rejected.Value.Dispose();
            await Assert.That(rejected.Error?.Category == SecretErrorCategory.Denied).IsTrue();
        }
    }

    internal static BulkAuxiliaryRoot Root(NativeEnvironment env, NativeCaseDefinition definition,
        BulkAuxiliaryInput input, BulkAuxiliarySourceKind kind) => new(Id: Guid.NewGuid().ToString("D"),
        CaseIdentity: string.Join("|", definition.Key.Provider, definition.Key.Operation, definition.Key.Variant,
            definition.Key.Scope, definition.Key.Case), Origin: env.Origin.AbsoluteUri,
        input.Bulk.Fixture.ProjectId, input.Bulk.Fixture.Environment, Namespace: input.Bulk.Fixture.OwnedNamespace,
        Folder: input.Bulk.Fixture.OwnedNamespace + "/sk-" + Guid.NewGuid().ToString("N"), FolderId: Guid.NewGuid().ToString("D"),
        Method: BulkAuxiliaryContract.Method(definition), Shape: BulkAuxiliaryContract.Shape(input.Bulk.Items, input.Bulk.Mode),
        definition.Key.Case == "denied-authority" ? NativeIdentityRole.Denied : NativeIdentityRole.Runtime,
        input.ProviderRevision, input.DeploymentId, input.SourceProfile, Nonce: input.RootNonce, kind);

    internal static BulkAuxiliaryInput Input(string method, string variant, string boundary)
    {
        bool create = method == "CreateSecretsAsync", delete = method == "DeleteSecretsAsync";
        var baseline = new List<BulkAuxiliaryRow> { Seed("UNTOUCHED") };
        bool modeCase = variant.StartsWith("mode.", StringComparison.Ordinal);
        if (!create)
        {
            baseline.Add(Seed("ALPHA"));
            if (!modeCase) baseline.Add(Seed("BETA"));
        }
        var mode = variant switch
        {
            "mode.Ignore" => InfisicalBulkUpdateMode.Ignore,
            "mode.Upsert" => InfisicalBulkUpdateMode.Upsert,
            _ => InfisicalBulkUpdateMode.FailOnNotFound
        };
        var items = new[] { "ALPHA", "BETA" }.Select(key =>
        {
            var item = new NativeBulkEffects.BulkSecretInput(key,
                Value: create || variant == "material.value" || variant == "mode.Upsert" && key == "BETA" ? "new\nsecond-line" : null,
                NewName: variant == "newName.value" ? key + "_RENAMED" : null,
                Comment: variant == "comment.omitted" ? null : variant == "comment.empty" ? "" : "new-comment",
                variant == "metadata.omitted" ? null : variant == "metadata.empty" ? [] :
                    [new(Key: "confidential", Value: "new-protected", Encrypted: true), new(Key: "public", Value: "new-unencrypted", Encrypted: false)],
                variant == "tagIds.omitted" ? null : variant == "tagIds.empty" ? [] : ["tag-new", "tag-second"],
                variant == "secretPath.selected-folder",
                variant == "skipMultilineEncoding.omitted" ? null : variant != "skipMultilineEncoding.false",
                create || variant is "reminderNote.omitted" or "reminderNote.null" ? null : "new-reminder",
                create || variant is "reminderRepeatDays.omitted" or "reminderRepeatDays.null" ? null : 7,
                ClearReminderNote: variant == "reminderNote.null", ClearReminderRepeatDays: variant == "reminderRepeatDays.null",
                create ? variant == "creationMetadata.omitted" ? null :
                    variant == "creationMetadata.empty" ? [] : new() { ["source"] = "interop", ["sourceId"] = "case" } : null,
                variant == "type.Personal" ? InfisicalSecretType.Personal : InfisicalSecretType.Shared);
            return delete ? new NativeBulkEffects.BulkSecretInput(key, Value: null, NewName: null, Comment: null, Metadata: null, TagIds: null,
                SelectedFolder: false, SkipMultilineEncoding: null, ReminderNote: null, ReminderRepeatDays: null, ClearReminderNote: false, ClearReminderRepeatDays: false, null, item.Type) : item;
        }).ToArray();
        bool denied = boundary == "denied-authority";
        bool interrupted = boundary is "cancellation-boundary" or "lost-response-no-replay";
        bool missingFailure = variant == "mode.FailOnNotFound";
        var status = denied ? SecretErrorCategory.Denied : missingFailure ? SecretErrorCategory.Unknown : (SecretErrorCategory?)null;
        var receipt = interrupted ? DispatchEvidence.PossiblyDispatched : denied || missingFailure ?
            DispatchEvidence.Rejected : variant == "mode.Ignore" ? DispatchEvidence.PossiblyDispatched : DispatchEvidence.Applied;
        var expectedItems = items.Select((_, n) => variant == "mode.Ignore" && n == 1 ?
            DispatchEvidence.PossiblyDispatched : DispatchEvidence.Applied).ToArray();
        var bulk = new NativeBulkEffects.BulkInput(new(ProjectId: "project", Environment: "env", EnvironmentId, OwnedNamespace: "/owned",
                baseline.Select(r => new StaticSeed(r.Key, Value: System.Text.Encoding.UTF8.GetString(r.Material))).ToArray(),
                StaticApiRevision.SecretsV4FoldersV2), items, mode, status, receipt,
            ExpectedAllApplied: variant != "mode.Ignore" && variant is not ("result.approval-pending" or "result.unobserved-items"),
            ExpectedApprovalPending: variant == "result.approval-pending", expectedItems, [], []);
        if (variant == "result.unobserved-items") bulk = bulk with { ExpectedItems = [DispatchEvidence.PossiblyDispatched, DispatchEvidence.PossiblyDispatched] };
        if (variant == "type.Personal" && create)
            bulk = bulk with { ExpectedStatus = SecretErrorCategory.Invalid, ExpectedReceipt = DispatchEvidence.NotDispatched };
        var input = new BulkAuxiliaryInput(bulk, Baseline: baseline.ToArray(), Expected: [], ProviderRevision: "controlled-v4",
            DeploymentId: "controlled-deployment", SourceProfile: "controlled-fixture", RootNonce: Guid.NewGuid().ToString("N"), 15);
        using var expected = new BulkAuxiliaryExpectedRows(input,
            method: create ? "POST" : delete ? "DELETE" : "PATCH", boundary);
        return input with
        {
            Expected = expected.Rows.Select(BulkAuxiliaryExpectedRows.Copy).ToArray(),
            Bulk = bulk with
            {
                ExpectedState = expected.Rows.Select(r => new StaticExpectedSecret(r.Key, null,
                    System.Text.Encoding.UTF8.GetString(r.Material), r.Version)).ToArray()
            }
        };
    }
    internal static BulkAuxiliaryRow Seed(string key) => new(key, Material: "old\nmaterial"u8.ToArray(),
        Comment: "old-comment"u8.ToArray(),
        [new("confidential", "old-protected"u8.ToArray(), Encrypted: true, [], AuthenticatedDecryption: false),
            new("public", "old-unencrypted"u8.ToArray(), Encrypted: false, [], AuthenticatedDecryption: false)],
        ["tag-old", "tag-retained"], new() { ["source"] = "baseline", ["sourceId"] = "previous" },
        SkipMultilineEncoding: false, "old-reminder"u8.ToArray(), 30, 1);
    internal static object Family(NativeCaseDefinition definition, BulkAuxiliaryInput input,
        object? observer = null)
    {
        var scopes = new Dictionary<string, object>
        {
            [definition.Key.Scope] = new Dictionary<string, object>
            {
                [definition.Key.Operation] = new Dictionary<string, object>
                {
                    [definition.Key.Variant] = new Dictionary<string, object>
                    { [definition.Key.Case] = CaseInput(input) }
                }
            }
        };
        var body = new Dictionary<string, object> { ["scopes"] = scopes };
        if (observer is not null) body["bulkAuxiliaryObserver"] = observer;
        return new Dictionary<string, object> { ["C08-IR-NativeBulk"] = body };
    }
    private static Dictionary<string, object> CaseInput(BulkAuxiliaryInput input)
    {
        var legacy = input.Bulk with
        {
            ExpectedDetails = input.Bulk.Items.Where(item =>
                input.Expected.Any(row => row.Key == (item.NewName ?? item.Key))).Select(item =>
            {
                var row = input.Expected.Single(r => r.Key == (item.NewName ?? item.Key));
                return new NativeBulkEffects.BulkExpectedDetail(row.Key,
                    Comment: System.Text.Encoding.UTF8.GetString(row.Comment),
                    row.Metadata.Select(m => new NativeBulkEffects.BulkMetadataInput(m.Key,
                        Value: System.Text.Encoding.UTF8.GetString(m.Plaintext), m.Encrypted)).ToArray(),
                    row.TagIds, row.CreationMetadata, row.SkipMultilineEncoding,
                    row.ReminderNote is null ? null : System.Text.Encoding.UTF8.GetString(row.ReminderNote), row.ReminderRepeatDays);
            }).ToArray()
        };
        var fields = JsonSerializer.SerializeToElement(legacy, InfisicalStaticFamilies.Options)
            .EnumerateObject().ToDictionary(p => p.Name, p => (object)p.Value.Clone());
        fields.Add("auxiliaryWitness", input);
        return fields;
    }
    internal static void Erase(BulkAuxiliaryInput input)
    {
        foreach (var row in input.Baseline.Concat(input.Expected)) row.Erase();
    }
}

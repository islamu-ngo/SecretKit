using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management;
using SecretKit.AzureKeyVault.Management;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

public sealed partial class AzureVaultFixtureProvisionerTests
{
    [Test]
    public async Task StatusDeniedVaultRecoverGenericJournalCannotEndOrSettleOriginalDispatch()
    {
        await using var f = new PurgeServiceFixture("denied-authority", ManagementMutation.RecoverVault,
            statusDeniedVaultRecover: true);
        var lease = await f.PrepareAndBaseline();
        var started = await f.Start(lease);
        await f.Observe(lease);
        var before = f.Native.Read();
        var row = before.Resources.Single(r => r.SelectedAttempted);
        await Assert.That(() => f.Native.Journal.EndDispatch(Owner, f.Native.Selector, row.Id, row.ActiveDispatch, nativeSettled: false))
            .Throws<InvalidOperationException>();
        await Assert.That(() => f.Native.Journal.EndDispatch(Owner, f.Native.Selector, row.Id, row.ActiveDispatch, nativeSettled: true))
            .Throws<InvalidOperationException>();
        await Assert.That(() => f.Native.Journal.SettleDispatch(Owner, f.Native.Selector, row.Id, row.ActiveDispatch))
            .Throws<InvalidOperationException>();
        await Assert.That(f.Native.Read().Revision).IsEqualTo(before.Revision);
        await Assert.That(f.Native.Read().RecoverVault!.SettledDispatch).IsEqualTo(Guid.Empty);
        await Assert.That((await f.Source.RunCheckStatusAsync(f.Native.Selector, started.Value!, default))?.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        RoleFixtureRelease.Validate(await f.Release(), f.Native.Selector, lease.Facts);
    }

    [Test]
    [Arguments("selector")]
    [Arguments("owner")]
    [Arguments("stale-lease")]
    [Arguments("duplicate-dispatch")]
    [Arguments("marker")]
    [Arguments("configuration")]
    [Arguments("payload")]
    [Arguments("fork")]
    [Arguments("truncate")]
    public async Task StatusDeniedVaultRecoverCorruptHistoryCannotReviveAfterRestoration(string fault)
    {
        var f = new PurgeServiceFixture("denied-authority", ManagementMutation.RecoverVault,
            statusDeniedVaultRecover: true);
        try
        {
            var lease = await f.PrepareAndBaseline();
            await f.Start(lease);
            var durable = f.Native.Read();
            var directory = Path.GetDirectoryName(f.Native.JournalPath)!;
            await Assert.That(new RoleFixtureJournal(directory).Read(Owner, f.Native.Selector).Revision)
                .IsEqualTo(durable.Revision);
            byte[] original = await File.ReadAllBytesAsync(f.Native.JournalPath);
            int last = 0;
            Guid setupDispatch = Guid.Empty;
            for (int position = 0; position < original.Length;)
            {
                last = position;
                int size = BinaryPrimitives.ReadInt32LittleEndian(original.AsSpan(start: position, length: 4));
                if (fault == "duplicate-dispatch")
                {
                    var state = JsonNode.Parse(original.AsSpan(start: position + 4, length: size))!["state"]!;
                    var row = state["resources"]![0]!;
                    if (row["selectedAttempted"]!.GetValue<bool>()) break;
                    if (row["activeDispatch"]!.GetValue<Guid>() != Guid.Empty)
                        setupDispatch = row["activeDispatch"]!.GetValue<Guid>();
                }
                position += size + 36;
            }
            int length = BinaryPrimitives.ReadInt32LittleEndian(original.AsSpan(start: last, length: 4));
            var frame = JsonNode.Parse(original.AsSpan(start: last + 4, length))!;
            if (fault == "selector") frame["state"]!["selector"]!["case"] = "independent-effect";
            else if (fault == "owner") frame["state"]!["owner"] = Owner + "-other";
            else if (fault == "stale-lease") frame["state"]!["leaseId"] = Guid.NewGuid();
            else if (fault == "duplicate-dispatch")
            {
                await Assert.That(setupDispatch).IsNotEqualTo(Guid.Empty);
                frame["state"]!["recoverVault"]!["invocationDispatch"] = setupDispatch;
                frame["state"]!["resources"]![0]!["activeDispatch"] = setupDispatch;
            }
            else if (fault == "marker") frame["state"]!["recoverVault"]!["settledDispatch"] = Guid.NewGuid();
            else if (fault == "configuration") frame["state"]!["recoverVault"]!["baseline"]!["publicNetworkAccess"] = false;
            else if (fault == "payload") frame["state"]!["purgeDeletedVault"] =
                new JsonObject { ["deniedStage"] = "DeniedObserved" };
            else frame["state"]!["closing"] = true;
            byte[] payload = JsonSerializer.SerializeToUtf8Bytes(frame, ManagementAdmission.Json);
            byte[] corrupt = new byte[last + payload.Length + 36];
            original.AsSpan(start: 0, length: last).CopyTo(corrupt);
            BinaryPrimitives.WriteInt32LittleEndian(corrupt.AsSpan(start: last, length: 4), payload.Length);
            payload.CopyTo(corrupt, last + 4);
            SHA256.HashData(payload).CopyTo(corrupt, last + 4 + payload.Length);
            if (fault == "truncate") corrupt = original.AsSpan(start: 0, length: last).ToArray();
            try
            {
                await File.WriteAllBytesAsync(f.Native.JournalPath, corrupt);
                if (fault is "owner" or "stale-lease" or "duplicate-dispatch")
                    await Assert.That(() => new RoleFixtureJournal(directory).Read(Owner, f.Native.Selector))
                        .Throws<InvalidOperationException>();
                await Assert.That(() => f.Native.Read()).Throws<InvalidOperationException>();
            }
            finally { await File.WriteAllBytesAsync(f.Native.JournalPath, original); }
            await Assert.That(() => f.Native.Read())
                .Throws<RoleFixtureJournal.StatusDeniedVaultRecoverHistoryException>();
            await Assert.That(() => f.Source.RetryStatusDeniedVaultRecoverPersistence(f.Native.Selector))
                .Throws<InvalidOperationException>();
            await Assert.That(f.SelectedRecoveries).IsEqualTo(1);
            await Assert.That(f.SetupDeletes + f.SetupPurges).IsEqualTo(1);
        }
        finally
        {
            try { await f.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10)); }
            catch (InvalidOperationException) { }
        }
    }
}

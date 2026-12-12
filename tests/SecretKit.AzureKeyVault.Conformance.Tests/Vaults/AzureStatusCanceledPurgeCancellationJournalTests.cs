using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management;

namespace SecretKit.AzureKeyVault.Conformance.Tests;

public sealed partial class AzureVaultFixtureProvisionerTests
{
    [Test]
    [Arguments("selector")]
    [Arguments("marker")]
    [Arguments("illegal-stage")]
    [Arguments("failed-marker")]
    [Arguments("pending-marker")]
    [Arguments("numeric-marker")]
    public async Task StatusCanceledPurgeCancellationHistoryCorruptionCannotReviveAfterRestore(string fault)
    {
        var f = new PurgeServiceFixture("cancellation-boundary", statusCanceledPurgeCancellation: true);
        try
        {
            var lease = await f.PrepareAndBaseline();
            await f.Start(lease);
            byte[] original = await File.ReadAllBytesAsync(f.Native.JournalPath);
            int last = 0;
            for (int position = 0; position < original.Length;)
            {
                last = position;
                position += BinaryPrimitives.ReadInt32LittleEndian(original.AsSpan(start: position, length: 4)) + 36;
            }
            int length = BinaryPrimitives.ReadInt32LittleEndian(original.AsSpan(start: last, length: 4));
            var frame = JsonNode.Parse(original.AsSpan(start: last + 4, length))!;
            if (fault == "selector") frame["state"]!.AsObject().Remove("selector");
            else if (fault == "marker") frame["state"]!["purgeDeletedVault"]!.AsObject().Remove("canceledStage");
            else if (fault == "failed-marker") frame["state"]!["purgeDeletedVault"]!["failedStage"] = null;
            else if (fault == "pending-marker") frame["state"]!["purgeDeletedVault"]!["pendingStage"] = 0;
            else if (fault == "numeric-marker") frame["state"]!["purgeDeletedVault"]!["canceledStage"] = 0;
            else frame["state"]!["purgeDeletedVault"]!["canceledStage"] = "CleanupTerminal";
            byte[] payload = JsonSerializer.SerializeToUtf8Bytes(frame, ManagementAdmission.Json);
            byte[] corrupt = new byte[last + payload.Length + 36];
            original.AsSpan(start: 0, length: last).CopyTo(corrupt);
            BinaryPrimitives.WriteInt32LittleEndian(corrupt.AsSpan(start: last, length: 4), payload.Length);
            payload.CopyTo(corrupt, last + 4);
            SHA256.HashData(payload).CopyTo(corrupt, last + 4 + payload.Length);
            Exception? observed = null;
            try
            {
                await File.WriteAllBytesAsync(f.Native.JournalPath, corrupt);
                try { f.Native.Read(); }
                catch (Exception exception) { observed = exception; }
            }
            finally { await File.WriteAllBytesAsync(f.Native.JournalPath, original); }
            bool revived = false;
            try
            {
                f.Source.RetryStatusCanceledPurgeCancellationPersistence(f.Native.Selector);
                revived = true;
            }
            catch (RoleFixtureJournal.StatusCanceledPurgeCancellationHistoryException) { }
            catch (InvalidOperationException) { }
            await Assert.That(revived).IsFalse();
            await Assert.That(observed is RoleFixtureJournal.StatusCanceledPurgeCancellationHistoryException).IsTrue();
            await Assert.That(f.SelectedPurges).IsEqualTo(1);
        }
        finally
        {
            try { await f.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10)); }
            catch (RoleFixtureJournal.StatusCanceledPurgeCancellationHistoryException) { }
            catch (InvalidOperationException) { }
        }
    }


    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task StatusCanceledPurgeCancellationCompleteFrameTruncationCannotReviveAfterRestore(bool fork)
    {
        var f = new PurgeServiceFixture("cancellation-boundary", statusCanceledPurgeCancellation: true);
        try
        {
            var lease = await f.PrepareAndBaseline();
            await f.Start(lease);
            await Assert.That(f.Native.Read().PurgeDeletedVault!.CanceledStage.ToString()).IsEqualTo("OriginalDrained");
            byte[] original = await File.ReadAllBytesAsync(f.Native.JournalPath);
            int last = 0, preceding = 0;
            for (int position = 0; position < original.Length;)
            {
                preceding = last;
                last = position;
                position += BinaryPrimitives.ReadInt32LittleEndian(original.AsSpan(start: position, length: 4)) + 36;
            }
            byte[] altered = original.AsMemory(start: 0, length: last).ToArray();
            if (fork)
            {
                int length = BinaryPrimitives.ReadInt32LittleEndian(original.AsSpan(start: last, length: 4));
                int priorLength = BinaryPrimitives.ReadInt32LittleEndian(original.AsSpan(start: preceding, length: 4));
                var frame = JsonNode.Parse(original.AsSpan(start: last + 4, length))!;
                var priorFrame = JsonNode.Parse(original.AsSpan(start: preceding + 4, length: priorLength))!;
                frame["state"] = priorFrame["state"]!.DeepClone();
                frame["state"]!["closing"] = true;
                byte[] payload = JsonSerializer.SerializeToUtf8Bytes(frame, ManagementAdmission.Json);
                altered = new byte[last + payload.Length + 36];
                original.AsSpan(start: 0, length: last).CopyTo(altered);
                BinaryPrimitives.WriteInt32LittleEndian(altered.AsSpan(start: last, length: 4), payload.Length);
                payload.CopyTo(altered, last + 4);
                SHA256.HashData(payload).CopyTo(altered, last + 4 + payload.Length);
            }
            Exception? observed = null;
            try
            {
                await File.WriteAllBytesAsync(f.Native.JournalPath, altered);
                if (fork)
                {
                    var fresh = new RoleFixtureJournal(Path.GetDirectoryName(f.Native.JournalPath)!);
                    await Assert.That(fresh.Read(Owner, f.Native.Selector).Closing).IsTrue();
                }
                try { f.Native.Read(); }
                catch (InvalidOperationException exception) { observed = exception; }
            }
            finally { await File.WriteAllBytesAsync(f.Native.JournalPath, original); }
            bool revived = false;
            try
            {
                f.Source.RetryStatusCanceledPurgeCancellationPersistence(f.Native.Selector);
                revived = true;
            }
            catch (InvalidOperationException) { }
            await Assert.That(observed is InvalidOperationException).IsTrue();
            await Assert.That(revived).IsFalse();
            await Assert.That(() => f.Native.Read()).Throws<InvalidOperationException>();
            await Assert.That(f.SelectedPurges).IsEqualTo(1);
        }
        finally
        {
            try { await f.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10)); }
            catch (InvalidOperationException) { }
        }
    }
}

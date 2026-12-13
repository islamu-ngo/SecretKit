using System.Diagnostics.CodeAnalysis;
using System.Net.Http.Json;
using System.Reflection;
using System.Text;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Dynamic;
using SecretKit.Infisical.Internal.Rotation;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Tests;

public sealed class SpanSerializationHardeningTests
{
    [Test]
    public async Task InfisicalAssemblyHasZeroRequiresUnreferencedCodeAndIsMarkedTrimmable()
    {
        Assembly assembly = typeof(InfisicalConnection).Assembly;

        bool isTrimmable = assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .Any(attribute => attribute.Key == "IsTrimmable" &&
                string.Equals(attribute.Value, "True", StringComparison.OrdinalIgnoreCase));
        await Assert.That(isTrimmable).IsTrue();

        const BindingFlags Any = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;
        MemberInfo[] annotatedMembers = assembly.GetTypes()
            .SelectMany(type => type.GetMembers(Any))
            .Where(member =>
                member.GetCustomAttribute<RequiresUnreferencedCodeAttribute>(inherit: false) is not null ||
                member.GetCustomAttribute<RequiresDynamicCodeAttribute>(inherit: false) is not null)
            .ToArray();
        await Assert.That(annotatedMembers).IsEmpty();
    }

    [Test]
    public async Task DatabaseCredentialsUseAccessorsVerifySpanLifecycleDisposalAndConcurrency()
    {
        using var wire = new DynamicWireFixture();
        await using var dynamicConnection = new InfisicalConnection(new("https://dynamic.test"), new FailureEvidenceTests.Tokens(), new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire) }, wire.Time);
        await using var client = new InfisicalDynamicClient(dynamicConnection, new(projectSlug: wire.Project, environmentSlug: wire.Environment, path: wire.FolderPath, wire.FolderId));
        InfisicalDynamicDefinition definition = await wire.CreateDatabaseAsync(client);
        using InfisicalDatabaseLease lease = (await client.AcquireDatabaseAsync(definition,
            new InfisicalDynamicMutationReceipt(definition.Target, InfisicalDynamicOperation.Acquire))).Value;

        using InfisicalDatabaseCredentials credentials = lease.CopyCredentials().Value;
        string expectedUsername = credentials.RevealUsername();
        string expectedPassword = credentials.RevealPassword();
        byte[] expectedUsernameUtf8 = Encoding.UTF8.GetBytes(expectedUsername);
        byte[] expectedPasswordUtf8 = Encoding.UTF8.GetBytes(expectedPassword);

        // Null callback validation must happen before validity or copy work.
        await Assert.That(() => credentials.UseUsername((SecretSpanAction)null!)).Throws<ArgumentNullException>();
        await Assert.That(() => credentials.UseUsername(0, (SecretSpanAction<int>)null!)).Throws<ArgumentNullException>();
        await Assert.That(() => credentials.UseUsername<int>((SecretSpanFunc<int>)null!)).Throws<ArgumentNullException>();
        await Assert.That(() => credentials.UseUsername<int, int>(0, (SecretSpanFunc<int, int>)null!)).Throws<ArgumentNullException>();
        await Assert.That(() => credentials.UsePassword((SecretSpanAction)null!)).Throws<ArgumentNullException>();
        await Assert.That(() => credentials.UsePassword(0, (SecretSpanAction<int>)null!)).Throws<ArgumentNullException>();
        await Assert.That(() => credentials.UsePassword<int>((SecretSpanFunc<int>)null!)).Throws<ArgumentNullException>();
        await Assert.That(() => credentials.UsePassword<int, int>(0, (SecretSpanFunc<int, int>)null!)).Throws<ArgumentNullException>();
        await Assert.That(() => credentials.UseUsernameUtf8((SecretUtf8SpanAction)null!)).Throws<ArgumentNullException>();
        await Assert.That(() => credentials.UseUsernameUtf8(0, (SecretUtf8SpanAction<int>)null!)).Throws<ArgumentNullException>();
        await Assert.That(() => credentials.UseUsernameUtf8<int>((SecretUtf8SpanFunc<int>)null!)).Throws<ArgumentNullException>();
        await Assert.That(() => credentials.UseUsernameUtf8<int, int>(0, (SecretUtf8SpanFunc<int, int>)null!)).Throws<ArgumentNullException>();
        await Assert.That(() => credentials.UsePasswordUtf8((SecretUtf8SpanAction)null!)).Throws<ArgumentNullException>();
        await Assert.That(() => credentials.UsePasswordUtf8(0, (SecretUtf8SpanAction<int>)null!)).Throws<ArgumentNullException>();
        await Assert.That(() => credentials.UsePasswordUtf8<int>((SecretUtf8SpanFunc<int>)null!)).Throws<ArgumentNullException>();
        await Assert.That(() => credentials.UsePasswordUtf8<int, int>(0, (SecretUtf8SpanFunc<int, int>)null!)).Throws<ArgumentNullException>();

        // Verify all 16 span and UTF-8 span accessors match expected values outside locks.
        string? observedUserAction = null;
        credentials.UseUsername(chars => observedUserAction = new string(chars));
        await Assert.That(observedUserAction).IsEqualTo(expectedUsername);

        string? observedUserStateAction = null;
        credentials.UseUsername("prefix:", (chars, prefix) => observedUserStateAction = prefix + new string(chars));
        await Assert.That(observedUserStateAction).IsEqualTo("prefix:" + expectedUsername);

        string observedUserFunc = credentials.UseUsername(chars => new string(chars));
        await Assert.That(observedUserFunc).IsEqualTo(expectedUsername);

        string observedUserStateFunc = credentials.UseUsername(42, static (chars, tag) => $"{tag}:{new string(chars)}");
        await Assert.That(observedUserStateFunc).IsEqualTo($"42:{expectedUsername}");

        string? observedPassAction = null;
        credentials.UsePassword(chars => observedPassAction = new string(chars));
        await Assert.That(observedPassAction).IsEqualTo(expectedPassword);

        string? observedPassStateAction = null;
        credentials.UsePassword("p:", (chars, prefix) => observedPassStateAction = prefix + new string(chars));
        await Assert.That(observedPassStateAction).IsEqualTo("p:" + expectedPassword);

        string observedPassFunc = credentials.UsePassword(chars => new string(chars));
        await Assert.That(observedPassFunc).IsEqualTo(expectedPassword);

        string observedPassStateFunc = credentials.UsePassword(7, static (chars, tag) => $"{tag}:{new string(chars)}");
        await Assert.That(observedPassStateFunc).IsEqualTo($"7:{expectedPassword}");

        byte[]? observedUserUtf8Action = null;
        credentials.UseUsernameUtf8(utf8 => observedUserUtf8Action = utf8.ToArray());
        await Assert.That(observedUserUtf8Action!.AsSpan().SequenceEqual(expectedUsernameUtf8)).IsTrue();

        byte[]? observedUserUtf8StateAction = null;
        credentials.UseUsernameUtf8(1, (utf8, _) => observedUserUtf8StateAction = utf8.ToArray());
        await Assert.That(observedUserUtf8StateAction!.AsSpan().SequenceEqual(expectedUsernameUtf8)).IsTrue();

        byte[] observedUserUtf8Func = credentials.UseUsernameUtf8(utf8 => utf8.ToArray());
        await Assert.That(observedUserUtf8Func.AsSpan().SequenceEqual(expectedUsernameUtf8)).IsTrue();

        bool userUtf8StateMatch = credentials.UseUsernameUtf8(expectedUsernameUtf8, static (utf8, expected) => utf8.SequenceEqual(expected));
        await Assert.That(userUtf8StateMatch).IsTrue();

        byte[]? observedPassUtf8Action = null;
        credentials.UsePasswordUtf8(utf8 => observedPassUtf8Action = utf8.ToArray());
        await Assert.That(observedPassUtf8Action!.AsSpan().SequenceEqual(expectedPasswordUtf8)).IsTrue();

        byte[]? observedPassUtf8StateAction = null;
        credentials.UsePasswordUtf8(1, (utf8, _) => observedPassUtf8StateAction = utf8.ToArray());
        await Assert.That(observedPassUtf8StateAction!.AsSpan().SequenceEqual(expectedPasswordUtf8)).IsTrue();

        byte[] observedPassUtf8Func = credentials.UsePasswordUtf8(utf8 => utf8.ToArray());
        await Assert.That(observedPassUtf8Func.AsSpan().SequenceEqual(expectedPasswordUtf8)).IsTrue();

        bool passUtf8StateMatch = credentials.UsePasswordUtf8(expectedPasswordUtf8, static (utf8, expected) => utf8.SequenceEqual(expected));
        await Assert.That(passUtf8StateMatch).IsTrue();

        // Reentrant Dispose inside the callback must not deadlock or corrupt the active span copy; subsequent calls fail closed.
        string reentrantResult = credentials.UsePassword(chars =>
        {
            credentials.Dispose();
            return new string(chars);
        });
        await Assert.That(reentrantResult).IsEqualTo(expectedPassword);
        await Assert.That(() => credentials.UseUsername(_ => { })).Throws<ObjectDisposedException>();
        await Assert.That(() => credentials.UsePasswordUtf8(_ => { })).Throws<ObjectDisposedException>();

        // Hold one callback of each encoding open across expiry, then check their original copies in place.
        using InfisicalDatabaseCredentials racingCopy = lease.CopyCredentials().Value;
        var bound = TimeSpan.FromSeconds(10);
        var utf16Entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var utf8Entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        // The synchronous span callbacks block on their own workers, not the thread pool.
        var workers = new List<Task<bool>>(2);
        try
        {
            workers.Add(Task.Factory.StartNew(() => racingCopy.UsePassword(chars =>
            {
                utf16Entered.SetResult();
                release.Task.WaitAsync(bound).GetAwaiter().GetResult();
                return chars.SequenceEqual(expectedPassword);
            }), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default));
            workers.Add(Task.Factory.StartNew(() => racingCopy.UsePasswordUtf8(bytes =>
            {
                utf8Entered.SetResult();
                release.Task.WaitAsync(bound).GetAwaiter().GetResult();
                return bytes.SequenceEqual(expectedPasswordUtf8);
            }), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default));

            await Task.WhenAll(utf16Entered.Task, utf8Entered.Task).WaitAsync(bound);
            wire.Time.Advance(TimeSpan.FromHours(1));
            await Assert.That(() => racingCopy.UseUsername(_ => { })).Throws<InvalidOperationException>();
            await Assert.That(() => racingCopy.UsePasswordUtf8(_ => { })).Throws<InvalidOperationException>();
        }
        finally
        {
            release.SetResult();
            await Task.WhenAll(workers);
        }
        foreach (var worker in workers)
            await Assert.That(await worker).IsTrue();
    }

    [Test]
    public async Task RotationPatchPreservesBooleanAndLoginProofAvoidsLohBuffer()
    {
        foreach (bool enabled in new[] { true, false })
        {
            using var request = RuntimeWire.UpdatePostgreSQLCredentialsRotation(
                "00000000-0000-0000-0000-000000000001",
                JsonContent.Create(new UpdatePostgreSQLCredentialsRotationInput { IsAutoRotationEnabled = enabled },
                    RotationWireContext.Default.UpdatePostgreSQLCredentialsRotationInput));
            using var stream = new MemoryStream();
            await request.Content!.CopyToAsync(stream);
            using var body = JsonDocument.Parse(stream.ToArray());
            await Assert.That(body.RootElement.EnumerateObject().Count()).IsEqualTo(1);
            await Assert.That(body.RootElement.GetProperty("isAutoRotationEnabled").GetBoolean()).IsEqualTo(enabled);
        }

        using var secret = SecretMaterial.FromText("proof-canary");
        // Warm once so JIT and type initialization are not counted as per-proof allocation.
        using (InfisicalLoginProof.Oidc("identity-1", secret)) { }
        long before = GC.GetAllocatedBytesForCurrentThread();
        using var proof = InfisicalLoginProof.Oidc("identity-1", secret);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        await Assert.That(allocated).IsLessThan(32 * 1024L);
    }
}

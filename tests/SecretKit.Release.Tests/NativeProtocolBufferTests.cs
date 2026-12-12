using SecretKit.TestFixtures;

namespace SecretKit.Release.Tests;

public sealed class NativeProtocolBufferTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task BoundedReadClearsBorrowedStorageAfterCompletionOrReadFailure(bool fail)
    {
        using var stream = new BorrowingStream(fail);
        if (fail)
            await Assert.That(async () => { await NativeRunProtocol.ReadBoundedAsync(stream, default); }).Throws<IOException>();
        else
        {
            byte[] payload = await NativeRunProtocol.ReadBoundedAsync(stream, default);
            await Assert.That(payload.SequenceEqual(new byte[] { 17, 23 })).IsTrue();
        }

        await Assert.That(stream.Borrowed.IsEmpty).IsFalse();
        await Assert.That(stream.Borrowed.Span.IndexOfAnyExcept((byte)0)).IsEqualTo(-1);
    }

    [Test]
    public async Task BoundedReadAcceptsExactLimitAndRejectsOneMoreByte()
    {
        int limit = NativeRunProtocol.MaximumBytes;
        byte[] input = new byte[limit + 1];
        input[limit - 1] = 23;
        input[limit] = 42;
        using var exact = new MemoryStream(input, index: 0, count: limit, writable: false);
        byte[] result = await NativeRunProtocol.ReadBoundedAsync(exact, default);
        await Assert.That(result.Length).IsEqualTo(limit);
        await Assert.That(result[^1]).IsEqualTo((byte)23);

        using var oversized = new MemoryStream(input, writable: false);
        await Assert.That(async () => { await NativeRunProtocol.ReadBoundedAsync(oversized, default); })
            .Throws<InvalidOperationException>().WithMessage("native-input-size");
    }

    private sealed class BorrowingStream(bool fail) : MemoryStream
    {
        internal Memory<byte> Borrowed { get; private set; }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!Borrowed.IsEmpty) return ValueTask.FromResult(0);
            Borrowed = buffer;
            buffer.Span[0] = 17;
            buffer.Span[1] = 23;
            return fail ? ValueTask.FromException<int>(new IOException("controlled-read-failure")) :
                ValueTask.FromResult(2);
        }
    }
}

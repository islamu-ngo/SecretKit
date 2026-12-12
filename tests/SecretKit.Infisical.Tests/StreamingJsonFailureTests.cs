using System.Text.Json;
using SecretKit.Internal;

namespace SecretKit.Infisical.Tests;

public sealed class StreamingJsonFailureTests
{
    [Test]
    [Arguments("""{"rows":[{"x":0,"x":1}]}""", 0)]
    [Arguments("""{"rows":[null,{"nested":{"x":0,"x":1}}]}""", 1)]
    [Arguments("""{"rows":[{"x":0},{"x":1,"x":2},{"x":3,"x":4}]}""", 1)]
    [Arguments("""{"r\u006fws":[{"x":0,"\u0078":1}]}""", 0)]
    public async Task RowEvidenceRetainsTheFirstInvalidRowWithoutCertifyingIt(string json, int firstInvalid)
    {
        using var response = new HttpResponseMessage { Content = new StringContent(json) };
        var rows = new JsonRowEvidence("rows");

        await Assert.That(await StreamingJson.ReadAcknowledgementAsync(response, 4096,
            StreamingFixtureContext.Default.StreamingFixture, default, rows: rows)).IsNotNull();

        await Assert.That(rows.FirstDuplicateRow).IsEqualTo(firstInvalid);
    }

    [Test]
    [Arguments("""{"rows":[],"outside":{"x":0,"x":1}}""")]
    [Arguments("""{"outer":{"rows":[{"x":0,"x":1}]}}""")]
    [Arguments("""{"rows":[],"r\u006fws":[]}""")]
    [Arguments("""{"rows":[{"x":0,"x":1,"s":"\uD800"}]}""")]
    [Arguments("""{"rows":[{"x":0,"x":1}],""")]
    public async Task RowRecoveryCannotWeakenEnvelopeOrUnicodeValidation(string json)
    {
        using var response = new HttpResponseMessage { Content = new StringContent(json) };
        var rows = new JsonRowEvidence("rows");

        await Assert.That(async () => await StreamingJson.ReadAcknowledgementAsync(response, 4096,
            StreamingFixtureContext.Default.StreamingFixture, default, rows: rows)).Throws<StructuralJsonException>();
    }

    [Test]
    public async Task DeferredDuplicatePropertiesStillConsumeTheObjectMemberBudget()
    {
        using var response = new HttpResponseMessage { Content = new StringContent("""{"rows":[{"x":0,"x":1}]}""") };
        var rows = new JsonRowEvidence("rows");

        await Assert.That(async () => await StreamingJson.ReadAcknowledgementAsync(response, 4096,
            StreamingFixtureContext.Default.StreamingFixture, default,
            new StreamingJsonLimits(MaximumMembers: 1, MaximumPropertyLength: 8, MaximumStringLength: 8), rows)).Throws<StructuralJsonException>();
    }

    [Test]
    [Arguments(false, true)]
    [Arguments(true, true)]
    [Arguments(true, false)]
    public async Task OnlyCompletedAcknowledgementsSurviveEofCancellation(bool acknowledgement, bool atEof)
    {
        using var cancellation = new CancellationTokenSource();
        using var body = new CancelAtReadBoundary("{}"u8.ToArray(), cancellation, atEof);
        using var response = new HttpResponseMessage { Content = new StreamContent(body) };

        if (acknowledgement && atEof)
            await Assert.That(await StreamingJson.ReadAcknowledgementAsync(response, 1024,
                StreamingFixtureContext.Default.StreamingFixture, cancellation.Token)).IsNotNull();
        else
            await Assert.That(async () =>
            {
                if (acknowledgement)
                    await StreamingJson.ReadAcknowledgementAsync(response, 1024,
                        StreamingFixtureContext.Default.StreamingFixture, cancellation.Token);
                else
                    await StreamingJson.ReadAsync(response, 1024,
                        StreamingFixtureContext.Default.StreamingFixture, cancellation.Token);
            }).Throws<OperationCanceledException>();
        await Assert.That(cancellation.IsCancellationRequested).IsTrue();
    }

    [Test]
    public async Task CancellationAtEofCannotAdmitAMalformedAcknowledgement()
    {
        using var cancellation = new CancellationTokenSource();
        using var body = new CancelAtReadBoundary("{\"skip\":["u8.ToArray(), cancellation, atEof: true);
        using var response = new HttpResponseMessage { Content = new StreamContent(body) };

        await Assert.That(async () => await StreamingJson.ReadAcknowledgementAsync(response, 1024,
            StreamingFixtureContext.Default.StreamingFixture, cancellation.Token)).Throws<StructuralJsonException>();
        await Assert.That(cancellation.IsCancellationRequested).IsTrue();
    }

    private sealed class CancelAtReadBoundary(byte[] bytes, CancellationTokenSource cancellation, bool atEof)
        : MemoryStream(bytes)
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            int read = await base.ReadAsync(buffer, token);
            if ((read == 0) == atEof) cancellation.Cancel();
            return read;
        }
    }

    [Test]
    [Arguments("""{"skip":{"a":0}}""", 1, 8, 8, true)]
    [Arguments("""{"skip":{"a":0,"b":0}}""", 1, 8, 8, false)]
    [Arguments("""{"skip":[{"x":[0]}]}""", 1, 8, 8, true)]
    [Arguments("""{"skip":[0,1]}""", 1, 8, 8, false)]
    [Arguments("""{"skip":[null,null]}""", 1, 8, 8, false)]
    [Arguments("""{"\u0061":0}""", 1, 1, 8, true)]
    [Arguments("""{"\u0061\u0062":0}""", 1, 1, 8, false)]
    [Arguments("""{"s":"\uD83D\uDE00"}""", 1, 1, 2, true)]
    [Arguments("""{"s":"\uD83D\uDE00"}""", 1, 1, 1, false)]
    [Arguments("""{"s":"\u00E9"}""", 1, 1, 1, true)]
    [Arguments("""{"s":"\n"}""", 1, 1, 1, true)]
    [Arguments("""{"s":"a\n"}""", 1, 1, 1, false)]
    public async Task StructuralBudgetsApplyToSkippedContentAndDecodedUtf16(
        string json, int members, int names, int strings, bool accepted)
    {
        using var response = new HttpResponseMessage { Content = new StringContent(json) };
        var limits = new StreamingJsonLimits(MaximumMembers: members, MaximumPropertyLength: names, MaximumStringLength: strings);

        if (accepted)
            await Assert.That(await StreamingJson.ReadAsync(response, 4096,
                StreamingFixtureContext.Default.StreamingFixture, default, limits)).IsNotNull();
        else
            await Assert.That(async () => await StreamingJson.ReadAsync(response, 4096,
                StreamingFixtureContext.Default.StreamingFixture, default, limits)).Throws<StructuralJsonException>();
    }

    [Test]
    public async Task ByteAccountingIncludesTheOverflowByte()
    {
        using var body = new MemoryStream(new byte[2048]);
        using var response = new HttpResponseMessage { Content = new StreamContent(body) };
        int consumed = 0;

        await Assert.That(async () => await StreamingJson.ReadAsync(response, 8,
            StreamingFixtureContext.Default.StreamingFixture,
            count => { consumed += count; return true; }, default)).Throws<ResponseBudgetExceededException>();

        await Assert.That(consumed).IsEqualTo(9);
    }

    [Test]
    public async Task SharedByteBudgetCanRejectAnOtherwiseValidResponse()
    {
        using var body = new MemoryStream("{}"u8.ToArray());
        using var response = new HttpResponseMessage { Content = new StreamContent(body) };
        int consumed = 0;

        await Assert.That(async () => await StreamingJson.ReadAsync(response, 1024,
            StreamingFixtureContext.Default.StreamingFixture,
            count => { consumed += count; return false; }, default)).Throws<ResponseBudgetExceededException>();

        await Assert.That(consumed).IsEqualTo(2);
    }

    [Test]
    public async Task IncompleteStringRejectsIrrecoverableUtf8BeforeReleasingItsPrefix()
    {
        var validator = new StreamingJsonValidator(32);
        byte[] input = [.. "{\"Material\":\"fixture\",\"skip\":\""u8, 0xff];
        try
        {
            await Assert.That(() => validator.Consume(input, final: false)).Throws<StructuralJsonException>();
        }
        finally { validator.ClearNames(); }
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task DisposalFaultPreservesOverflowOrCancellation(bool cancel)
    {
        using var cancellation = new CancellationTokenSource();
        using var body = new DisposalFaultBody(cancel ? cancellation : null);
        using var response = new HttpResponseMessage { Content = new StreamContent(body) };

        if (cancel)
            await Assert.That(async () => await StreamingJson.ReadAsync(response, 1024,
                StreamingFixtureContext.Default.StreamingFixture, cancellation.Token)).Throws<OperationCanceledException>();
        else
            await Assert.That(async () => await StreamingJson.ReadAsync(response, 1024,
                StreamingFixtureContext.Default.StreamingFixture, cancellation.Token)).Throws<ResponseBudgetExceededException>();

        await Assert.That(body.AttemptedDisposal).IsTrue();
    }

    [Test]
    [Arguments(false, false)]
    [Arguments(true, false)]
    [Arguments(false, true)]
    [Arguments(true, true)]
    public async Task FatalBodyDisposalEscapesReadAfterOverflowOrCancellation(bool cancel, bool wrapped)
    {
        using var cancellation = new CancellationTokenSource();
        Exception fatal = new OutOfMemoryException();
        if (wrapped) fatal = new IOException("secondary-canary", fatal);
        using var body = new DisposalFaultBody(cancel ? cancellation : null,
            cancel ? fatal : new AggregateException(new IOException("secondary-canary"), fatal));
        using var wire = new FailureEvidenceTests.Wire(_ => new(System.Net.HttpStatusCode.OK)
        {
            Content = new StreamContent(body)
        });
        await using var client = new InfisicalConnection(new("https://api.test"), new FailureEvidenceTests.Tokens(),
            new() { Transport = InfisicalTransportOptions.HostControlled(wire), MaximumResponseBytes = 1024 });

        await Assert.That(async () => await new InfisicalSecretClient(client).ReadAsync(
            FailureEvidenceTests.Reference(client), cancellation.Token)).Throws<OutOfMemoryException>();
    }

    [Test]
    public async Task InvalidBodyDiscardIsClearedBeforeNextRead()
    {
        using var body = new DiscardBody();
        using var response = new HttpResponseMessage { Content = new StreamContent(body) };

        await Assert.That(async () => await StreamingJson.ReadAsync(response, 1024,
            StreamingFixtureContext.Default.StreamingFixture, default)).Throws<StructuralJsonException>();

        await Assert.That(body.ClearedBeforeNextRead).IsTrue();
    }

    private sealed class DisposalFaultBody(CancellationTokenSource? cancellation, Exception? failure = null)
        : MemoryStream(new byte[2048])
    {
        public override bool CanSeek => false;
        internal bool AttemptedDisposal { get; private set; }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            cancellation?.Cancel();
            token.ThrowIfCancellationRequested();
            return base.ReadAsync(buffer, token);
        }
        public override ValueTask DisposeAsync()
        {
            AttemptedDisposal = true;
            base.Dispose(true);
            return ValueTask.FromException(failure ?? new IOException("Synthetic disposal fault."));
        }
    }

    private sealed class DiscardBody : Stream
    {
        private int _step;
        internal bool ClearedBeforeNextRead { get; private set; }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            token.ThrowIfCancellationRequested();
            switch (_step++)
            {
                case 0:
                    "[}"u8.CopyTo(buffer.Span);
                    return ValueTask.FromResult(2);
                case 1:
                    "canary"u8.CopyTo(buffer.Span);
                    return ValueTask.FromResult(6);
                default:
                    ClearedBeforeNextRead = buffer.Span[..6].IndexOfAnyExcept((byte)0) < 0;
                    return ValueTask.FromResult(0);
            }
        }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}

using System.Net;
using System.Text;
using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Tests;

public sealed class AuthenticationEnvelopeTests
{
    [Test]
    [Arguments("login", false)]
    [Arguments("login", true)]
    [Arguments("renew", false)]
    public async Task LargeCredentialsSerializeThroughTheirProtectedUtf8Transfer(string operation, bool unicode)
    {
        using var material = SecretMaterial.FromText(unicode
            ? string.Concat(Enumerable.Repeat("\U0001F600", 512)) : new string('a', 1024));
        using var wire = new FailureEvidenceTests.Wire(_ => new(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"accessToken":"issued","expiresIn":120,"accessTokenMaxTTL":0,"tokenType":"Bearer"}""")
        });
        var network = new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire) };
        var clock = new InfisicalTransportOwnershipTests.ShutdownClock();
        var origin = new Uri("https://auth.test");
        if (operation == "login")
        {
            using var client = new InfisicalUniversalAuthentication(origin, network, clock);
            using var result = (await client.LoginAsync("client", material, client.CreateReceipt())).Value;
        }
        else
        {
            await using var session = new InfisicalPeriodicTokenSession(origin, material,
                new InfisicalTokenLifetimeEvidence
                {
                    OriginalIssuedAt = clock.GetUtcNow(),
                    ExpiresAt = clock.GetUtcNow().AddMinutes(2),
                    Lifetime = InfisicalTokenLifetime.Periodic,
                    Period = TimeSpan.FromMinutes(2),
                    ReportedMaximumTtl = TimeSpan.Zero
                }, renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(5), network, clock);
            await Assert.That((await session.RenewAsync()).IsSuccess).IsTrue();
        }
        await Assert.That(wire.Requests).IsEqualTo(1);
    }

    [Test]
    [Arguments("")]
    [Arguments("\u0085")]
    [Arguments("\u0000")]
    [Arguments("oversized")]
    public async Task InvalidCredentialsRemainRejectedBeforeDispatch(string fault)
    {
        using var material = SecretMaterial.FromText(fault == "oversized" ? new string('a', 16385) : fault);
        using var wire = new FailureEvidenceTests.Wire(_ => throw new InvalidOperationException("Unexpected dispatch."));
        using var client = new InfisicalUniversalAuthentication(new("https://auth.test"),
            new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire) });
        var receipt = client.CreateReceipt();
        await Assert.That(async () => await client.LoginAsync("client", material, receipt)).Throws<ArgumentException>();
        await Assert.That(wire.Requests).IsEqualTo(0);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
    }

    [Test]
    public async Task ValidCredentialExceedingRequestBytesIsTooLargeWithoutDispatch()
    {
        using var material = SecretMaterial.FromText(new string('a', 2048));
        using var wire = new FailureEvidenceTests.Wire(_ => throw new InvalidOperationException("Unexpected dispatch."));
        using var client = new InfisicalUniversalAuthentication(new("https://auth.test"),
            new InfisicalNetworkOptions
            {
                MaximumRequestBytes = 1024,
                Transport = InfisicalTransportOptions.HostControlled(wire)
            });
        var receipt = client.CreateReceipt();

        var result = await client.LoginAsync("client", material, receipt);

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(result.Error?.Code).IsEqualTo(SecretErrorCode.RequestTooLarge);
        await Assert.That(wire.Requests).IsEqualTo(0);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
    }

    [Test]
    [Arguments("read")]
    [Arguments("login")]
    [Arguments("renew")]
    public async Task HeaderFirstRejectsAdvertisedOverflowWithoutReadingBody(string operation)
    {
        using var wire = new FailureEvidenceTests.Wire(_ => new(HttpStatusCode.OK) { Content = new ForbiddenBody() });
        var network = new InfisicalNetworkOptions
        { Transport = InfisicalTransportOptions.HostControlled(wire), MaximumResponseBytes = 1024 };
        using var material = SecretMaterial.FromText("test-token");
        var clock = new InfisicalTransportOwnershipTests.ShutdownClock();
        var origin = new Uri("https://header-first.test");
        SecretErrorCode? reason;
        if (operation == "read")
        {
            await using var client = new InfisicalConnection(origin, new FailureEvidenceTests.Tokens(), network, clock);
            reason = (await new InfisicalSecretClient(client).ReadAsync(FailureEvidenceTests.Reference(client))).Error?.Code;
        }
        else if (operation == "login")
        {
            using var client = new InfisicalUniversalAuthentication(origin, network, clock);
            var receipt = client.CreateReceipt();
            reason = (await client.LoginAsync("client", material, receipt)).Error?.Code;
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        }
        else
        {
            await using var session = new InfisicalPeriodicTokenSession(origin, material,
                new InfisicalTokenLifetimeEvidence
                {
                    OriginalIssuedAt = clock.GetUtcNow(),
                    ExpiresAt = clock.GetUtcNow().AddMinutes(2),
                    Lifetime = InfisicalTokenLifetime.Periodic,
                    Period = TimeSpan.FromMinutes(2),
                    ReportedMaximumTtl = TimeSpan.Zero
                }, renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(5), network, clock);
            reason = (await session.RenewAsync()).Error?.Code;
            await Assert.That(session.LastRenewal!.Evidence).IsEqualTo(InfisicalRenewalEvidence.PossiblyDispatched);
        }
        await Assert.That(reason).IsEqualTo(operation == "read" ? SecretErrorCode.ResponseTooLarge : SecretErrorCode.UncertainResponseTooLarge);
    }

    private sealed class ForbiddenBody : HttpContent
    {
        protected override bool TryComputeLength(out long length) { length = 1025; return true; }
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            throw new InvalidOperationException("Default completion tried to buffer a prohibited body.");
    }

    [Test]
    [Arguments("universal")]
    [Arguments("proof")]
    [Arguments("renewal")]
    [Arguments("revocation")]
    public async Task NativeAuthenticationAttemptsRetainPrivateThrottleEvidence(string owner)
    {
        var clock = new InfisicalTransportOwnershipTests.ShutdownClock();
        using var wire = new FailureEvidenceTests.Wire(_ => new HttpResponseMessage(HttpStatusCode.TooManyRequests)
        {
            Content = new StringContent("""{"reqId":"auth-private-canary","error":"RateLimitExceeded","statusCode":429,"message":"Rate limit exceeded. Please try again in 42 seconds"}""")
        });
        var network = new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire) };
        using var token = SecretMaterial.FromText("selected-token");
        SecretOutcome<object> outcome;
        if (owner == "universal")
        {
            using var client = new InfisicalUniversalAuthentication(new("https://auth.test"), network, clock);
            var receipt = client.CreateReceipt();
            outcome = (await client.LoginAsync("identity", token, receipt)).ConvertFailure<object>();
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Rejected);
        }
        else if (owner == "proof")
        {
            using var client = new InfisicalProofAuthentication(new("https://auth.test"), network, clock);
            using var proof = InfisicalLoginProof.Jwt("identity", token);
            var receipt = client.CreateReceipt();
            outcome = (await client.LoginAsync(proof, receipt)).ConvertFailure<object>();
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Rejected);
        }
        else if (owner == "revocation")
        {
            using var client = new InfisicalProofAuthentication(new("https://auth.test"), network, clock);
            var receipt = client.CreateRevocationReceipt();
            outcome = (await client.RevokeTokenAsync(token, receipt)).ConvertFailure<object>();
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Rejected);
            var reused = await client.RevokeTokenAsync(token, receipt);
            await Assert.That(reused.Error?.CorrelationId).IsNull();
        }
        else
        {
            await using var session = new InfisicalPeriodicTokenSession(new("https://auth.test"), token,
                new InfisicalTokenLifetimeEvidence
                {
                    OriginalIssuedAt = clock.GetUtcNow(),
                    ExpiresAt = clock.GetUtcNow().AddMinutes(2),
                    Lifetime = InfisicalTokenLifetime.Periodic,
                    Period = TimeSpan.FromMinutes(2),
                    ReportedMaximumTtl = TimeSpan.Zero
                }, renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(5), network, clock);
            outcome = (await session.RenewAsync()).ConvertFailure<object>();
            await Assert.That(session.State).IsEqualTo(InfisicalTokenSessionState.RecoveryRequired);
            await Assert.That(session.LastRenewal!.Evidence).IsEqualTo(InfisicalRenewalEvidence.PossiblyDispatched);
            var terminal = await session.RenewAsync();
            await Assert.That(terminal.Error?.Category).IsEqualTo(SecretErrorCategory.RecoveryRequired);
            await Assert.That(terminal.Error?.CorrelationId).IsNull();
            await Assert.That(terminal.Error?.RetryAfter).IsNull();
        }
        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Throttled);
        await Assert.That(outcome.Error?.RetryAfter).IsEqualTo(TimeSpan.FromSeconds(42));
        await Assert.That(outcome.Error?.CorrelationId!.Reveal()).IsEqualTo("auth-private-canary");
        await Assert.That(JsonSerializer.Serialize(outcome).Contains("canary", StringComparison.Ordinal)).IsFalse();
        await Assert.That(wire.Requests).IsEqualTo(1);
    }

    [Test]
    [Arguments("universal", "type")]
    [Arguments("proof", "type")]
    [Arguments("renewal", "type")]
    [Arguments("universal", "missing")]
    [Arguments("proof", "missing")]
    [Arguments("renewal", "missing")]
    [Arguments("universal", "lifetime")]
    [Arguments("proof", "lifetime")]
    [Arguments("renewal", "lifetime")]
    [Arguments("universal", "deep")]
    [Arguments("proof", "deep")]
    [Arguments("renewal", "deep")]
    [Arguments("universal", "large")]
    [Arguments("proof", "large")]
    [Arguments("renewal", "large")]
    public async Task AdditivePolicyRetainsKnownTypesLifetimeAndStructuralBounds(string owner, string mode)
    {
        const string valid = """{"accessToken":"issued-token","expiresIn":120,"accessTokenMaxTTL":0,"tokenType":"Bearer"}""";
        string body = mode switch
        {
            "type" => valid.Replace(oldValue: "\"tokenType\":\"Bearer\"", newValue: "\"tokenType\":12", StringComparison.Ordinal),
            "missing" => valid.Replace(oldValue: "\"expiresIn\":120,", newValue: "", StringComparison.Ordinal),
            "lifetime" => valid.Replace(oldValue: "\"expiresIn\":120", newValue: "\"expiresIn\":-1", StringComparison.Ordinal),
            "deep" => valid[..^1] + ""","metadata":{"a":{"b":{"c":{"d":{"e":{"f":{"g":{"h":{"i":1}}}}}}}}}}""",
            "large" => valid[..^1] + ",\"metadata\":\"" + new string('x', 2048) + "\"}",
            _ => throw new InvalidOperationException("Unexpected envelope fixture.")
        };
        var clock = new InfisicalTransportOwnershipTests.ShutdownClock();
        using var wire = new FailureEvidenceTests.Wire(_ => new HttpResponseMessage(HttpStatusCode.OK)
        { Content = new StringContent(body) });
        var network = new InfisicalNetworkOptions
        { Transport = InfisicalTransportOptions.HostControlled(wire), MaximumResponseBytes = 1024 };
        using var secret = SecretMaterial.FromText("input-token");
        if (owner == "universal")
        {
            using var client = new InfisicalUniversalAuthentication(new("https://auth.test"), network, clock);
            var receipt = client.CreateReceipt();
            var result = await client.LoginAsync("client", secret, receipt);
            if (result.IsSuccess) result.Value.Dispose();
            await Assert.That(result.IsSuccess).IsFalse();
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        }
        else if (owner == "proof")
        {
            using var client = new InfisicalProofAuthentication(new("https://auth.test"), network, clock);
            using var proof = InfisicalLoginProof.Jwt("identity", secret);
            var receipt = client.CreateReceipt();
            var result = await client.LoginAsync(proof, receipt);
            if (result.IsSuccess) result.Value.Dispose();
            await Assert.That(result.IsSuccess).IsFalse();
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        }
        else
        {
            await using var session = new InfisicalPeriodicTokenSession(new("https://auth.test"), secret,
                new InfisicalTokenLifetimeEvidence
                {
                    OriginalIssuedAt = clock.GetUtcNow(),
                    ExpiresAt = clock.GetUtcNow().AddMinutes(2),
                    Lifetime = InfisicalTokenLifetime.Periodic,
                    Period = TimeSpan.FromMinutes(2),
                    ReportedMaximumTtl = TimeSpan.Zero
                }, renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(5), network, clock);
            await Assert.That((await session.RenewAsync()).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
            await Assert.That(session.State).IsEqualTo(InfisicalTokenSessionState.RecoveryRequired);
            await Assert.That(session.LastRenewal!.Evidence).IsEqualTo(InfisicalRenewalEvidence.PossiblyDispatched);
        }
        await Assert.That(wire.Requests).IsEqualTo(1);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task RenewalAcceptsAdditionsButNeverDuplicateUnknownMembers(bool duplicate)
    {
        var clock = new InfisicalTransportOwnershipTests.ShutdownClock();
        using var wire = new FailureEvidenceTests.Wire(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"accessToken":"renewed-token","expiresIn":120,"accessTokenMaxTTL":0,"tokenType":"Bearer","metadata":1""" +
                (duplicate ? ""","metadata":2}""" : "}"))
        });
        using var token = SecretMaterial.FromText("original-token");
        await using var session = new InfisicalPeriodicTokenSession(new("https://auth.test"), token,
            new InfisicalTokenLifetimeEvidence
            {
                OriginalIssuedAt = clock.GetUtcNow(),
                ExpiresAt = clock.GetUtcNow().AddMinutes(2),
                Lifetime = InfisicalTokenLifetime.Periodic,
                Period = TimeSpan.FromMinutes(2),
                ReportedMaximumTtl = TimeSpan.Zero
            }, renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(5),
            new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire) }, clock);
        var status = (await session.RenewAsync()).Error?.Category;
        await Assert.That(status).IsEqualTo(duplicate ? SecretErrorCategory.Unknown : null);
        await Assert.That(session.LastRenewal!.Evidence).IsEqualTo(duplicate
            ? InfisicalRenewalEvidence.PossiblyDispatched : InfisicalRenewalEvidence.Applied);
    }

    [Test]
    [Arguments(false, """{"metadata":{"private":"unknown-canary"}}""", true)]
    [Arguments(true, """{"metadata":{"private":"unknown-canary"}}""", true)]
    [Arguments(false, """{"metadata":1,"metadata":2}""", false)]
    [Arguments(true, """{"metadata":1,"metadata":2}""", false)]
    [Arguments(false, """{"tokenType":12}""", false)]
    [Arguments(true, """{"expiresIn":"120"}""", false)]
    public async Task BoundedAdditionsAreIgnoredButAmbiguousEnvelopesAreRejected(bool proof, string extra, bool success)
    {
        string body = """{"accessToken":"issued-token","expiresIn":120,"accessTokenMaxTTL":30,"tokenType":"Bearer",""" +
            extra[1..];
        using var wire = new FailureEvidenceTests.Wire(_ => new HttpResponseMessage(HttpStatusCode.OK)
        { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        var network = new InfisicalNetworkOptions { Transport = InfisicalTransportOptions.HostControlled(wire) };
        using var secret = SecretMaterial.FromText("bootstrap-canary");
        if (proof)
        {
            using var authentication = new InfisicalProofAuthentication(new("https://auth.test"), network);
            using var input = InfisicalLoginProof.Jwt("identity", secret);
            var receipt = authentication.CreateReceipt();
            var outcome = await authentication.LoginAsync(input, receipt);
            if (outcome.IsSuccess) outcome.Value.Dispose();
            await Assert.That(outcome.IsSuccess).IsEqualTo(success);
            await Assert.That(receipt.Evidence).IsEqualTo(success ? DispatchEvidence.Applied : DispatchEvidence.PossiblyDispatched);
        }
        else
        {
            using var authentication = new InfisicalUniversalAuthentication(new("https://auth.test"), network);
            var receipt = authentication.CreateReceipt();
            var outcome = await authentication.LoginAsync("client", secret, receipt);
            if (outcome.IsSuccess) outcome.Value.Dispose();
            await Assert.That(outcome.IsSuccess).IsEqualTo(success);
            await Assert.That(receipt.Evidence).IsEqualTo(success ? DispatchEvidence.Applied : DispatchEvidence.PossiblyDispatched);
        }
        await Assert.That(wire.Requests).IsEqualTo(1);
    }
}

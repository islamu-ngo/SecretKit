using SecretKit.Core;
using SecretKit.Infisical;
using SecretKit.Infisical.Management;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class NativeAuthenticationTests
{
    [Test]
    public async Task TokenAuthorityRenewalAndBothRevocationRoutesHaveNativeEffect() =>
        await IdentitySetupTests.RunAsync(OwnedConformanceScenario.Authentication);

    internal static async Task VerifyAsync(Uri origin, IInfisicalTokenSource administrator,
        string organization, string identity, string project, string otherProject, string key,
        SecretMaterial expected, Action<string, string> record, CancellationToken cancellationToken)
    {
        using var transport = new ManagementTransport(origin, new() { AllowLoopbackDevelopmentHttp = true });
        var management = new ManagementClient(transport);
        var authority = new ManagementAuthority(management.Authority, administrator, organization);
        var policy = new TokenAuthConfigurationInput(accessTokenTTL: 600, accessTokenMaxTTL: 1200,
            accessTokenNumUsesLimit: 0);
        using var attach = IdentityAuthenticationOperations.AttachTokenAuth(organizationId: organization, identityId: identity, policy);
        _ = await Apply(attach,
            IdentityAuthenticationOperations.TokenAuthConfigurationTarget(organizationId: organization, identityId: identity, policy),
            "token-attach");
        var network = new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = true };
        foreach (bool generic in new[] { false, true })
        {
            string name = generic ? "Owned generic lifecycle" : "Owned token lifecycle";
            using var create = IdentityAuthenticationOperations.CreateToken(organizationId: organization, identityId: identity, name);
            using var issued = await Apply(create,
                IdentityAuthenticationOperations.TokenCreateTarget(organizationId: organization, identityId: identity, name), "token-create");
            record(arg1: "token", arg2: issued.Metadata.Id);
            await Assert.That(issued.Metadata.IdentityId == identity).IsTrue();
            await Assert.That(issued.Metadata.AuthMethod).IsEqualTo("token-auth");
            await Assert.That(issued.ExpiresIn.GetInt64()).IsEqualTo(600L);
            await Assert.That(issued.AccessTokenMaxTTL.GetInt64()).IsEqualTo(1200L);
            await using var session = new InfisicalPeriodicTokenSession(origin, issued.AccessToken,
                new InfisicalTokenLifetimeEvidence
                {
                    OriginalIssuedAt = issued.Metadata.CreatedAt,
                    ExpiresAt = issued.Metadata.CreatedAt.AddTicks(checked(issued.ExpiresIn.GetInt64() * TimeSpan.TicksPerSecond)),
                    Lifetime = InfisicalTokenLifetime.Finite,
                    ReportedMaximumTtl = TimeSpan.FromTicks(checked(issued.AccessTokenMaxTTL.GetInt64() * TimeSpan.TicksPerSecond))
                }, renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(10), network);
            await Assert.That(session.State).IsEqualTo(InfisicalTokenSessionState.Ready);
            await using var reader = new InfisicalConnection(origin, session, network);
            var readerSecrets = new InfisicalSecretClient(reader);
            var selected = new SecretReference(reader.Authority,
                new InfisicalSecretAddress(projectId: project, environment: "dev", folder: "/", key));
            await VerifyRead();
            var denied = await readerSecrets.ReadAsync(new SecretReference(reader.Authority,
                new InfisicalSecretAddress(projectId: otherProject, environment: "dev", folder: "/", key)), cancellationToken);
            if (denied.IsSuccess) denied.Value.Dispose();
            await Assert.That(denied.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
            var writeTarget = new SecretReference(reader.Authority,
                new InfisicalSecretAddress(projectId: project, environment: "dev", folder: "/", key: "SDK_NATIVE_TOKEN_DENIED"));
            var writeReceipt = reader.CreateReceipt(writeTarget);
            var write = await readerSecrets.CreateAsync(writeTarget, expected, writeReceipt, cancellationToken);
            await Assert.That(write.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
            await Assert.That(writeReceipt.Evidence).IsEqualTo(DispatchEvidence.Rejected);

            if (generic)
            {
                await Assert.That((await session.RenewAsync(cancellationToken)).IsSuccess).IsTrue();
                await Assert.That(session.LastRenewal!.Evidence).IsEqualTo(InfisicalRenewalEvidence.Applied);
                await VerifyRead();
                using var current = (await session.GetTokenAsync(cancellationToken)).Value;
                using var proof = new InfisicalProofAuthentication(origin, network);
                var receipt = proof.CreateRevocationReceipt();
                await Assert.That((await proof.RevokeTokenAsync(current.Material, receipt, cancellationToken)).Error?.Category)
                    .IsNull();
                await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
                await Assert.That((await proof.RevokeTokenAsync(current.Material, receipt, cancellationToken)).Error?.Category)
                    .IsEqualTo(SecretErrorCategory.Invalid);
            }
            else
            {
                using var revoke = IdentityAuthenticationOperations.RevokeToken(organizationId: organization, tokenId: issued.Metadata.Id);
                _ = await Apply(revoke, new(organizationId: organization, resourceId: issued.Metadata.Id), "token-revoke");
            }
            if (!generic)
            {
                using var inspect = IdentityAuthenticationOperations.GetToken(organizationId: organization, tokenId: issued.Metadata.Id);
                var metadata = await management.ExecuteAsync(inspect, authority,
                    authority.IssueGrant(inspect.OperationId, new(organizationId: organization, resourceId: issued.Metadata.Id)),
                    cancellationToken: cancellationToken);
                Require(metadata.Error?.Category, "revoked-token-inspection", DispatchEvidence.NotDispatched);
                await Assert.That(metadata.Value.IsAccessTokenRevoked == true).IsTrue();
            }
            // Generic revocation addresses the renewed credential, not an asserted
            // token-management row state. Both routes must deny an actual fresh read.
            var revoked = await readerSecrets.ReadAsync(selected, cancellationToken);
            if (revoked.IsSuccess) revoked.Value.Dispose();
            await Assert.That(revoked.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);

            async Task VerifyRead()
            {
                var result = await readerSecrets.ReadAsync(selected, cancellationToken);
                Require(result.Error?.Category, "token-runtime-read", DispatchEvidence.NotDispatched);
                using var observed = result.Value;
                await Assert.That(observed.Material.Reveal() == expected.Reveal()).IsTrue();
            }
        }
        Console.WriteLine("OWNED_NATIVE_TOKEN_RENEWAL_AND_REVOCATION_PASSED");

        async Task<T> Apply<T>(ManagementRequest<T> request, ManagementTarget target, string step) where T : notnull
        {
            var receipt = management.CreateReceipt(request);
            var result = await management.ExecuteAsync(request, authority,
                authority.IssueGrant(request.OperationId, target), receipt, cancellationToken);
            Require(result.Error?.Category, step, receipt.Evidence);
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
            return result.Value;
        }
    }

    private static void Require(SecretErrorCategory? status, string step, DispatchEvidence evidence)
    {
        if (status != null)
            throw new InvalidOperationException($"Owned native authentication {step}: {status}; evidence: {evidence}.");
    }
}

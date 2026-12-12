using SecretKit.Core;
using SecretKit.Infisical.Management;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class NativeBootstrapRecoveryTests
{
    [Test]
    public async Task ConsumedBootstrapCannotSurviveProcessLossWithoutExplicitRecovery() =>
        await IdentitySetupTests.RunAsync(OwnedConformanceScenario.BootstrapRecovery);

    internal static async Task VerifyAsync(Uri origin, IInfisicalTokenSource administrator,
        string organization, string identity, string project, string key, SecretMaterial expected,
        Action<string, string> record, CancellationToken cancellationToken)
    {
        using var transport = new ManagementTransport(origin, new() { AllowLoopbackDevelopmentHttp = true });
        var management = new ManagementClient(transport);
        var authority = new ManagementAuthority(management.Authority, administrator, organization);
        using var get = IdentityAuthenticationOperations.GetUniversalAuth(organizationId: organization, identityId: identity);
        var configuration = await management.ExecuteAsync(get, authority,
            authority.IssueGrant(get.OperationId, new(organizationId: organization, resourceId: identity)),
            cancellationToken: cancellationToken);
        Require(configuration.Error?.Category);
        string clientId = configuration.Value.ClientId!;
        string? consumedId = null;
        for (int generation = 0; generation < 2; generation++)
        {
            // Recovery is a new independently granted administrator operation.
            // Neither child receives the previous bootstrap or any ambient authority.
            using var create = IdentityAuthenticationOperations.CreateUniversalClientSecret(organizationId: organization, identityId: identity,
                ttl: 600, numUsesLimit: 1);
            var receipt = management.CreateReceipt(create);
            var created = await management.ExecuteAsync(create, authority,
                authority.IssueGrant(create.OperationId,
                    IdentityAuthenticationOperations.ClientSecretCreateTarget(organizationId: organization, identityId: identity,
                        ttl: 600, numUsesLimit: 1)), receipt, cancellationToken);
            Require(created.Error?.Category);
            await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
            using var secret = created.Value;
            record(arg1: "client-secret", arg2: secret.Metadata.Id);
            await Assert.That(secret.Metadata.Id != consumedId).IsTrue();
            var injection = new Dictionary<string, string>
            {
                ["SECRETKIT_RECOVERY_ORIGIN"] = origin.AbsoluteUri,
                ["SECRETKIT_RECOVERY_CLIENT_ID"] = clientId,
                ["SECRETKIT_RECOVERY_BOOTSTRAP"] = secret.ClientSecret.Reveal(),
                ["SECRETKIT_RECOVERY_PROJECT"] = project,
                ["SECRETKIT_RECOVERY_KEY"] = key,
                ["SECRETKIT_RECOVERY_EXPECTED"] = expected.Reveal()
            };
            var loginChild = await Child("LoginOnceAndRead", injection);
            await Assert.That(loginChild.Output.Contains("OWNED_CHILD_ONE_BOOTSTRAP_READ_PASSED",
                StringComparison.Ordinal)).IsTrue();
            using var inspect = IdentityAuthenticationOperations.GetUniversalClientSecret(organizationId: organization, identityId: identity,
                clientSecretId: secret.Metadata.Id);
            var metadata = await management.ExecuteAsync(inspect, authority,
                authority.IssueGrant(inspect.OperationId,
                    new(organizationId: organization, resourceId: identity, secondaryId: secret.Metadata.Id)),
                cancellationToken: cancellationToken);
            Require(metadata.Error?.Category);
            await Assert.That(metadata.Value.ClientSecretNumUses?.GetInt64()).IsEqualTo(1L);
            await Assert.That(metadata.Value.ClientSecretNumUsesLimit?.GetInt64()).IsEqualTo(1L);
            consumedId = secret.Metadata.Id;
            if (generation == 0)
            {
                var loss = await Child("RestartWithoutMaterialRequiresRecovery",
                    new Dictionary<string, string> { ["SECRETKIT_RECOVERY_ORIGIN"] = origin.AbsoluteUri });
                await Assert.That(loss.Output.Contains("OWNED_CHILD_RECOVERY_REQUIRED",
                    StringComparison.Ordinal)).IsTrue();
            }
        }
        Console.WriteLine("OWNED_PROCESS_LOSS_AND_EXPLICIT_RECOVERY_PASSED");

        async Task<(int ExitCode, string Output)> Child(string method, IReadOnlyDictionary<string, string> injection)
        {
            var result = await OwnedProcess.RunAsync("dotnet",
                [typeof(NativeBootstrapRecoveryTests).Assembly.Location,
                    "--treenode-filter", $"/*/*/BootstrapRecoveryChildTests/{method}", "--minimum-expected-tests", "1"],
                AppContext.BaseDirectory, injection, cancellationToken);
            await Assert.That(result.ExitCode).IsEqualTo(0);
            return result;
        }
    }

    private static void Require(SecretErrorCategory? status)
    {
        if (status != null)
            throw new InvalidOperationException($"Owned bootstrap recovery: {status}.");
    }
}

/// <summary>Only launched with a single exact child stage by the owned parent.</summary>
public sealed class BootstrapRecoveryChildTests
{
    [Test]
    public async Task LoginOnceAndRead()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var origin = Origin();
        var network = new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = true };
        using var bootstrap = SecretMaterial.FromText(Required("SECRETKIT_RECOVERY_BOOTSTRAP"));
        using var authentication = new InfisicalUniversalAuthentication(origin, network);
        var receipt = authentication.CreateReceipt();
        var login = await authentication.LoginAsync(Required("SECRETKIT_RECOVERY_CLIENT_ID"), bootstrap,
            receipt, cancellationToken: deadline.Token);
        await Assert.That(login.IsSuccess).IsTrue();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        using var issued = login.Value;
        await using var session = new InfisicalPeriodicTokenSession(origin, issued.Token.Material,
            Evidence(expiry: issued.ExpiresIn.TotalSeconds, maximum: issued.AccessTokenMaxTtl.TotalSeconds), renewBefore: TimeSpan.FromSeconds(10),
            requestTimeout: TimeSpan.FromSeconds(10), network);
        await using var reader = new InfisicalConnection(origin, session, network);
        var result = await new InfisicalSecretClient(reader).ReadAsync(new SecretReference(reader.Authority,
            new InfisicalSecretAddress(projectId: Required("SECRETKIT_RECOVERY_PROJECT"), environment: "dev", folder: "/",
                key: Required("SECRETKIT_RECOVERY_KEY"))), deadline.Token);
        await Assert.That(result.IsSuccess).IsTrue();
        using var value = result.Value;
        await Assert.That(value.Material.Reveal() == Required("SECRETKIT_RECOVERY_EXPECTED")).IsTrue();
        // Bypass the test runner's successful-test Console capture. This fixed
        // material-free marker is the parent process protocol, not diagnostics.
        await Console.OpenStandardOutput().WriteAsync("OWNED_CHILD_ONE_BOOTSTRAP_READ_PASSED\n"u8.ToArray());
    }

    [Test]
    public async Task RestartWithoutMaterialRequiresRecovery()
    {
        await Assert.That(Environment.GetEnvironmentVariable("SECRETKIT_RECOVERY_BOOTSTRAP")).IsNull();
        await Assert.That(Environment.GetEnvironmentVariable("SECRETKIT_LIVE_ADMIN_TOKEN")).IsNull();
        await using var session = new InfisicalPeriodicTokenSession(Origin(), null, Evidence(expiry: 3600, maximum: 7200),
            renewBefore: TimeSpan.FromSeconds(10), requestTimeout: TimeSpan.FromSeconds(10),
            new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = true });
        await Assert.That(session.State).IsEqualTo(InfisicalTokenSessionState.RecoveryRequired);
        await Assert.That((await session.GetTokenAsync(CancellationToken.None)).Error?.Category)
            .IsEqualTo(SecretErrorCategory.RecoveryRequired);
        await Assert.That((await session.RenewAsync()).Error?.Category).IsEqualTo(SecretErrorCategory.RecoveryRequired);
        await Assert.That(session.LastRenewal).IsNull();
        await Console.OpenStandardOutput().WriteAsync("OWNED_CHILD_RECOVERY_REQUIRED\n"u8.ToArray());
    }

    private static InfisicalTokenLifetimeEvidence Evidence(double expiry, double maximum)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return new()
        {
            OriginalIssuedAt = now,
            ExpiresAt = now.AddSeconds(expiry),
            ReportedMaximumTtl = TimeSpan.FromSeconds(maximum),
            Lifetime = InfisicalTokenLifetime.Finite
        };
    }

    private static Uri Origin()
    {
        var origin = new Uri(Required("SECRETKIT_RECOVERY_ORIGIN"));
        if (origin.Scheme != "http" || origin.Host != "127.0.0.1" || origin.IsDefaultPort ||
            origin.AbsolutePath != "/" || origin.Query.Length != 0 || origin.Fragment.Length != 0 ||
            origin.UserInfo.Length != 0)
            throw new InvalidOperationException("An owned loopback origin is required.");
        return origin;
    }

    private static string Required(string name) => Environment.GetEnvironmentVariable(name) ??
        throw new InvalidOperationException("Explicit child recovery input is missing.");
}

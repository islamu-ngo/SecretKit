using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

public sealed class InfisicalRotationCredentialHistoryTests
{
    private static readonly JsonSerializerOptions InputJson = new(InfisicalLifecycleFamilies.Options)
    {
        IgnoreReadOnlyProperties = false
    };

    [Test]
    [Arguments("GetAsync", "good", "observed")]
    [Arguments("RotateSecretsAsync", "good", "observed")]
    [Arguments("RotateSecretsAsync", "bad-delivery", "observer-unavailable")]
    [Arguments("RotateSecretsAsync", "appended-password", "observer-unavailable")]
    [Arguments("RotateSecretsAsync", "foreign-principal", "observer-unavailable")]
    public async Task IntendedSdkConsumerUsesProtectedNativeSessionBinding(string method, string mode, string reason)
    {
        var input = Input(InfisicalRotationProfile.MysqlCredentials);
        var store = new CredentialStore(input.Backend, accountA: input.Username1, accountB: input.Username2);
        using var wire = new RotationWire(store, revokePrevious: false, 1);
        await using var reads = new StaticReadBackend(store, wire, corruptPassword: mode == "bad-delivery", appendPassword: mode == "appended-password");
        var admission = InfisicalLifecycleFamilies.Catalog.Single(a =>
            a.Operation == "i.runtime.InfisicalRotationClient." + method);
        var row = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = admission.Operation,
            Variant = method == "GetAsync" ? "selector.exact" : "profile.MysqlCredentials",
            Scope = "owned-consumer-auth",
            Case = "independent-effect"
        }, admission.Member);
        var mysqlProfile = new JsonObject
        {
            ["host"] = input.Backend.Host,
            ["port"] = input.Backend.Port,
            ["database"] = input.Backend.Database,
            ["account"] = input.Backend.Account,
            ["username1"] = input.Username1,
            ["username2"] = input.Username2,
            ["accountHost1"] = "%",
            ["accountHost2"] = "%",
            ["rootCertificate"] = Path.Combine(Path.GetTempPath(), "selected-ca.pem"),
            ["timeoutSeconds"] = 10
        };
        var postgresProfile = (JsonObject)mysqlProfile.DeepClone();
        postgresProfile.Remove("accountHost1");
        postgresProfile.Remove("accountHost2");
        using var env = Environment(row, input, nativeAuthentication: mysqlProfile, postgresAuthentication: postgresProfile);
        bool native = false, postgres = false;
        var observer = InfisicalLifecycleObservers.FromInputs(env, InfisicalRotationClientEffects.Family,
            mysqlAuthenticationProcess: async (arguments, _, consume, token) =>
            {
                native = true;
                string path = arguments.Single(a => a.StartsWith("--defaults-file=", StringComparison.Ordinal))["--defaults-file=".Length..];
                byte[] options = await File.ReadAllBytesAsync(path, token);
                var active = store.Active;
                byte[] expectedOptions = Encoding.ASCII.GetBytes(
                    "[client]\nuser=\"" + active.User.Replace(oldValue: "\\", newValue: "\\\\").Replace(oldValue: "\"", newValue: "\\\"") +
                    "\"\npassword=\"" + active.Password.Replace(oldValue: "\\", newValue: "\\\\").Replace(oldValue: "\"", newValue: "\\\"") + "\"\n");
                bool matches = options.AsSpan().SequenceEqual(expectedOptions);
                byte[] output = matches ? Encoding.ASCII.GetBytes(
                    Convert.ToHexString(Encoding.UTF8.GetBytes(mode == "foreign-principal" ? "foreign@%" : active.User + "@%")) +
                    "\t" + Convert.ToHexString(Encoding.UTF8.GetBytes(input.Backend.Database)) + "\n") : [];
                byte[] error = matches ? [] : "ERROR 1045 (28000): fixture refusal\n"u8.ToArray();
                try
                {
                    using var stdout = new MemoryStream(output, writable: false);
                    using var stderr = new MemoryStream(error, writable: false);
                    await consume(arg1: stdout, arg2: stderr, token);
                    return matches ? 0 : 1;
                }
                finally
                {
                    Array.Clear(options);
                    Array.Clear(expectedOptions);
                    Array.Clear(output);
                    Array.Clear(error);
                }
            }, postgresAuthenticationProcess: (_, _, _, _) =>
            {
                postgres = true;
                throw new InvalidOperationException("wrong-native-profile");
            })!;
        var registry = new NativeCaseRegistry();
        InfisicalRotationClientEffects.Register(registry, env, [row], new RotationFactory(wire, store),
            new NativeConsumerBackend(store, observer), wire,
            selected => new InfisicalConnection(reads.Origin, selected.Tokens(NativeIdentityRole.Runtime),
                new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = true }));

        var result = (await NativeCaseRunner.RunAsync(registry, [row], default)).Single();

        await reads.Delivered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(native).IsTrue();
        await Assert.That(postgres).IsFalse();
        await Assert.That(reads.CompletedReads).IsEqualTo(2);
        await Assert.That(store.LiveAccounts).IsEqualTo(0);
        await Assert.That(store.Subscriptions).IsEqualTo(0);
    }

    [Test]
    [Arguments("GetAsync", "good", "observed")]
    [Arguments("RotateSecretsAsync", "good", "observed")]
    [Arguments("RotateSecretsAsync", "bad-delivery", "observer-unavailable")]
    [Arguments("RotateSecretsAsync", "appended-password", "observer-unavailable")]
    [Arguments("RotateSecretsAsync", "foreign-session", "observer-unavailable")]
    [Arguments("RotateSecretsAsync", "foreign-effective", "observer-unavailable")]
    [Arguments("RotateSecretsAsync", "foreign-database", "observer-unavailable")]
    public async Task IntendedSdkConsumerUsesProtectedPostgresSessionBinding(string method, string mode, string reason)
    {
        var input = Input(InfisicalRotationProfile.PostgresCredentials);
        var store = new CredentialStore(input.Backend, accountA: input.Username1, accountB: input.Username2);
        using var wire = new RotationWire(store, revokePrevious: false, 1);
        await using var reads = new StaticReadBackend(store, wire, corruptPassword: mode == "bad-delivery", appendPassword: mode == "appended-password");
        var admission = InfisicalLifecycleFamilies.Catalog.Single(a =>
            a.Operation == "i.runtime.InfisicalRotationClient." + method);
        var row = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = admission.Operation,
            Variant = method == "GetAsync" ? "selector.exact" : "profile.PostgresCredentials",
            Scope = "owned-postgres-consumer-auth",
            Case = "independent-effect"
        }, admission.Member);
        var profile = new JsonObject
        {
            ["host"] = input.Backend.Host,
            ["port"] = input.Backend.Port,
            ["database"] = input.Backend.Database,
            ["account"] = input.Backend.Account,
            ["username1"] = input.Username1,
            ["username2"] = input.Username2,
            ["rootCertificate"] = Path.Combine(Path.GetTempPath(), "selected-ca.pem"),
            ["timeoutSeconds"] = 10
        };
        var mysqlProfile = (JsonObject)profile.DeepClone();
        mysqlProfile["accountHost1"] = "%";
        mysqlProfile["accountHost2"] = "%";
        using var env = Environment(row, input, nativeAuthentication: mysqlProfile, postgresAuthentication: profile);
        using var remote = new UnexpectedObserverTransport();
        bool native = false, mysql = false;
        var observer = InfisicalLifecycleObservers.FromInputs(env, InfisicalRotationClientEffects.Family, remote,
            mysqlAuthenticationProcess: (_, _, _, _) => { mysql = true; throw new InvalidOperationException("wrong-native-profile"); },
            postgresAuthenticationProcess: async (_, environment, consume, token) =>
            {
                native = true;
                byte[] service = await File.ReadAllBytesAsync(environment["PGSERVICEFILE"], token);
                byte[] passfile = await File.ReadAllBytesAsync(environment["PGPASSFILE"], token);
                var active = store.Active;
                byte[] expectedService = Encoding.ASCII.GetBytes("[secretkit]\nuser=" + active.User + "\n");
                byte[] expectedPassfile = Encoding.ASCII.GetBytes(input.Backend.Host + ":" + input.Backend.Port + ":" +
                    input.Backend.Database + ":" + active.User + ":" +
                    active.Password.Replace(oldValue: "\\", newValue: "\\\\").Replace(oldValue: ":", newValue: "\\:") + "\n");
                bool matches = service.AsSpan().SequenceEqual(expectedService) && passfile.AsSpan().SequenceEqual(expectedPassfile);
                byte[] output = matches ? Encoding.ASCII.GetBytes(
                    Convert.ToHexString(Encoding.UTF8.GetBytes(mode == "foreign-session" ? "foreign" : active.User)).ToLowerInvariant() +
                    "\t" + Convert.ToHexString(Encoding.UTF8.GetBytes(mode == "foreign-effective" ? "foreign" : active.User)).ToLowerInvariant() +
                    "\t" + Convert.ToHexString(Encoding.UTF8.GetBytes(mode == "foreign-database" ? "foreign" : input.Backend.Database)).ToLowerInvariant() +
                    "\n") : [];
                byte[] error = matches ? [] : "fixture refusal\n"u8.ToArray();
                try
                {
                    using var stdout = new MemoryStream(output, writable: false);
                    using var stderr = new MemoryStream(error, writable: false);
                    await consume(arg1: stdout, arg2: stderr, token);
                    return matches ? 0 : 1;
                }
                finally
                {
                    Array.Clear(service);
                    Array.Clear(passfile);
                    Array.Clear(expectedService);
                    Array.Clear(expectedPassfile);
                    Array.Clear(output);
                    Array.Clear(error);
                }
            })!;
        var registry = new NativeCaseRegistry();
        InfisicalRotationClientEffects.Register(registry, env, [row], new RotationFactory(wire, store),
            new NativeConsumerBackend(store, observer), wire,
            selected => new InfisicalConnection(reads.Origin, selected.Tokens(NativeIdentityRole.Runtime),
                new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = true }));

        var result = (await NativeCaseRunner.RunAsync(registry, [row], default)).Single();

        await reads.Delivered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await Assert.That(result.ReasonCode).IsEqualTo(reason);
        await Assert.That(native).IsTrue();
        await Assert.That(mysql).IsFalse();
        await Assert.That(remote.Requests).IsEqualTo(0);
        await Assert.That(reads.CompletedReads).IsEqualTo(2);
        await Assert.That(store.LiveAccounts).IsEqualTo(0);
        await Assert.That(store.Subscriptions).IsEqualTo(0);
    }

    private sealed class UnexpectedObserverTransport : HttpMessageHandler
    {
        internal int Requests { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            throw new InvalidOperationException("unexpected-observer-request");
        }
    }

    private sealed class NativeConsumerBackend(CredentialStore store, InfisicalLifecycleObservers observer)
        : IInfisicalRotationBackendObserver
    {
        public ValueTask<RotationBackendFacts> MeasureAsync(RotationBackendCoordinate coordinate, CancellationToken token) =>
            store.MeasureAsync(coordinate, token);
        public ValueTask<IInfisicalRotationBackendSubscription> SubscribeAsync(RotationBackendCoordinate coordinate, CancellationToken token) =>
            store.SubscribeAsync(coordinate, token);
        public ValueTask<BackendAuthentication> AuthenticateAsync(RotationBackendCoordinate coordinate,
            SecretMaterial username, SecretMaterial password, CancellationToken token) =>
            observer.AuthenticateAsync(coordinate, username, password, token);
    }

    [Test]
    [Arguments(InfisicalRotationProfile.PostgresCredentials, false, 1, "observed")]
    [Arguments(InfisicalRotationProfile.MysqlCredentials, false, 1, "observed")]
    [Arguments(InfisicalRotationProfile.MssqlCredentials, false, 1, "observed")]
    [Arguments(InfisicalRotationProfile.PostgresCredentials, true, 1, "effect-mismatch")]
    [Arguments(InfisicalRotationProfile.MysqlCredentials, true, 1, "effect-mismatch")]
    [Arguments(InfisicalRotationProfile.MssqlCredentials, true, 1, "effect-mismatch")]
    [Arguments(InfisicalRotationProfile.PostgresCredentials, false, 2, "effect-mismatch")]
    [Arguments(InfisicalRotationProfile.MysqlCredentials, false, 2, "effect-mismatch")]
    [Arguments(InfisicalRotationProfile.MssqlCredentials, false, 2, "effect-mismatch")]
    public async Task ManualRotationRequiresRetainedPreviousActivePairAndExactlyOneGeneration(
        InfisicalRotationProfile profile, bool revokePrevious, int generationStep, string expectedReason)
    {
        // Given: independent account passwords, an owned rotation, and a real public static client.
        var input = Input(profile);
        var store = new CredentialStore(input.Backend, accountA: input.Username1, accountB: input.Username2);
        using var wire = new RotationWire(store, revokePrevious, generationStep);
        await using var reads = new StaticReadBackend(store, wire);
        var admission = InfisicalLifecycleFamilies.Catalog.Single(a =>
            a.Operation == "i.runtime.InfisicalRotationClient.RotateSecretsAsync");
        var row = new NativeCaseDefinition(new()
        {
            Provider = "Infisical",
            Operation = admission.Operation,
            Variant = "profile." + profile,
            Scope = "owned-history",
            Case = "independent-effect"
        }, admission.Member);
        using var env = Environment(row, input);
        var registry = new NativeCaseRegistry();
        InfisicalRotationClientEffects.Register(registry, env, [row], new RotationFactory(wire, store),
            store, wire, selected => new InfisicalConnection(reads.Origin, selected.Tokens(NativeIdentityRole.Runtime),
                new InfisicalNetworkOptions { AllowLoopbackDevelopmentHttp = true }));

        // When: the registered native family performs the manual rotation.
        var result = (await NativeCaseRunner.RunAsync(registry, [row], CancellationToken.None)).Single();

        // Then: cleanup and independent facts survive even a failed effect contract.
        await Assert.That(store.LiveAccounts).IsEqualTo(0);
        await Assert.That(store.Mutations).IsEqualTo(1);
        await Assert.That(store.Subscriptions).IsEqualTo(0);
        await Assert.That(result.ReasonCode).IsEqualTo(expectedReason);
        await Assert.That(result.Passed).IsEqualTo(expectedReason == "observed");
        if (expectedReason == "observed")
        {
            await reads.Delivered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await Assert.That(reads.CompletedReads).IsEqualTo(2);
            await Assert.That(store.ConsumerAuthentications).IsEqualTo(1);
        }
    }

    [Test]
    [Arguments(InfisicalRotationProfile.PostgresCredentials)]
    [Arguments(InfisicalRotationProfile.MysqlCredentials)]
    [Arguments(InfisicalRotationProfile.MssqlCredentials)]
    public async Task TwoSdkRotationsRetainPreviousPairAndRejectOnlyTheOverwrittenPair(
        InfisicalRotationProfile profile)
    {
        var input = Input(profile);
        var store = new CredentialStore(input.Backend, accountA: input.Username1, accountB: input.Username2);
        var address = new InfisicalRotationAddress(input.Sandbox.ProjectId, input.Sandbox.Environment,
            path: input.Sandbox.Parent + "/history", profile, Guid.NewGuid().ToString("D"));
        var row = InfisicalRotationMutationTests.Row(method: "RotateSecretsAsync", variant: "profile." + profile, boundary: "independent-effect");
        using var environment = Environment(row, input);
        using var wire = new RotationWire(store, revokePrevious: false, 1) { Address = address };
        await using var reads = new StaticReadBackend(store, wire);
        using var http = new HttpClient(wire, disposeHandler: false);
        var runtime = environment.Tokens(NativeIdentityRole.Runtime);
        await using var rotationConnection = new InfisicalConnection(environment.Origin, runtime,
            new() { Transport = InfisicalTransportOptions.HostControlled(http) });
        await using var consumer = new InfisicalConnection(reads.Origin, runtime,
            new() { AllowLoopbackDevelopmentHttp = true });
        var authority = rotationConnection.Authority;
        var rotation = new InfisicalRotationClient(rotationConnection, new(authority, runtime, address.ProjectId));
        var target = new SecretReference(authority, address);
        var secrets = new InfisicalSecretClient(consumer);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var token = deadline.Token;
        try
        {
            using var a0User = await ReadAsync("owned-user");
            using var a0Password = await ReadAsync("owned-password");
            await Assert.That(await AuthenticateAsync(user: a0User, password: a0Password)).IsEqualTo(BackendAuthentication.Accepted);

            await RotateAsync(1);
            using var b1User = await ReadAsync("owned-user");
            using var b1Password = await ReadAsync("owned-password");
            await Assert.That(await AuthenticateAsync(user: b1User, password: b1Password)).IsEqualTo(BackendAuthentication.Accepted);
            await Assert.That(await AuthenticateAsync(user: a0User, password: a0Password)).IsEqualTo(BackendAuthentication.Accepted);

            await RotateAsync(2);
            using var a2User = await ReadAsync("owned-user");
            using var a2Password = await ReadAsync("owned-password");
            await Assert.That(await AuthenticateAsync(user: a2User, password: a2Password)).IsEqualTo(BackendAuthentication.Accepted);
            await Assert.That(await AuthenticateAsync(user: a0User, password: a0Password)).IsEqualTo(BackendAuthentication.Rejected);
            await Assert.That(await AuthenticateAsync(user: b1User, password: b1Password)).IsEqualTo(BackendAuthentication.Accepted);
            await Assert.That(SameUsername(left: a2User.Material, right: a0User.Material) &&
                !SameUsername(left: a2User.Material, right: b1User.Material)).IsTrue();
            await Assert.That(store.Mutations).IsEqualTo(2);
        }
        finally { store.RevokeAll(); }
        await Assert.That((await store.MeasureAsync(input.Backend, CancellationToken.None)).Authentication)
            .IsEqualTo(BackendAuthentication.Rejected);
        await Assert.That(store.LiveAccounts).IsEqualTo(0);
        await Assert.That(store.Subscriptions).IsEqualTo(0);

        async Task<SecretRead> ReadAsync(string key)
        {
            var reference = new SecretReference(consumer.Authority, new InfisicalSecretAddress(address.ProjectId,
                input.Sandbox.Environment, address.Folder!, key));
            var read = await secrets.ReadAsync(reference, token);
            await Assert.That(read.IsSuccess).IsTrue();
            return read.Value;
        }

        ValueTask<BackendAuthentication> AuthenticateAsync(SecretRead user, SecretRead password) =>
            store.AuthenticateAsync(input.Backend, username: user.Material, password: password.Material, token);

        static bool SameUsername(SecretMaterial left, SecretMaterial right)
        {
            char[] a = left.ExportCharacters();
            char[] b = [];
            try
            {
                b = right.ExportCharacters();
                return a.AsSpan().SequenceEqual(b);
            }
            finally
            {
                Array.Clear(a);
                Array.Clear(b);
            }
        }

        async Task RotateAsync(long expectedGeneration)
        {
            await using var subscription = await store.SubscribeAsync(input.Backend, token);
            var receipt = new InfisicalRotationReceipt(target, InfisicalRotationAction.RotateSecrets);
            var result = await rotation.RotateSecretsAsync(target, receipt, cancellationToken: token);
            await Assert.That(result.IsSuccess).IsTrue();
            await Assert.That(receipt.Dispatch).IsEqualTo(InfisicalRotationDispatch.ResponseObserved);
            await Assert.That(receipt.Effect).IsEqualTo(InfisicalRotationEffect.AcceptedPending);
            var observed = await subscription.Observed.WaitAsync(token);
            await Assert.That(observed.Event).IsEqualTo(RotationBackendEvent.ManualCredentialChange);
            await Assert.That(observed.PasswordGeneration).IsEqualTo(expectedGeneration);
        }
    }

    private static InfisicalRotationClientEffects.RotationInput Input(InfisicalRotationProfile profile) =>
        new(new(ProjectId: "project", ProjectSlug: "project-slug", Environment: "env", EnvironmentId: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", Parent: "/owned"),
            "organization", profile, Guid.NewGuid().ToString("D"),
            new(profile, "owned-backend.invalid", 5432, Database: "owned-database", Account: "owned-account"),
            Username1: "owned-a", Username2: "owned-b", null, 1, Enabled: false, 128, AllowedActions: ["select"], DeniedActions: ["write"]);

    private static NativeEnvironment Environment(NativeCaseDefinition row,
        InfisicalRotationClientEffects.RotationInput input, JsonObject? nativeAuthentication = null,
        JsonObject? postgresAuthentication = null)
    {
        var family = new JsonObject
        {
            ["scopes"] = new JsonObject
            {
                [row.Key.Scope] = new JsonObject
                {
                    [row.Key.Operation] = new JsonObject
                    {
                        [row.Key.Variant] = new JsonObject
                        {
                            [row.Key.Case] = JsonSerializer.SerializeToNode(input, InputJson)
                        }
                    }
                }
            }
        };
        if (nativeAuthentication is not null) family["mysqlConsumerAuthentication"] = nativeAuthentication;
        if (postgresAuthentication is not null) family["postgresConsumerAuthentication"] = postgresAuthentication;
        if (nativeAuthentication is not null || postgresAuthentication is not null)
        {
            family["observer"] = new JsonObject
            {
                ["endpoint"] = "https://observer.invalid/owned/",
                ["token"] = "private-observer-token",
                ["identity"] = "independent-service",
                ["timeoutSeconds"] = 10
            };
        }
        return NativeEnvironment.Create(JsonSerializer.SerializeToElement(new
        {
            origin = "https://rotation.invalid/",
            setup = "setup",
            runtime = "runtime",
            denied = "denied",
            administrative = "administrative",
            observer = "observer",
            families = new JsonObject
            {
                [InfisicalRotationClientEffects.Family] = family
            }
        }, InputJson));
    }

    private sealed class CredentialStore(RotationBackendCoordinate coordinate, string accountA, string accountB)
        : IInfisicalRotationBackendObserver
    {
        private readonly Dictionary<string, string> accounts = new()
        {
            [accountA] = "owned-a-password-0",
            [accountB] = "owned-b-password-0"
        };
        private readonly object gate = new();
        private (string User, string Password) active = (accountA, "owned-a-password-0");
        private Subscription? subscription;
        private long generation;
        internal (string User, string Password) Active { get { lock (gate) return active; } }
        internal long Generation { get { lock (gate) return generation; } }
        internal int LiveAccounts { get { lock (gate) return accounts.Count; } }
        internal int Mutations { get; private set; }
        internal int Subscriptions { get; private set; }
        internal int ConsumerAuthentications { get; private set; }

        private BackendAuthentication Authenticate((string User, string Password) pair) =>
            accounts.TryGetValue(key: pair.User, value: out var password) && password == pair.Password ?
                BackendAuthentication.Accepted : BackendAuthentication.Rejected;

        internal void Rotate(bool revokePrevious, int generationStep)
        {
            lock (gate)
            {
                var armed = subscription ?? throw new InvalidOperationException("fixture-subscription-not-armed");
                var previousActive = active;
                string nextUser = active.User == accountA ? accountB : accountA;
                generation += generationStep;
                string nextPassword = "owned-password-" + generation;
                accounts[nextUser] = nextPassword;
                if (revokePrevious) accounts.Remove(previousActive.User);
                active = (nextUser, nextPassword);
                Mutations++;
                armed.Signal(new(coordinate, generation, Authentication: Authenticate(active), PreviousActiveCredentialAuthentication: Authenticate(previousActive),
                    AllowedActions: ["select"], DeniedActions: ["write"], RotationBackendEvent.ManualCredentialChange, DateTimeOffset.UtcNow));
            }
        }

        internal void RevokeAll() { lock (gate) accounts.Clear(); }
        public ValueTask<RotationBackendFacts> MeasureAsync(RotationBackendCoordinate requested, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            lock (gate)
            {
                if (requested != coordinate) throw new InvalidOperationException("fixture-coordinate");
                return ValueTask.FromResult(new RotationBackendFacts(coordinate, generation, Authentication: Authenticate(active),
                    PreviousActiveCredentialAuthentication: BackendAuthentication.Rejected, AllowedActions: ["select"], DeniedActions: ["write"], RotationBackendEvent.Snapshot, DateTimeOffset.UtcNow));
            }
        }

        public ValueTask<BackendAuthentication> AuthenticateAsync(RotationBackendCoordinate requested,
            SecretMaterial username, SecretMaterial password, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            lock (gate)
            {
                if (requested != coordinate) throw new InvalidOperationException("fixture-coordinate");
                ConsumerAuthentications++;
                return ValueTask.FromResult(Authenticate((username.Reveal(), password.Reveal())));
            }
        }

        public ValueTask<IInfisicalRotationBackendSubscription> SubscribeAsync(
            RotationBackendCoordinate requested, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            lock (gate)
            {
                if (requested != coordinate || subscription is { Pending: true })
                    throw new InvalidOperationException("fixture-subscription");
                Subscriptions++;
                subscription = new Subscription(() => { lock (gate) Subscriptions--; });
                return ValueTask.FromResult<IInfisicalRotationBackendSubscription>(subscription);
            }
        }

        private sealed class Subscription(Action disarm) : IInfisicalRotationBackendSubscription
        {
            private readonly TaskCompletionSource<RotationBackendFacts> signal =
                new(TaskCreationOptions.RunContinuationsAsynchronously);
            private bool disposed;
            public Task<RotationBackendFacts> Observed => signal.Task;
            internal bool Pending => !signal.Task.IsCompleted;
            internal void Signal(RotationBackendFacts facts) => signal.SetResult(facts);
            public ValueTask DisposeAsync()
            {
                if (!disposed) { disposed = true; disarm(); }
                return ValueTask.CompletedTask;
            }
        }
    }

    private sealed class RotationFactory(RotationWire wire, CredentialStore store) : IInfisicalRotationFixtureFactory
    {
        public ValueTask<IInfisicalRotationOwnedFixture> CreateAsync(NativeEnvironment env,
            InfisicalRotationClientEffects.RotationInput input, NativeCaseProbe probe, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            wire.Address = new(input.Sandbox.ProjectId, input.Sandbox.Environment,
                path: input.Sandbox.Parent + "/history-" + Guid.NewGuid().ToString("N"), input.Profile, Guid.NewGuid().ToString("D"));
            return ValueTask.FromResult<IInfisicalRotationOwnedFixture>(new OwnedFixture(wire.Address, input.Backend, store));
        }

        private sealed class OwnedFixture(InfisicalRotationAddress address, RotationBackendCoordinate coordinate,
            CredentialStore store) : IInfisicalRotationOwnedFixture
        {
            public InfisicalRotationAddress Address => address;
            public RotationBackendCoordinate Coordinate => coordinate;
            public string UsernameKey => "owned-user";
            public string PasswordKey => "owned-password";
            public ValueTask DisposeAsync() { store.RevokeAll(); return ValueTask.CompletedTask; }
        }
    }

    private sealed class RotationWire(CredentialStore store, bool revokePrevious, int generationStep) : HttpMessageHandler
    {
        internal InfisicalRotationAddress? Address { get; set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            var address = Address ?? throw new InvalidOperationException("fixture-address");
            if (address.Environment is not string environment || address.Folder is not string folder)
                throw new InvalidOperationException("fixture-address");
            string app = address.Profile switch
            {
                InfisicalRotationProfile.PostgresCredentials => "postgres",
                InfisicalRotationProfile.MysqlCredentials => "mysql",
                InfisicalRotationProfile.MssqlCredentials => "mssql",
                _ => throw new InvalidOperationException("fixture-profile")
            };
            string type = app + "-credentials";
            string path = "/api/v2/secret-rotations/" + type + "/" + address.RotationId;
            if (request.RequestUri!.Scheme != "https" || request.RequestUri.Host != "rotation.invalid" ||
                request.RequestUri.AbsolutePath != path && request.RequestUri.AbsolutePath != path + "/rotate-secrets")
                throw new InvalidOperationException("fixture-rotation-route");
            if (request.Method == HttpMethod.Post && request.RequestUri.AbsolutePath == path + "/rotate-secrets")
                store.Rotate(revokePrevious, generationStep);
            else if (request.Method != HttpMethod.Get || request.RequestUri.AbsolutePath != path)
                throw new InvalidOperationException("fixture-rotation-method");
            var projection = InfisicalRotationResponseProjection.CreateBase(
                (address.RotationId, address.ProjectId, environment, folder),
                ("owned-history", "history-connection", "Fixture"),
                (type, app, new { username1 = "owned-a", username2 = "owned-b" }),
                DateTimeOffset.UnixEpoch, new { username = "owned-user", password = "owned-password" });
            projection.Add("rotationStatus", store.Mutations == 0 ? "success" : "pending");
            projection.Add("lastRotationAttemptedAt", DateTimeOffset.UnixEpoch);
            projection.Add("lastRotatedAt", DateTimeOffset.UnixEpoch);
            projection.Add("isAutoRotationEnabled", value: false);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(JsonSerializer.Serialize(new { secretRotation = projection }),
                    Encoding.UTF8, "application/json")
            });
        }
    }

    private sealed class StaticReadBackend : IAsyncDisposable
    {
        private readonly CredentialStore store;
        private readonly RotationWire wire;
        private readonly bool corruptPassword;
        private readonly bool appendPassword;
        private readonly TcpListener listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource shutdown = new();
        private readonly List<Task> connections = [];
        private readonly Task accept;
        internal Uri Origin { get; }
        private int completedReads;
        internal int CompletedReads => Volatile.Read(ref completedReads);
        internal TaskCompletionSource Delivered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal StaticReadBackend(CredentialStore store, RotationWire wire, bool corruptPassword = false, bool appendPassword = false)
        {
            this.store = store;
            this.wire = wire;
            this.corruptPassword = corruptPassword;
            this.appendPassword = appendPassword;
            listener.Start();
            Origin = new($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/");
            accept = AcceptAsync();
        }

        private async Task AcceptAsync()
        {
            try
            {
                while (!shutdown.IsCancellationRequested)
                    connections.Add(ServeAsync(await listener.AcceptTcpClientAsync(shutdown.Token)));
            }
            catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
        }

        private async Task ServeAsync(TcpClient socket)
        {
            using (socket)
            using (var budget = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token))
            {
                budget.CancelAfter(TimeSpan.FromSeconds(15));
                var stream = socket.GetStream();
                var headers = new List<byte>();
                byte[] one = new byte[1];
                while (headers.Count < 32768)
                {
                    await stream.ReadExactlyAsync(one, budget.Token);
                    headers.Add(one[0]);
                    if (headers.Count >= 4 && headers.TakeLast(4).SequenceEqual("\r\n\r\n"u8.ToArray())) break;
                }
                if (headers.Count == 32768) throw new InvalidOperationException("fixture-header-budget");
                string[] lines = Encoding.ASCII.GetString(headers.ToArray()).Split("\r\n");
                string[] request = lines[0].Split(' ');
                var uri = new Uri(Origin, request[1]);
                var address = wire.Address ?? throw new InvalidOperationException("fixture-address");
                var query = uri.Query.TrimStart('?').Split('&').Select(p => p.Split('=', 2))
                    .ToDictionary(keySelector: p => Uri.UnescapeDataString(p[0]), elementSelector: p => Uri.UnescapeDataString(p[1]));
                if (request[0] != "GET" || !lines.Any(l => l.Equals("Authorization: Bearer runtime",
                    StringComparison.OrdinalIgnoreCase)) || query["projectId"] != address.ProjectId ||
                    query["environment"] != address.Environment || query["secretPath"] != address.Folder)
                    throw new InvalidOperationException("fixture-static-scope");
                var active = store.Active;
                string key = uri.AbsolutePath switch
                {
                    "/api/v4/secrets/owned-user" => "owned-user",
                    "/api/v4/secrets/owned-password" => "owned-password",
                    _ => throw new InvalidOperationException("fixture-static-key")
                };
                byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new
                {
                    secret = new
                    {
                        id = key,
                        _id = key,
                        workspace = address.ProjectId,
                        environment = address.Environment,
                        type = "shared",
                        secretPath = address.Folder,
                        secretKey = key,
                        secretValue = key == "owned-user" ? active.User : corruptPassword ? "wrong-password" :
                            appendPassword ? active.Password + "-corrupt" : active.Password,
                        secretValueHidden = false,
                        secretComment = "",
                        createdAt = DateTimeOffset.UnixEpoch,
                        updatedAt = DateTimeOffset.UnixEpoch,
                        version = store.Generation + 1
                    }
                });
                byte[] responseHeaders = Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 200 Fixture\r\nContent-Type: application/json\r\nContent-Length: {payload.Length}\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(responseHeaders, budget.Token);
                await stream.WriteAsync(payload, budget.Token);
                if (Interlocked.Increment(ref completedReads) == 2) Delivered.SetResult();
            }
        }

        public async ValueTask DisposeAsync()
        {
            await shutdown.CancelAsync();
            await accept;
            listener.Stop();
            await Task.WhenAll(connections).WaitAsync(TimeSpan.FromSeconds(15));
            shutdown.Dispose();
        }
    }
}

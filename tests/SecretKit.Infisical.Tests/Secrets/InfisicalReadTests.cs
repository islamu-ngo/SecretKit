using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Tests;

public sealed class InfisicalReadTests
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task SingleReadDeclaresBodyFreeObservationAtTheTransport(bool native)
    {
        bool observed = false;
        await using var connection = Client(new WireHandler((request, _) =>
        {
            observed = request.Method == HttpMethod.Get && request.Content is null &&
                request.Options.TryGetValue(SecretKit.Internal.HttpOperationMetadata.Key, out var intent) &&
                intent == SecretOperationSemantics.ReadOnly;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden));
        }));
        var client = new InfisicalSecretClient(connection);
        var reference = Reference(connection);
        var error = native ? (await client.ReadNativeAsync(reference)).Error : (await client.ReadAsync(reference)).Error;
        await Assert.That(error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That(observed).IsTrue();
    }

    [Test]
    [Arguments("workspace", "foreign-project")]
    [Arguments("environment", "foreign-environment")]
    [Arguments("secretPath", "/foreign")]
    [Arguments("type", "personal")]
    public async Task ReturnedScopeContradictionsNeverPublishCommonMaterial(string field, string foreign)
    {
        var secret = new Dictionary<string, object>
        {
            ["id"] = "resource-one",
            ["_id"] = "resource",
            ["secretComment"] = "",
            ["createdAt"] = "2026-01-01T00:00:00Z",
            ["updatedAt"] = "2026-01-01T00:00:00Z",
            ["workspace"] = "project",
            ["environment"] = "test",
            ["secretPath"] = "/",
            ["type"] = "shared",
            ["secretKey"] = "test-key",
            ["version"] = 1,
            ["secretValue"] = NewMaterial(),
            ["secretValueHidden"] = false
        };
        secret[field] = foreign;
        await using InfisicalConnection client = Client(new WireHandler((_, _) =>
            Task.FromResult(Json(new { secret }))));

        SecretOutcome<SecretRead> outcome = await new InfisicalSecretClient(client).ReadAsync(Reference(client));
        using SecretRead? read = outcome.IsSuccess ? outcome.Value : null;

        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(() => outcome.Value).Throws<InvalidOperationException>();
    }

    [Test]
    public async Task DuplicateInventoryRowsCannotBecomeCompleteFolderEvidence()
    {
        await using InfisicalConnection client = Client(new WireHandler((_, _) =>
            Task.FromResult(Json(new
            {
                secrets = new[]
                {
                    new { secretKey = "duplicate", version = 1 },
                    new { secretKey = "duplicate", version = 1 }
                }
            }))));

        SecretOutcome<SecretInventory> outcome = await new InfisicalInventoryClient(client).InspectAsync(
            new InfisicalInventoryScope(client.Authority, projectId: "project", environment: "test", folder: "/"));

        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(() => outcome.Value).Throws<InvalidOperationException>();
    }

    [Test]
    [Arguments("workspace", "foreign-project")]
    [Arguments("environment", "foreign-environment")]
    [Arguments("secretPath", "/foreign")]
    [Arguments("type", "personal")]
    public async Task ForeignInventoryRowsCannotBeRelabeledAsSelectedFolder(string field, string foreign)
    {
        var row = new Dictionary<string, object>
        {
            ["workspace"] = "project",
            ["environment"] = "test",
            ["secretPath"] = "/",
            ["type"] = "shared",
            ["secretKey"] = "one",
            ["version"] = 1,
            ["secretValue"] = "inventory-material-canary"
        };
        row[field] = foreign;
        await using InfisicalConnection client = Client(new WireHandler((_, _) =>
            Task.FromResult(Json(new { secrets = new[] { row } }))));
        var result = await new InfisicalInventoryClient(client).InspectAsync(new InfisicalInventoryScope(client.Authority, projectId: "project", environment: "test", folder: "/"));
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(() => result.Value).Throws<InvalidOperationException>();
        await Assert.That(JsonSerializer.Serialize(result).Contains("canary", StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    public async Task NativeReadPreservesBytesAndExplicitVersion()
    {
        string value = NewMaterial() + "\r\n \n";
        Uri? observed = null;
        await using InfisicalConnection client = Client(new WireHandler((request, _) =>
        {
            observed = request.RequestUri;
            return Task.FromResult(Json(new { secret = new { id = "resource", workspace = "project", environment = "test", secretPath = "/", type = "shared", _id = "resource", secretComment = "", createdAt = "2026-01-01T00:00:00Z", updatedAt = "2026-01-01T00:00:00Z", secretKey = "test-key", secretValue = value, secretValueHidden = false, version = 7 } }));
        }));
        var reference = Reference(client, version: 7);

        SecretOutcome<SecretRead> outcome = await new InfisicalSecretClient(client).ReadAsync(reference);

        using SecretRead read = outcome.Value;
        await Assert.That(read.Material.Reveal()).IsEqualTo(value);
        await Assert.That(read.Observation.Version).IsEqualTo("7");
        await Assert.That(observed!.AbsolutePath).IsEqualTo("/api/v4/secrets/test-key");
        await Assert.That(observed.Query.Contains("version=7", StringComparison.Ordinal)).IsTrue();
        await Assert.That(observed.Query.Contains("expandSecretReferences=false", StringComparison.Ordinal)).IsTrue();
    }

    [Test]
    public async Task RequestedVersionCannotBeSilentlySubstituted()
    {
        await using InfisicalConnection client = Client(new WireHandler((_, _) =>
            Task.FromResult(Json(new { secret = new { id = "resource", workspace = "project", environment = "test", secretPath = "/", type = "shared", _id = "resource", secretComment = "", createdAt = "2026-01-01T00:00:00Z", updatedAt = "2026-01-01T00:00:00Z", secretKey = "test-key", secretValue = NewMaterial(), secretValueHidden = false, version = 3 } }))));

        SecretOutcome<SecretRead> outcome = await new InfisicalSecretClient(client).ReadAsync(Reference(client, version: 7));

        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(() => outcome.Value).Throws<InvalidOperationException>();
    }

    [Test]
    public async Task ConcurrentIdentitiesWithSameKeyRetainIndependentValues()
    {
        string firstToken = NewMaterial();
        string secondToken = NewMaterial();
        string firstValue = NewMaterial();
        string secondValue = NewMaterial();
        var firstEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var secondEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        WireHandler Transport(TaskCompletionSource entered) => new(async (request, token) =>
        {
            string? bearer = request.Headers.Authorization!.Parameter;
            entered.SetResult();
            await release.Task.WaitAsync(token);
            return Json(new
            {
                secret = new
                {
                    id = "resource",
                    workspace = "project",
                    environment = "test",
                    secretPath = "/",
                    type = "shared",
                    _id = "resource",
                    secretComment = "",
                    createdAt = "2026-01-01T00:00:00Z",
                    updatedAt = "2026-01-01T00:00:00Z",
                    secretKey = "test-key",
                    secretValue = bearer == firstToken ? firstValue :
                        bearer == secondToken ? secondValue :
                        throw new InvalidOperationException("Unknown fixture identity."),
                    secretValueHidden = false,
                    version = 1
                }
            });
        });
        TokenSource Source(string token) => new(_ => ValueTask.FromResult(
            SecretOutcome<InfisicalAccessToken>.Success(new InfisicalAccessToken(SecretMaterial.FromText(token)))));
        await using InfisicalConnection first = Client(Transport(firstEntered), Source(firstToken));
        await using InfisicalConnection second = Client(Transport(secondEntered), Source(secondToken));
        Task<SecretOutcome<SecretRead>> firstPending = new InfisicalSecretClient(first).ReadAsync(Reference(first)).AsTask();
        Task<SecretOutcome<SecretRead>> secondPending = new InfisicalSecretClient(second).ReadAsync(Reference(second)).AsTask();
        await Task.WhenAll(firstEntered.Task, secondEntered.Task).WaitAsync(TimeSpan.FromSeconds(5));

        release.SetResult();

        SecretOutcome<SecretRead>[] outcomes = await Task.WhenAll(firstPending, secondPending);
        using SecretRead firstRead = outcomes[0].Value;
        using SecretRead secondRead = outcomes[1].Value;
        await Assert.That(firstRead.Material.Reveal()).IsEqualTo(firstValue);
        await Assert.That(secondRead.Material.Reveal()).IsEqualTo(secondValue);
        firstRead.Dispose();
        await Assert.That(secondRead.Material.Reveal()).IsEqualTo(secondValue);
    }

    [Test]
    public async Task InvalidTokenIsRejectedWithoutLeakingItsContents()
    {
        string canary = NewMaterial() + "\r\ninjected-header";
        var source = new TokenSource(_ => ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(
            new InfisicalAccessToken(SecretMaterial.FromText(canary)))));
        await using InfisicalConnection client = Client(new WireHandler((_, _) =>
            throw new InvalidOperationException("Invalid token dispatched.")), source);

        SecretOutcome<SecretRead> outcome = await new InfisicalSecretClient(client).ReadAsync(Reference(client));

        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(JsonSerializer.Serialize(outcome).Contains(canary, StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    public async Task PreDispatchCancellationDoesNotAcquireCredentials()
    {
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        var source = new TokenSource(_ => throw new InvalidOperationException("Cancelled credential acquisition."));
        await using InfisicalConnection client = Client(new WireHandler((_, _) =>
            throw new InvalidOperationException("Cancelled network dispatch.")), source);

        await Assert.That(async () => await new InfisicalSecretClient(client).ReadAsync(Reference(client), cancelled.Token))
            .Throws<OperationCanceledException>();
    }

    [Test]
    public async Task ShutdownCancelsAndDrainsActiveTransportBeforeReturning()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var response = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        InfisicalConnection client = Client(new WireHandler(async (_, token) =>
        {
            entered.SetResult();
            return await response.Task.WaitAsync(token);
        }));
        Task<SecretOutcome<SecretRead>> pending = new InfisicalSecretClient(client).ReadAsync(Reference(client)).AsTask();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        await client.DisposeAsync();

        await Assert.That(async () => await pending).Throws<OperationCanceledException>();
        await Assert.That(async () => await new InfisicalSecretClient(client).ReadAsync(Reference(client))).Throws<ObjectDisposedException>();
        await client.DisposeAsync();
    }

    [Test]
    [Arguments("true", SecretErrorCategory.Denied)]
    [Arguments("null", SecretErrorCategory.Unknown)]
    [Arguments("\"false\"", SecretErrorCategory.Unknown)]
    public async Task WithheldOrUnverifiedMaterialIsNeverDeliveryEvidence(string visibility, SecretErrorCategory? expected)
    {
        await using InfisicalConnection client = Client(new WireHandler((_, _) => Task.FromResult(Json(new
        {
            secret = new
            {
                id = "resource",
                workspace = "project",
                environment = "test",
                secretPath = "/",
                type = "shared",
                _id = "resource",
                secretComment = "",
                createdAt = "2026-01-01T00:00:00Z",
                updatedAt = "2026-01-01T00:00:00Z",
                secretKey = "test-key",
                secretValue = NewMaterial(),
                secretValueHidden = JsonSerializer.Deserialize<JsonElement>(visibility),
                version = 1
            }
        }))));

        SecretOutcome<SecretRead> outcome = await new InfisicalSecretClient(client).ReadAsync(Reference(client));

        await Assert.That(outcome.Error?.Category).IsEqualTo(expected);
        await Assert.That(() => outcome.Value).Throws<InvalidOperationException>();
    }

    [Test]
    public async Task MissingVisibilityEvidenceFailsClosed()
    {
        await using InfisicalConnection client = Client(new WireHandler((_, _) =>
            Task.FromResult(Json(new { secret = new { id = "resource", workspace = "project", environment = "test", secretPath = "/", type = "shared", _id = "resource", secretComment = "", createdAt = "2026-01-01T00:00:00Z", updatedAt = "2026-01-01T00:00:00Z", secretKey = "test-key", secretValue = NewMaterial(), version = 1 } }))));

        SecretOutcome<SecretRead> outcome = await new InfisicalSecretClient(client).ReadAsync(Reference(client));

        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
    }

    [Test]
    public async Task AuthenticationTransportFailureCannotExposeItsMessage()
    {
        string canary = NewMaterial();
        var source = new TokenSource(_ => throw new HttpRequestException(canary));
        await using InfisicalConnection client = Client(new WireHandler((_, _) =>
            throw new InvalidOperationException("Unauthenticated request dispatched.")), source);

        SecretOutcome<SecretRead> outcome = await new InfisicalSecretClient(client).ReadAsync(Reference(client));

        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Unavailable);
        await Assert.That(JsonSerializer.Serialize(outcome).Contains(canary, StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    public async Task ReturnedKeyCannotReplaceTheSelectedReference()
    {
        await using InfisicalConnection client = Client(new WireHandler((_, _) => Task.FromResult(Json(new
        {
            secret = new
            {
                id = "resource",
                workspace = "project",
                environment = "test",
                secretPath = "/",
                type = "shared",
                _id = "resource",
                secretComment = "",
                createdAt = "2026-01-01T00:00:00Z",
                updatedAt = "2026-01-01T00:00:00Z",
                secretKey = "other-key",
                secretValue = NewMaterial(),
                secretValueHidden = false,
                version = 1
            }
        }))));

        SecretOutcome<SecretRead> outcome = await new InfisicalSecretClient(client).ReadAsync(Reference(client));

        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
    }

    [Test]
    public async Task AbsoluteRetryDateUsesOneClockObservation()
    {
        DateTimeOffset retryAt = new(year: 2040, month: 1, day: 1, hour: 0, minute: 0, second: 0, TimeSpan.Zero);
        var clock = new AdvancingTime(retryAt.AddTicks(-5));
        await using InfisicalConnection client = Client(new WireHandler((_, _) =>
        {
            HttpResponseMessage response = Json(new { });
            response.StatusCode = HttpStatusCode.TooManyRequests;
            response.Headers.RetryAfter = new RetryConditionHeaderValue(retryAt);
            return Task.FromResult(response);
        }), time: clock);

        SecretOutcome<SecretRead> outcome = await new InfisicalSecretClient(client).ReadAsync(Reference(client));

        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Throttled);
        await Assert.That(outcome.Error?.RetryAfter!.Value >= TimeSpan.Zero).IsTrue();
    }

    [Test]
    public async Task ForeignAuthorityIsRejectedBeforeTransportOrCredentials()
    {
        var source = new TokenSource(_ => throw new InvalidOperationException("Unexpected credential acquisition."));
        await using InfisicalConnection client = Client(new WireHandler((_, _) =>
            throw new InvalidOperationException("Unexpected network dispatch.")), source);
        var reference = new SecretReference(new SecretAuthority(),
            new InfisicalSecretAddress(projectId: "project", environment: "test", folder: "/", key: "test-key"));

        SecretOutcome<SecretRead> outcome = await new InfisicalSecretClient(client).ReadAsync(reference);

        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
    }

    [Test]
    [Arguments(400, SecretErrorCategory.Invalid)]
    [Arguments(401, SecretErrorCategory.Denied)]
    [Arguments(403, SecretErrorCategory.Denied)]
    [Arguments(404, SecretErrorCategory.Unknown)]
    [Arguments(409, SecretErrorCategory.Conflict)]
    [Arguments(429, SecretErrorCategory.Throttled)]
    [Arguments(503, SecretErrorCategory.Unavailable)]
    [Arguments(302, SecretErrorCategory.Invalid)]
    public async Task ExpectedFailuresNeverBecomeAbsenceOrExposeBodies(int code, SecretErrorCategory? status)
    {
        string canary = NewMaterial();
        await using InfisicalConnection client = Client(new WireHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage((HttpStatusCode)code) { Content = new StringContent(canary) })));

        SecretOutcome<SecretRead> outcome = await new InfisicalSecretClient(client).ReadAsync(Reference(client));

        await Assert.That(outcome.Error?.Category).IsEqualTo(status);
        if (code == 404)
            await Assert.That(outcome.Error?.Code).IsEqualTo(SecretErrorCode.NotFoundOrInaccessible);
        await Assert.That(JsonSerializer.Serialize(outcome).Contains(canary, StringComparison.Ordinal)).IsFalse();
        await Assert.That(outcome.Error?.RetryAfter).IsNull();
    }

    [Test]
    public async Task ConcealedResourceCannotBecomeOptionalSecretOrMissingMetadata()
    {
        await using InfisicalConnection client = Client(new WireHandler((_, _) => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.NotFound)
            {
                Content = new StringContent("""{"statusCode":404,"error":"NotFound","message":"concealed"}""")
            })));
        var scope = client.CreateScope(projectId: "project", environment: "test");

        SecretOutcome<SecretRead> scopedRead = await scope.ReadAsync("test-key");
        await Assert.That(scopedRead.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(scopedRead.Error?.Code).IsEqualTo(SecretErrorCode.NotFoundOrInaccessible);
        await Assert.That(() => scopedRead.Value).Throws<InvalidOperationException>();
        await Assert.That((await new InfisicalSecretClient(client).ReadNativeAsync(Reference(client))).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That((await scope.InspectAsync("test-key")).Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
    }

    [Test]
    public async Task LocallyCompleteVisibleInventoryDoesNotProveMissingResource()
    {
        await using InfisicalConnection client = Client(new WireHandler((_, _) => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"secrets":[]}""") })));

        var result = await client.CreateScope(projectId: "project", environment: "test").InspectAsync("test-key");

        await Assert.That(result.IsSuccess).IsTrue();
        await Assert.That(result.Value.IsComplete).IsTrue();
        await Assert.That(result.Value.Selection.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(result.Value.Selection.Error?.Code).IsEqualTo(SecretErrorCode.NotFoundOrInaccessible);
    }

    [Test]
    [Arguments("", "test", "/")]
    [Arguments("project", "", "/")]
    [Arguments("project", "test", "/../foreign")]
    public async Task ScopeFactoryRejectsInvalidCoordinatesBeforeTransport(string project, string environment, string folder)
    {
        int calls = 0;
        await using InfisicalConnection client = Client(new WireHandler((_, _) =>
        {
            calls++;
            throw new InvalidOperationException("Scope construction must not use transport.");
        }));
        await Assert.That(() => client.CreateScope(projectId: project, environment, folder)).Throws<ArgumentException>();
        await Assert.That(calls).IsEqualTo(0);
    }

    [Test]
    public async Task InvalidJsonShapeProducesBoundedOutcome()
    {
        await using InfisicalConnection client = Client(new WireHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("[]") })));

        SecretOutcome<SecretRead> outcome = await new InfisicalSecretClient(client).ReadAsync(Reference(client));

        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
    }

    [Test]
    [Arguments("\"secretKey\":\"test-key\",\"version\":7,\"secretValueHidden\":true,\"secretValueHidden\":false")]
    [Arguments("\"secretKey\":\"test-key\",\"version\":7,\"secretValueHidden\":true,\"secretValue\\u0048idden\":false")]
    [Arguments("\"secretValueHidden\":false,\"version\":7,\"secretKey\":\"other-key\",\"secretKey\":\"test-key\"")]
    [Arguments("\"secretValueHidden\":false,\"secretKey\":\"test-key\",\"version\":3,\"version\":7")]
    public async Task DuplicateResponsePropertiesCannotPublishMaterial(string conflictingFields)
    {
        string canary = NewMaterial();
        string body = $$$"""
            {"secret":{"secretValue":"{{{canary}}}",{{{conflictingFields}}}}}
            """;
        await using InfisicalConnection client = Client(new WireHandler((_, _) => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            })));

        SecretOutcome<SecretRead> outcome = await new InfisicalSecretClient(client).ReadAsync(Reference(client, version: 7));
        using SecretRead? read = outcome.IsSuccess ? outcome.Value : null;

        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(() => outcome.Value).Throws<InvalidOperationException>();
        await Assert.That(JsonSerializer.Serialize(outcome).Contains(canary, StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    public async Task CancelledTokenAcquisitionStillDisposesAcquiredCopy()
    {
        using var cancellation = new CancellationTokenSource();
        using SecretMaterial copy = SecretMaterial.FromText(NewMaterial());
        var source = new TokenSource(_ =>
        {
            cancellation.Cancel();
            return ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(new InfisicalAccessToken(copy)));
        });
        await using InfisicalConnection client = Client(new WireHandler((_, _) =>
            throw new InvalidOperationException("Cancelled read dispatched.")), source);

        await Assert.That(async () => await new InfisicalSecretClient(client).ReadAsync(Reference(client), cancellation.Token))
            .Throws<OperationCanceledException>();

        await Assert.That(() => copy.Reveal()).Throws<ObjectDisposedException>();
    }

    [Test]
    public async Task InFlightCancellationReachesTransportAndPropagates()
    {
        using var cancellation = new CancellationTokenSource();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var cancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var response = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using InfisicalConnection client = Client(new WireHandler(async (_, token) =>
        {
            entered.SetResult();
            try
            {
                return await response.Task.WaitAsync(token);
            }
            catch (OperationCanceledException)
            {
                cancelled.SetResult();
                throw;
            }
        }));
        Task<SecretOutcome<SecretRead>> pending = new InfisicalSecretClient(client).ReadAsync(Reference(client), cancellation.Token).AsTask();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        cancellation.Cancel();

        await Assert.That(async () => await pending).Throws<OperationCanceledException>();
        await cancelled.Task.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Test]
    public async Task MetadataInventoryNeverExposesMaterialAndReportsTruncation()
    {
        string canary = NewMaterial();
        string? query = null;
        await using InfisicalConnection client = Client(new WireHandler((request, _) =>
        {
            query = request.RequestUri!.Query;
            return Task.FromResult(Json(new
            {
                secrets = new[]
                {
                    new { secretKey = "one", secretValue = canary, version = 1 },
                    new { secretKey = "two", secretValue = canary, version = 2 }
                }
            }));
        }));

        SecretOutcome<SecretInventory> outcome = await new InfisicalInventoryClient(client).InspectAsync(
            new InfisicalInventoryScope(client.Authority, projectId: "project", environment: "test", folder: "/", maximumItems: 1));

        await Assert.That(outcome.Value.Items.Count).IsEqualTo(1);
        await Assert.That(outcome.Value.IsComplete).IsFalse();
        await Assert.That(query!.Contains("viewSecretValue=false", StringComparison.Ordinal)).IsTrue();
        await Assert.That(JsonSerializer.Serialize(outcome.Value).Contains(canary, StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    public async Task ResponseBudgetFailsClosedBeforePublishingMaterial()
    {
        await using InfisicalConnection client = Client(new WireHandler((_, _) =>
            Task.FromResult(Json(new { secret = new { secretValue = new string('x', 2048), version = 1 } }))),
            maximumResponseBytes: 1024);

        SecretOutcome<SecretRead> outcome = await new InfisicalSecretClient(client).ReadAsync(Reference(client));

        await Assert.That(outcome.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
    }

    [Test]
    public async Task SensitiveCoordinatesAreNotFormattedOrSerialized()
    {
        const string canary = "protected-coordinate-canary";
        var address = new InfisicalSecretAddress(projectId: canary, environment: canary, folder: "/" + canary, key: canary);

        string json = JsonSerializer.Serialize(address);

        await Assert.That(json.Contains(canary, StringComparison.Ordinal)).IsFalse();
        await Assert.That(address.ToString().Contains(canary, StringComparison.Ordinal)).IsFalse();
    }

    private static string NewMaterial() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    private static SecretReference Reference(InfisicalConnection client, int? version = null) =>
        new(client.Authority, new InfisicalSecretAddress(projectId: "project", environment: "test", folder: "/", key: "test-key", version));

    private static HttpResponseMessage Json<T>(T response) => new(HttpStatusCode.OK)
    {
        Content = new StringContent(JsonSerializer.Serialize(response), Encoding.UTF8, "application/json")
    };

    private static InfisicalConnection Client(WireHandler transport, IInfisicalTokenSource? tokens = null,
        int maximumResponseBytes = 1024 * 1024, TimeProvider? time = null) =>
        new(new Uri("https://infisical.test"), tokens ?? new TokenSource(_ =>
            ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(
                new InfisicalAccessToken(SecretMaterial.FromText(NewMaterial()))))),
            new InfisicalNetworkOptions { MaximumResponseBytes = maximumResponseBytes }, time, transport);

    private sealed class AdvancingTime(DateTimeOffset start) : TimeProvider
    {
        private long _ticks;
        public override DateTimeOffset GetUtcNow() => start.AddTicks(Interlocked.Add(location1: ref _ticks, value: 2));
    }

    private sealed class TokenSource(
        Func<CancellationToken, ValueTask<SecretOutcome<InfisicalAccessToken>>> supply) : IInfisicalTokenSource
    {
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken) =>
            supply(cancellationToken);
    }

    private sealed class WireHandler(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken) => send(request, cancellationToken);
    }
}

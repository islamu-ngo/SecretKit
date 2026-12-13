using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Tests;

public sealed class IdentityAuthenticationTests
{
    private const string IdentityId = "11111111-1111-4111-8111-111111111111";
    private const string UniversalPath = "/api/v1/auth/universal-auth/identities/" + IdentityId;
    private const string TokenPath = "/api/v1/auth/token-auth/identities/" + IdentityId;
    private const string TokenIdentity = "22222222-2222-4222-8222-222222222222";
    private const string TokenMetadataPath = "/api/v1/auth/token-auth/identities/" + TokenIdentity;
    private const string Config = """{"id":"33333333-3333-4333-8333-333333333333","identityId":"11111111-1111-4111-8111-111111111111","clientId":"client-canary","createdAt":"2026-10-10T00:00:00Z","updatedAt":"2026-10-10T00:00:00Z","accessTokenTTL":10,"accessTokenMaxTTL":20,"accessTokenPeriod":120,"accessTokenNumUsesLimit":0,"lockoutEnabled":false}""";
    private const string Secret = """{"id":"secret","identityUAId":"33333333-3333-4333-8333-333333333333","description":"description-canary","clientSecretPrefix":"prefix-canary","createdAt":"2026-10-10T00:00:00Z","updatedAt":"2026-10-10T00:00:00Z","clientSecretTTL":0,"clientSecretNumUses":1,"clientSecretNumUsesLimit":2,"isClientSecretRevoked":false}""";
    private const string Token = """{"id":"token","identityId":"22222222-2222-4222-8222-222222222222","authMethod":"token-auth","name":null,"createdAt":"2026-10-10T00:00:00Z","updatedAt":"2026-10-10T00:00:00Z","accessTokenTTL":0,"accessTokenMaxTTL":0,"accessTokenPeriod":0,"accessTokenNumUses":0,"accessTokenNumUsesLimit":0,"isAccessTokenRevoked":false,"subOrganizationId":null,"accessTokenLastUsedAt":null,"accessTokenLastRenewedAt":null,"identityUAClientSecretId":null}""";

    [Test]
    [Arguments("9007199254740993", true)]
    [Arguments("0.12345678901234567890123456789", true)]
    [Arguments("1e999999999999999999999", true)]
    [Arguments("-0.00e999999999999999999999", true)]
    [Arguments("-1e-999999999999999999999", false)]
    [Arguments("null", false)]
    [Arguments("\"1\"", false)]
    public async Task LockoutAcknowledgementKeepsExactNonnegativeNumbers(string number, bool valid)
    {
        using var request = IdentityAuthenticationOperations.ClearUniversalAuthLockouts(organizationId: "org", IdentityId);
        using var transport = Transport(new Wire(HttpMethod.Post, path: UniversalPath + "/clear-lockouts",
            response: "{\"deleted\":" + number + "}"));
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, new Tokens(), "org");
        var receipt = client.CreateReceipt(request);
        var result = await client.ExecuteAsync(request, authority,
            authority.IssueGrant(request.OperationId, new(organizationId: "org", resourceId: IdentityId)), receipt);
        await Assert.That(result.Error?.Category).IsEqualTo(valid ? null : SecretErrorCategory.Unknown);
        await Assert.That(receipt.Evidence).IsEqualTo(valid ? DispatchEvidence.Applied : DispatchEvidence.PossiblyDispatched);
        if (valid) await Assert.That(result.Value.Deleted!.Value.Export()).IsEqualTo(number);
    }

    [Test]
    [Arguments("universal", "attach")]
    [Arguments("universal", "update")]
    [Arguments("universal", "get")]
    [Arguments("universal", "delete")]
    [Arguments("token", "attach")]
    [Arguments("token", "update")]
    [Arguments("token", "get")]
    [Arguments("token", "delete")]
    public async Task EightConfigurationRoutesUseFullIntentAndNativeExpiryFields(string strategy, string operation)
    {
        bool universal = strategy == "universal";
        var input = new UniversalAuthConfigurationInput(accessTokenTTL: 10, accessTokenMaxTTL: 20, 0, 120,
            clientSecretTrustedIps: [new("127.0.0.1/32")], accessTokenTrustedIps: [new("::1/128")], lockoutEnabled: false, lockoutThreshold: 2.5, lockoutDurationSeconds: 60.5, lockoutCounterResetSeconds: 30.5);
        var tokenInput = new TokenAuthConfigurationInput(accessTokenTTL: 0, accessTokenMaxTTL: 0, 0, [new("127.0.0.1/32")]);
        using var request = Configuration(strategy, operation, input, tokenInput);
        var method = operation switch { "attach" => HttpMethod.Post, "update" => HttpMethod.Patch, "get" => HttpMethod.Get, _ => HttpMethod.Delete };
        var configuration = JsonNode.Parse(Config)!.AsObject();
        if (!universal) { configuration.Remove("clientId"); configuration.Remove("lockoutEnabled"); }
        string response = new JsonObject { [universal ? "identityUniversalAuth" : "identityTokenAuth"] = configuration }.ToJsonString();
        var wire = new Wire(method, path: universal ? UniversalPath : TokenPath, response);
        using var transport = Transport(wire);
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, new Tokens(), "org");
        var approved = operation is "attach" or "update"
            ? universal ? IdentityAuthenticationOperations.UniversalAuthConfigurationTarget(organizationId: "org", IdentityId, input, operation == "update")
                : IdentityAuthenticationOperations.TokenAuthConfigurationTarget(organizationId: "org", IdentityId, tokenInput, operation == "update")
            : new ManagementTarget(organizationId: "org", resourceId: IdentityId);
        var receipt = request.IsMutation ? client.CreateReceipt(request) : null;
        var result = await client.ExecuteAsync(request, authority, authority.IssueGrant(
            "infisical." + method.Method.ToLowerInvariant() + ".v1.auth." + (universal ? "universal" : "token") +
            ".auth.identities.by.identityId", approved), receipt);
        await Assert.That(result.IsSuccess).IsTrue();
        await Assert.That(result.Value.AccessTokenPeriod?.GetDecimal()).IsEqualTo(120m);
        await Assert.That(result.Value.AccessTokenMaxTTL?.GetDecimal()).IsEqualTo(20m);
        await Assert.That(JsonSerializer.Serialize(result.Value)).IsEqualTo("{}");
        await Assert.That(wire.Observed).IsTrue();
        if (receipt is not null) await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await AssertClosed(request, approved, method, path: universal ? UniversalPath : TokenPath, response);
        if (operation is "attach" or "update")
        {
            using var body = JsonDocument.Parse(wire.Body!);
            await Assert.That(body.RootElement.GetProperty("accessTokenNumUsesLimit").GetInt64()).IsEqualTo(0L);
            if (universal)
            {
                await Assert.That(body.RootElement.GetProperty("lockoutEnabled").GetBoolean()).IsFalse();
                await Assert.That(body.RootElement.GetProperty("accessTokenPeriod").GetInt32()).IsEqualTo(120);
                await Assert.That(body.RootElement.GetProperty("clientSecretTrustedIps")[0].GetProperty("ipAddress").GetString()).IsEqualTo("127.0.0.1/32");
            }
            else await Assert.That(body.RootElement.TryGetProperty("accessTokenPeriod", out _)).IsFalse();
        }
        else await Assert.That(wire.Body is null).IsTrue();
    }

    [Test]
    [Arguments("secret-create")]
    [Arguments("secret-list")]
    [Arguments("secret-get")]
    [Arguments("secret-revoke")]
    [Arguments("clear-lockouts")]
    [Arguments("token-create")]
    [Arguments("token-list")]
    [Arguments("token-get")]
    [Arguments("token-rename")]
    [Arguments("token-revoke")]
    public async Task TenCredentialRoutesRemainTypedAndMaterialProtected(string operation)
    {
        var (method, path, response) = CredentialWire(operation);
        var wire = new Wire(method, path, response);
        using var transport = Transport(wire);
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, new Tokens(), "org");
        switch (operation)
        {
            case "secret-create":
                using (var request = IdentityAuthenticationOperations.CreateUniversalClientSecret(organizationId: "org", IdentityId, description: "", numUsesLimit: 2.5, ttl: 0))
                {
                    var result = await Execute(client, authority, request,
                        IdentityAuthenticationOperations.ClientSecretCreateTarget(organizationId: "org", IdentityId, description: "", numUsesLimit: 2.5, ttl: 0));
                    using var creation = result.Value;
                    using var copy = creation.ClientSecret.Copy();
                    creation.Dispose();
                    await Assert.That(copy.Reveal()).IsEqualTo("issued-secret-canary");
                    await Assert.That(creation.Metadata.ClientSecretTTL?.GetDecimal()).IsEqualTo(0m);
                    await Assert.That(creation.Metadata.ClientSecretNumUsesLimit?.GetDecimal()).IsEqualTo(2m);
                    await Assert.That(JsonSerializer.Serialize(creation)).IsEqualTo("{}");
                    await Assert.That(wire.Body).IsEqualTo("""{"description":"","numUsesLimit":2.5,"ttl":0}""");
                }
                break;
            case "secret-list":
                using (var request = IdentityAuthenticationOperations.ListUniversalClientSecrets(organizationId: "org", IdentityId))
                {
                    var result = await Execute(client, authority, request, new(organizationId: "org", resourceId: IdentityId));
                    await Assert.That(result.Value.Items.Single().Id).IsEqualTo("secret");
                    await Assert.That(result.Value.IsComplete).IsTrue();
                }
                break;
            case "secret-get":
            case "secret-revoke":
                using (var request = operation == "secret-get"
                    ? IdentityAuthenticationOperations.GetUniversalClientSecret(organizationId: "org", IdentityId, clientSecretId: "secret")
                    : IdentityAuthenticationOperations.RevokeUniversalClientSecret(organizationId: "org", IdentityId, clientSecretId: "secret"))
                {
                    var result = await Execute(client, authority, request, new(organizationId: "org", resourceId: IdentityId, secondaryId: "secret"));
                    await Assert.That(result.Value.Id).IsEqualTo("secret");
                    await Assert.That(JsonSerializer.Serialize(result.Value)).IsEqualTo("{}");
                }
                break;
            case "clear-lockouts":
                using (var request = IdentityAuthenticationOperations.ClearUniversalAuthLockouts(organizationId: "org", IdentityId))
                {
                    var result = await Execute(client, authority, request, new(organizationId: "org", resourceId: IdentityId));
                    await Assert.That(result.Value.Deleted?.GetDecimal()).IsEqualTo(2m);
                }
                break;
            case "token-create":
                using (var request = IdentityAuthenticationOperations.CreateToken(organizationId: "org", identityId: TokenIdentity, name: "", organizationSlug: "selected-org"))
                {
                    var result = await Execute(client, authority, request,
                        IdentityAuthenticationOperations.TokenCreateTarget(organizationId: "org", identityId: TokenIdentity, name: "", organizationSlug: "selected-org"));
                    using var creation = result.Value;
                    using var copy = creation.AccessToken.Copy();
                    creation.Dispose();
                    await Assert.That(copy.Reveal()).IsEqualTo("issued-token-canary");
                    await Assert.That(creation.ExpiresIn.GetDecimal()).IsEqualTo(120m);
                    await Assert.That(creation.AccessTokenMaxTTL.GetDecimal()).IsEqualTo(30m);
                    await Assert.That(creation.Metadata.Name.IsPresent).IsTrue();
                    await Assert.That(creation.Metadata.Name.IsNull).IsTrue();
                    await Assert.That(JsonSerializer.Serialize(creation)).IsEqualTo("{}");
                    await Assert.That(wire.Body).IsEqualTo("""{"name":"","organizationSlug":"selected-org"}""");
                }
                break;
            case "token-list":
                using (var request = IdentityAuthenticationOperations.ListTokens(organizationId: "org", identityId: TokenIdentity))
                {
                    var result = await Execute(client, authority, request, new(organizationId: "org", resourceId: TokenIdentity));
                    await Assert.That(result.Value.Items.Single().IdentityId).IsEqualTo(TokenIdentity);
                }
                break;
            case "token-get":
            case "token-rename":
                using (var request = operation == "token-get" ? IdentityAuthenticationOperations.GetToken(organizationId: "org", tokenId: "token")
                    : IdentityAuthenticationOperations.RenameToken(organizationId: "org", tokenId: "token", name: "renamed-canary"))
                {
                    var target = operation == "token-get" ? new ManagementTarget(organizationId: "org", resourceId: "token")
                        : IdentityAuthenticationOperations.TokenRenameTarget(organizationId: "org", tokenId: "token", name: "renamed-canary");
                    var result = await Execute(client, authority, request, target);
                    await Assert.That(result.Value.Id).IsEqualTo("token");
                    await Assert.That(JsonSerializer.Serialize(result.Value)).IsEqualTo("{}");
                }
                break;
            case "token-revoke":
                using (var request = IdentityAuthenticationOperations.RevokeToken(organizationId: "org", tokenId: "token"))
                {
                    var result = await Execute(client, authority, request, new(organizationId: "org", resourceId: "token"));
                    await Assert.That(result.Value.Message).IsEqualTo("revoked");
                }
                break;
        }
        await Assert.That(wire.Observed).IsTrue();
        async Task<SecretOutcome<T>> Execute<T>(ManagementClient selectedClient, ManagementAuthority selectedAuthority,
            ManagementRequest<T> request, ManagementTarget target) where T : notnull
        {
            await AssertClosed(request, target, method, path, response);
            return await IdentityAuthenticationTests.Execute(selectedClient, selectedAuthority, request, target);
        }
    }

    [Test]
    [Arguments("token-get", true)]
    [Arguments("token-get", false)]
    [Arguments("secret-get", true)]
    [Arguments("secret-get", false)]
    public async Task ExactCredentialGetRequiresReturnedRowIdToMatch(string operation, bool matchingId)
    {
        var (method, path, response) = CredentialWire(operation);
        bool token = operation == "token-get";
        string requestedId = token ? "token" : "secret";
        if (!matchingId)
        {
            JsonObject envelope = JsonNode.Parse(response)!.AsObject();
            envelope[token ? "token" : "clientSecretData"]!.AsObject()["id"] = "different-row";
            response = envelope.ToJsonString();
        }
        var wire = new Wire(method, path, response);
        using var transport = Transport(wire);
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, new Tokens(), "org");

        if (token)
            await Verify(IdentityAuthenticationOperations.GetToken(organizationId: "org", tokenId: requestedId),
                new(organizationId: "org", resourceId: requestedId), static row => row.Id);
        else
            await Verify(IdentityAuthenticationOperations.GetUniversalClientSecret(organizationId: "org", IdentityId, clientSecretId: requestedId),
                new(organizationId: "org", resourceId: IdentityId, secondaryId: requestedId), static row => row.Id);

        await Assert.That(wire.Requests).IsEqualTo(1);
        await Assert.That(wire.Body).IsNull();

        async Task Verify<T>(ManagementRequest<T> request, ManagementTarget target, Func<T, string> rowId)
            where T : notnull
        {
            using (request)
            {
                var result = await client.ExecuteAsync(request, authority, authority.IssueGrant(request.OperationId, target));
                await Assert.That(result.Error?.Category).IsEqualTo(matchingId ? null : SecretErrorCategory.Invalid);
                if (matchingId)
                    await Assert.That(rowId(result.Value)).IsEqualTo(requestedId);
            }
        }
    }

    [Test]
    [Arguments("policy")]
    [Arguments("secret")]
    [Arguments("token")]
    [Arguments("rename")]
    public async Task ChangedIntentCannotBorrowApprovedGrantBeforeCredentialAcquisition(string operation)
    {
        var wire = new Wire(HttpMethod.Post, path: UniversalPath, response: "{}");
        using var transport = Transport(wire);
        var client = new ManagementClient(transport);
        var tokens = new Tokens();
        var authority = new ManagementAuthority(client.Authority, tokens, "org");
        switch (operation)
        {
            case "policy":
                using (var request = IdentityAuthenticationOperations.AttachUniversalAuth(organizationId: "org", IdentityId, new(lockoutEnabled: false)))
                    await Denied(client, authority, request, IdentityAuthenticationOperations.UniversalAuthConfigurationTarget(organizationId: "org", IdentityId, new()));
                break;
            case "secret":
                using (var request = IdentityAuthenticationOperations.CreateUniversalClientSecret(organizationId: "org", IdentityId, ttl: 0))
                    await Denied(client, authority, request, IdentityAuthenticationOperations.ClientSecretCreateTarget(organizationId: "org", IdentityId));
                break;
            case "token":
                using (var request = IdentityAuthenticationOperations.CreateToken(organizationId: "org", IdentityId, organizationSlug: "foreign"))
                    await Denied(client, authority, request, IdentityAuthenticationOperations.TokenCreateTarget(organizationId: "org", IdentityId, organizationSlug: "approved"));
                break;
            default:
                using (var request = IdentityAuthenticationOperations.RenameToken(organizationId: "org", tokenId: "token", name: "foreign"))
                    await Denied(client, authority, request, IdentityAuthenticationOperations.TokenRenameTarget(organizationId: "org", tokenId: "token", name: "approved"));
                break;
        }
        await Assert.That(tokens.Acquired).IsFalse();
        await Assert.That(wire.Observed).IsFalse();
    }

    [Test]
    public async Task NativeInputBudgetsAndOmissionRemainDistinct()
    {
        await Assert.That(() => new UniversalAuthConfigurationInput(accessTokenTTL: -1)).Throws<ArgumentException>();
        await Assert.That(() => new UniversalAuthConfigurationInput(lockoutThreshold: double.NaN)).Throws<ArgumentException>();
        await Assert.That(() => new TokenAuthConfigurationInput(accessTokenTrustedIps: [])).Throws<ArgumentException>();
        await Assert.That(() => new IdentityTrustedIp("https://untrusted.test")).Throws<ArgumentException>();
        var ips = new List<IdentityTrustedIp> { new("127.0.0.1/32") };
        var input = new TokenAuthConfigurationInput(accessTokenTrustedIps: ips);
        ips.Clear();
        await Assert.That(input.AccessTokenTrustedIps!.Count).IsEqualTo(1);
        using var request = IdentityAuthenticationOperations.AttachUniversalAuth(organizationId: "org", IdentityId, new());
        using var explicitFalse = IdentityAuthenticationOperations.AttachUniversalAuth(organizationId: "org", IdentityId, new(lockoutEnabled: false));
        await Assert.That(request.Target.SecondaryId == explicitFalse.Target.SecondaryId).IsFalse();
    }

    [Test]
    [Arguments("foreign-identity")]
    [Arguments("foreign-token")]
    [Arguments("duplicate")]
    [Arguments("oversize")]
    [Arguments("lost")]
    public async Task UncertainCredentialResponsesNeverExposeMaterialOrReplay(string mode)
    {
        string data = mode switch
        {
            "foreign-identity" => Token.Replace(oldValue: TokenIdentity,
                newValue: "33333333-3333-4333-8333-333333333333", StringComparison.Ordinal),
            "foreign-token" => Token.Replace(oldValue: "\"id\":\"token\"", newValue: "\"id\":\"foreign\"", StringComparison.Ordinal),
            _ => Token
        };
        if (mode == "foreign-identity")
        {
            using var original = JsonDocument.Parse(Token);
            using var mutated = JsonDocument.Parse(data);
            await Assert.That(original.RootElement.GetProperty("identityId").GetString())
                .IsEqualTo(TokenIdentity);
            await Assert.That(mutated.RootElement.GetProperty("identityId").GetString())
                .IsEqualTo("33333333-3333-4333-8333-333333333333");
        }
        string response = "{\"token\":" + data + (mode == "duplicate" ? ",\"token\":" + data : "") + "}";
        if (mode == "oversize") response = new string('x', 1024 * 1024 + 1);
        var wire = new Wire(HttpMethod.Patch, path: "/api/v1/auth/token-auth/tokens/token", response, mode == "lost");
        using var transport = Transport(wire);
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, new Tokens(), "org");
        using var request = IdentityAuthenticationOperations.RenameToken(organizationId: "org", tokenId: "token", name: "renamed-canary");
        var receipt = client.CreateReceipt(request);
        var grant = authority.IssueGrant("infisical.patch.v1.auth.token.auth.tokens.by.tokenId",
            IdentityAuthenticationOperations.TokenRenameTarget(organizationId: "org", tokenId: "token", name: "renamed-canary"));
        var result = await client.ExecuteAsync(request, authority, grant, receipt);
        // The token-only route echoes no selected identity; that missing scope cannot be invented.
        await Assert.That(result.Error?.Category).IsEqualTo(mode == "foreign-identity" ? null :
            mode == "foreign-token" ? SecretErrorCategory.Invalid : SecretErrorCategory.Unknown);
        await Assert.That(receipt.Evidence).IsEqualTo(mode == "foreign-identity" ? DispatchEvidence.Applied : DispatchEvidence.PossiblyDispatched);
        var replay = await client.ExecuteAsync(request, authority, grant, receipt);
        await Assert.That(replay.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(wire.Requests).IsEqualTo(1);
    }

    [Test]
    public async Task ListRejectsForeignIdentityInsteadOfInventingScope()
    {
        var wire = new Wire(HttpMethod.Get, path: TokenMetadataPath + "/tokens",
            response: "{\"tokens\":[" + Token.Replace(oldValue: TokenIdentity, newValue: "33333333-3333-4333-8333-333333333333", StringComparison.Ordinal) + "]}");
        using var transport = Transport(wire);
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, new Tokens(), "org");
        using var request = IdentityAuthenticationOperations.ListTokens(organizationId: "org", identityId: TokenIdentity);
        var result = await client.ExecuteAsync(request, authority,
            authority.IssueGrant("infisical.get.v1.auth.token.auth.identities.by.identityId.tokens", new(organizationId: "org", resourceId: TokenIdentity)));
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
    }

    [Test]
    public async Task CanceledCredentialCreateRetainsCommittedLossWithoutReplay()
    {
        var wire = new CommittedWire();
        using var transport = new ManagementTransport(new("https://management.test"), 1024 * 1024, null, allowLoopbackDevelopmentHttp: false, wire);
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, new Tokens(), "org");
        using var request = IdentityAuthenticationOperations.CreateToken(organizationId: "org", IdentityId);
        var receipt = client.CreateReceipt(request);
        var grant = authority.IssueGrant("infisical.post.v1.auth.token.auth.identities.by.identityId.tokens",
            IdentityAuthenticationOperations.TokenCreateTarget(organizationId: "org", IdentityId));
        using var cancellation = new CancellationTokenSource();
        Task committed = wire.Committed.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Task<SecretOutcome<TokenAuthTokenCreation>> pending = client.ExecuteAsync(request, authority, grant,
            receipt, cancellation.Token).AsTask();
        await committed;
        cancellation.Cancel();
        await Assert.That(async () => await pending).Throws<OperationCanceledException>();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        var replay = await client.ExecuteAsync(request, authority, grant, receipt);
        await Assert.That(replay.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(wire.Requests).IsEqualTo(1);
    }

    [Test]
    [Arguments(false, SecretErrorCategory.Invalid)]
    [Arguments(true, SecretErrorCategory.Unknown)]
    public async Task RejectedTokenPageClassifiesTheFirstFailedRow(bool malformedFirst, SecretErrorCategory? expected)
    {
        string malformed = Token.Replace(oldValue: "\"accessTokenTTL\":0", newValue: "\"accessTokenTTL\":null", StringComparison.Ordinal);
        string foreign = Token.Replace(oldValue: TokenIdentity, newValue: "foreign", StringComparison.Ordinal);
        string response = "{\"tokens\":[" + (malformedFirst ? malformed + "," + foreign : foreign + "," + malformed) + "]}";
        using var transport = Transport(new Wire(HttpMethod.Get, path: TokenMetadataPath + "/tokens", response));
        var client = new ManagementClient(transport);
        var authority = new ManagementAuthority(client.Authority, new Tokens(), "org");
        using var request = IdentityAuthenticationOperations.ListTokens(organizationId: "org", identityId: TokenIdentity);
        var result = await client.ExecuteAsync(request, authority,
            authority.IssueGrant(request.OperationId, new(organizationId: "org", resourceId: TokenIdentity)));
        await Assert.That(result.Error?.Category).IsEqualTo(expected);
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task LateIssuanceFailuresKeepConvertedMaterialInRequestCustody(bool token)
    {
        using var scope = new WireMaterialScope(32);
        var capture = new CaptureIssuedMaterial(scope);
        scope.Options.Converters.Insert(0, capture);
        var context = InfisicalManagementJsonContext.WithCustody(scope);
        string json = token
            ? "{\"accessToken\":\"issued\",\"tokenType\":\"bearer\",\"expiresIn\":0,\"accessTokenMaxTTL\":0,\"tokenData\":" + Token + "}"
            : "{\"clientSecret\":\"issued\",\"clientSecretData\":" + Secret.Replace(oldValue: "\"clientSecretTTL\":0", newValue: "\"clientSecretTTL\":-1", StringComparison.Ordinal) + "}";
        using var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json) };
        if (token)
        {
            var wire = await WireMaterialScope.ReadAcknowledgementAsync(response, 65536, context.CreateTokenAuthTokenEvidence, CancellationToken.None);
            await Assert.That(() => new TokenAuthTokenCreation(wire!.Require(TokenIdentity), TokenIdentity, scope)).Throws<ManagementContractException>();
        }
        else
        {
            var wire = await WireMaterialScope.ReadAcknowledgementAsync(response, 65536, context.CreateUniversalAuthClientSecretResult, CancellationToken.None);
            await Assert.That(() => new UniversalAuthClientSecretCreation(wire!, scope)).Throws<ManagementContractException>();
        }
        await Assert.That(capture.Value).IsNotNull();
        scope.Dispose();
        await Assert.That(() => capture.Value!.Reveal()).Throws<ObjectDisposedException>();
    }

    private sealed class CaptureIssuedMaterial(WireMaterialScope scope) : JsonConverter<SecretMaterial>
    {
        internal SecretMaterial? Value { get; private set; }
        public override SecretMaterial Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options) =>
            Value = scope.Read(ref reader, type, options);
        public override void Write(Utf8JsonWriter writer, SecretMaterial value, JsonSerializerOptions options) =>
            throw new NotSupportedException();
    }

    [Test]
    public async Task CredentialCreateOmissionAndScopeAreValidatedBeforeSend()
    {
        var wire = new Wire(HttpMethod.Post, path: TokenMetadataPath + "/tokens",
            response: "{\"accessToken\":\"issued-token-canary\",\"expiresIn\":0,\"accessTokenMaxTTL\":0,\"tokenType\":\"Bearer\",\"tokenData\":" + Token + "}");
        using var transport = Transport(wire);
        var client = new ManagementClient(transport);
        var tokens = new Tokens();
        var authority = new ManagementAuthority(client.Authority, tokens, "org");
        using var request = IdentityAuthenticationOperations.CreateToken(organizationId: "org", identityId: TokenIdentity);
        var foreign = authority.IssueGrant(request.OperationId,
            IdentityAuthenticationOperations.TokenCreateTarget(organizationId: "org", identityId: "other"));
        var denied = await client.ExecuteAsync(request, authority, foreign, client.CreateReceipt(request));
        await Assert.That(denied.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That(tokens.Acquired).IsFalse();
        var result = await Execute(client, authority, request,
            IdentityAuthenticationOperations.TokenCreateTarget(organizationId: "org", identityId: TokenIdentity));
        using var created = result.Value;
        await Assert.That(wire.Body).IsEqualTo("{}");
        await Assert.That(created.ExpiresIn.GetDecimal()).IsEqualTo(0m);
        await Assert.That(created.AccessTokenMaxTTL.GetDecimal()).IsEqualTo(0m);
        // Administration reports zero, without constructing an unlimited runtime lifetime.
    }

    private static ManagementRequest<IdentityAuthenticationConfiguration> Configuration(string strategy, string operation,
        UniversalAuthConfigurationInput universal, TokenAuthConfigurationInput token) => (strategy, operation) switch
        {
            ("universal", "attach") => IdentityAuthenticationOperations.AttachUniversalAuth(organizationId: "org", IdentityId, universal),
            ("universal", "update") => IdentityAuthenticationOperations.UpdateUniversalAuth(organizationId: "org", IdentityId, universal),
            ("universal", "get") => IdentityAuthenticationOperations.GetUniversalAuth(organizationId: "org", IdentityId),
            ("universal", "delete") => IdentityAuthenticationOperations.DeleteUniversalAuth(organizationId: "org", IdentityId),
            ("token", "attach") => IdentityAuthenticationOperations.AttachTokenAuth(organizationId: "org", IdentityId, token),
            ("token", "update") => IdentityAuthenticationOperations.UpdateTokenAuth(organizationId: "org", IdentityId, token),
            ("token", "get") => IdentityAuthenticationOperations.GetTokenAuth(organizationId: "org", IdentityId),
            _ => IdentityAuthenticationOperations.DeleteTokenAuth(organizationId: "org", IdentityId)
        };

    private static (HttpMethod Method, string Path, string Response) CredentialWire(string operation) => operation switch
    {
        "secret-create" => (HttpMethod.Post, UniversalPath + "/client-secrets", "{\"clientSecret\":\"issued-secret-canary\",\"clientSecretData\":" + Secret + "}"),
        "secret-list" => (HttpMethod.Get, UniversalPath + "/client-secrets", "{\"clientSecretData\":[" + Secret + "]}"),
        "secret-get" => (HttpMethod.Get, UniversalPath + "/client-secrets/secret", "{\"clientSecretData\":" + Secret + "}"),
        "secret-revoke" => (HttpMethod.Post, UniversalPath + "/client-secrets/secret/revoke", "{\"clientSecretData\":" + Secret + "}"),
        "clear-lockouts" => (HttpMethod.Post, UniversalPath + "/clear-lockouts", """{"deleted":2}"""),
        "token-create" => (HttpMethod.Post, TokenMetadataPath + "/tokens", "{\"accessToken\":\"issued-token-canary\",\"expiresIn\":120,\"accessTokenMaxTTL\":30,\"tokenType\":\"Bearer\",\"tokenData\":" + Token + "}"),
        "token-list" => (HttpMethod.Get, TokenMetadataPath + "/tokens", "{\"tokens\":[" + Token + "]}"),
        "token-get" => (HttpMethod.Get, "/api/v1/auth/token-auth/tokens/token", "{\"token\":" + Token + "}"),
        "token-rename" => (HttpMethod.Patch, "/api/v1/auth/token-auth/tokens/token", "{\"token\":" + Token + "}"),
        _ => (HttpMethod.Post, "/api/v1/auth/token-auth/tokens/token/revoke", """{"message":"revoked"}""")
    };
    private static async Task AssertClosed<T>(ManagementRequest<T> request, ManagementTarget approved,
        HttpMethod method, string path, string response) where T : notnull
    {
        var original = JsonNode.Parse(response)!.AsObject();
        var child = original.FirstOrDefault(property => property.Value is JsonObject or JsonArray).Value;
        foreach (bool nested in child is null ? new[] { false } : new[] { false, true })
        {
            var root = original.DeepClone().AsObject();
            JsonObject selected = root;
            if (nested)
            {
                var value = root.First(property => property.Value is JsonObject or JsonArray).Value!;
                selected = value is JsonArray array ? array[0]!.AsObject() : value.AsObject();
            }
            selected["notDeclared"] = "private-extra";
            using var transport = Transport(new Wire(method, path, response: root.ToJsonString()));
            var client = new ManagementClient(transport);
            var authority = new ManagementAuthority(client.Authority, new Tokens(), "org");
            var receipt = request.IsMutation ? client.CreateReceipt(request) : null;
            var result = await client.ExecuteAsync(request, authority,
                authority.IssueGrant(request.OperationId, approved), receipt);
            (result.IsSuccess ? result.Value as IDisposable : null)?.Dispose();
            await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
            if (receipt is not null)
                await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        }
        string envelope = original.FirstOrDefault(property => property.Value is JsonObject or JsonArray).Key ?? "";
        string? uuidField = envelope is "identityUniversalAuth" or "identityTokenAuth" ? "id" :
            envelope == "clientSecretData" ? "identityUAId" : null;
        if (uuidField is not null)
        {
            var root = original.DeepClone().AsObject();
            var value = root[envelope]!;
            var item = value is JsonArray array ? array[0]!.AsObject() : value.AsObject();
            item[uuidField] = "not-a-uuid";
            using var transport = Transport(new Wire(method, path, response: root.ToJsonString()));
            var client = new ManagementClient(transport);
            var authority = new ManagementAuthority(client.Authority, new Tokens(), "org");
            var receipt = request.IsMutation ? client.CreateReceipt(request) : null;
            var result = await client.ExecuteAsync(request, authority,
                authority.IssueGrant(request.OperationId, approved), receipt);
            (result.IsSuccess ? result.Value as IDisposable : null)?.Dispose();
            await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
            if (receipt is not null)
                await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        }
    }

    private static async Task<SecretOutcome<T>> Execute<T>(ManagementClient client, ManagementAuthority authority,
        ManagementRequest<T> request, ManagementTarget target) where T : notnull
    {
        var receipt = request.IsMutation ? client.CreateReceipt(request) : null;
        var result = await client.ExecuteAsync(request, authority, authority.IssueGrant(request.OperationId, target), receipt);
        await Assert.That(result.IsSuccess).IsTrue();
        if (receipt is not null) await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        return result;
    }
    private static async Task Denied<T>(ManagementClient client, ManagementAuthority authority, ManagementRequest<T> request,
        ManagementTarget target) where T : notnull
    {
        var receipt = client.CreateReceipt(request);
        var result = await client.ExecuteAsync(request, authority, authority.IssueGrant(request.OperationId, target), receipt);
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
    }
    private static ManagementTransport Transport(Wire handler) => new(new("https://management.test"), 1024 * 1024, null, allowLoopbackDevelopmentHttp: false, handler);
    private sealed class Tokens : IInfisicalTokenSource
    {
        public bool Acquired { get; private set; }
        public ValueTask<SecretOutcome<InfisicalAccessToken>> GetTokenAsync(CancellationToken cancellationToken)
        {
            Acquired = true;
            return ValueTask.FromResult(SecretOutcome<InfisicalAccessToken>.Success(new(SecretMaterial.FromText("admin-canary"))));
        }
    }
    private sealed class CommittedWire : HttpMessageHandler
    {
        internal TaskCompletionSource Committed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _never = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal int Requests { get; private set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            await request.Content!.ReadAsStringAsync(cancellationToken);
            Committed.TrySetResult();
            await _never.Task.WaitAsync(cancellationToken);
            throw new InvalidOperationException("The committed response barrier must be canceled.");
        }
    }
    private sealed class Wire(HttpMethod method, string path, string response, bool lost = false) : HttpMessageHandler
    {
        public bool Observed { get; private set; }
        public string? Body { get; private set; }
        public int Requests { get; private set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            await Assert.That(request.Method).IsEqualTo(method);
            await Assert.That(request.RequestUri!.AbsoluteUri).IsEqualTo("https://management.test" + path);
            await Assert.That(request.Headers.Authorization!.Parameter).IsEqualTo("admin-canary");
            Body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            Observed = true;
            Requests++;
            if (lost) throw new HttpRequestException("private-canary");
            return new(HttpStatusCode.OK) { Content = new StringContent(response, Encoding.UTF8, "application/json") };
        }
    }
}

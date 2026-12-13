using System.Text.Json;
using Azure.ResourceManager.Authorization;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Management.Tests;

public sealed class RoleAdministrationTests
{
    [Test]
    [Arguments("issuer")]
    [Arguments("scope")]
    [Arguments("operation")]
    public async Task RejectedClaimsLeaveTheRightfulDeleteAvailable(string mismatch)
    {
        int sends = 0;
        var wire = new WireBackend((_, _) =>
        {
            sends++;
            return Task.FromResult(WireBackend.Json(204, ""));
        });
        var credential = new Credential();
        var owner = new VaultAdministration(credential, wire);
        var target = Assignment();
        var receipt = owner.PrepareReceipt(target, ManagementMutation.DeleteRoleAssignment);
        var error = mismatch switch
        {
            "issuer" => (await new VaultAdministration(credential, wire).Roles.DeleteRoleAssignmentAsync(target, receipt)).Error,
            "scope" => (await owner.Roles.DeleteRoleAssignmentAsync(Assignment(), receipt)).Error,
            _ => (await owner.Roles.CreateRoleAssignmentAsync(target, Definition(), PrincipalId, receipt)).Error
        };
        await Assert.That(error?.Code).IsEqualTo(SecretErrorCode.Invalid);
        await Assert.That(credential.Audiences.Count).IsEqualTo(0);
        await Assert.That(sends).IsEqualTo(0);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        using var operation = (await owner.Roles.DeleteRoleAssignmentAsync(target, receipt)).Value;
        await Assert.That(operation.State).IsEqualTo(NativeProvisioningState.Succeeded);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(sends).IsEqualTo(1);
    }

    [Test]
    public async Task ConcurrentDeleteLosesReplyWithoutRestoringAuthority()
    {
        var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var changed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int attempts = 0, assignmentPresent = 1;
        var wire = new WireBackend(async (request, token) =>
        {
            Interlocked.Increment(ref attempts);
            if (request.RequestUri!.AbsolutePath != AssignmentPath || request.Method != HttpMethod.Delete ||
                request.Headers.Authorization is null) throw new InvalidOperationException();
            if (Interlocked.Exchange(location1: ref assignmentPresent, value: 0) != 1) throw new InvalidOperationException();
            changed.SetResult();
            await finish.Task.WaitAsync(token);
            throw new HttpRequestException("controlled-lost-reply");
        });
        var credential = new OneToken();
        var owner = new VaultAdministration(credential, wire);
        var target = Assignment();
        var receipt = owner.PrepareReceipt(target, ManagementMutation.DeleteRoleAssignment);
        async Task<SecretOutcome<ManagementOperation>> Compete()
        {
            await start.Task;
            return await owner.Roles.DeleteRoleAssignmentAsync(target, receipt);
        }
        var first = Compete();
        var second = Compete();
        start.SetResult();
        try
        {
            await changed.Task.WaitAsync(TimeSpan.FromSeconds(5));
            var duplicate = await Task.WhenAny([first, second]).WaitAsync(TimeSpan.FromSeconds(5));
            await Assert.That((await duplicate).Error?.Code).IsEqualTo(SecretErrorCode.Invalid);
            var otherCredential = new OneToken();
            var foreign = new VaultAdministration(otherCredential, wire);
            await Assert.That((await foreign.Roles.DeleteRoleAssignmentAsync(target, receipt)).Error?.Code).IsEqualTo(SecretErrorCode.Invalid);
            await Assert.That(otherCredential.Requests).IsEqualTo(0);
        }
        finally { finish.SetResult(); }
        var results = await Task.WhenAll(first, second);
        await Assert.That(results.Count(result => result.Error?.Category == SecretErrorCategory.Unknown)).IsEqualTo(1);
        await Assert.That((await owner.Roles.DeleteRoleAssignmentAsync(target, receipt)).Error?.Code).IsEqualTo(SecretErrorCode.Invalid);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That(assignmentPresent).IsEqualTo(0);
        await Assert.That(credential.Requests).IsEqualTo(1);
        await Assert.That(attempts).IsEqualTo(1);
    }

    [Test]
    [Arguments("pre-cancel", DispatchEvidence.NotDispatched, 0)]
    [Arguments("token", DispatchEvidence.NotDispatched, 0)]
    [Arguments("dispatch", DispatchEvidence.PossiblyDispatched, 1)]
    [Arguments("retirement", DispatchEvidence.Applied, 1)]
    public async Task CancellationPreservesEvidenceButNeverUnclaimsReceipt(string stage, DispatchEvidence expected, int sends)
    {
        using var caller = new CancellationTokenSource();
        var clock = new BoundaryBudgetTests.CleanupClock
        {
            Fail = false,
            OnRelease = stage == "retirement" ? caller.Cancel : null
        };
        var credential = new Credential { OnToken = stage == "token" ? caller.Cancel : null };
        int observed = 0;
        var wire = new WireBackend((_, token) =>
        {
            observed++;
            if (stage == "dispatch") caller.Cancel();
            token.ThrowIfCancellationRequested();
            return Task.FromResult(WireBackend.Json(204, ""));
        });
        var owner = new VaultAdministration(credential, wire, timeProvider: clock);
        var target = Assignment();
        var receipt = owner.PrepareReceipt(target, ManagementMutation.DeleteRoleAssignment);
        if (stage == "pre-cancel") caller.Cancel();
        await Assert.That(async () => await owner.Roles.DeleteRoleAssignmentAsync(target, receipt, caller.Token))
            .Throws<OperationCanceledException>();
        await Assert.That((await owner.Roles.DeleteRoleAssignmentAsync(target, receipt)).Error?.Code).IsEqualTo(SecretErrorCode.Invalid);
        await Assert.That(receipt.Evidence).IsEqualTo(expected);
        await Assert.That(observed).IsEqualTo(sends);
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task MutationRejectionRequiresAnActualServiceResponse(bool actualRejection)
    {
        bool assignmentExists = true;
        int sends = 0;
        var backend = new WireBackend((_, _) =>
        {
            sends++;
            if (actualRejection) return Task.FromResult(WireBackend.Json(403, "{}"));
            assignmentExists = false;
            throw new Azure.RequestFailedException(403, "transport-failure-after-effect");
        });
        var client = new VaultAdministration(new Credential(), backend);
        var target = Assignment();
        var receipt = client.PrepareReceipt(target, ManagementMutation.DeleteRoleAssignment);

        var result = await client.Roles.DeleteRoleAssignmentAsync(target, receipt);

        await Assert.That(result.Error?.Category).IsEqualTo(actualRejection ? SecretErrorCategory.Denied : SecretErrorCategory.Unknown);
        await Assert.That(receipt.Evidence).IsEqualTo(actualRejection ?
            DispatchEvidence.Rejected : DispatchEvidence.PossiblyDispatched);
        await Assert.That(assignmentExists).IsEqualTo(actualRejection);
        await Assert.That((await client.Roles.DeleteRoleAssignmentAsync(target, receipt)).Error?.Code).IsEqualTo(SecretErrorCode.Invalid);
        await Assert.That(sends).IsEqualTo(1);
    }

    [Test]
    public async Task OverlappingRoleAndVaultDeletesShareAuthenticationButNotEvidence()
    {
        var roleEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseRole = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var credential = new OneToken();
        var backend = new WireBackend(async (request, token) =>
        {
            if (request.Method != HttpMethod.Delete) throw new InvalidOperationException("Unexpected request.");
            var uri = request.RequestUri!;
            if (uri.AbsolutePath == AssignmentPath && uri.Query == "?api-version=2022-04-01")
            {
                roleEntered.SetResult();
                await releaseRole.Task.WaitAsync(token);
                return WireBackend.Json(204, "");
            }
            if (uri.AbsolutePath == ScopeInputs.Id && uri.Query == "?api-version=2026-02-01")
                return WireBackend.Json(403, """{"error":{"code":"Forbidden","message":"Denied"}}""");
            throw new InvalidOperationException("Scope or revision changed.");
        });
        var client = new VaultAdministration(credential, backend);
        var assignment = Assignment();
        var vault = ScopeInputs.Scope();
        var roleReceipt = client.PrepareReceipt(assignment, ManagementMutation.DeleteRoleAssignment);
        var vaultReceipt = client.PrepareReceipt(vault, ManagementMutation.DeleteVault);
        var role = client.Roles.DeleteRoleAssignmentAsync(assignment, roleReceipt).AsTask();
        try
        {
            await roleEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            var denied = await client.Vaults.DeleteVaultAsync(vault, vaultReceipt);
            await Assert.That(denied.Error?.Category).IsEqualTo(SecretErrorCategory.Denied);
            await Assert.That(vaultReceipt.Evidence).IsEqualTo(DispatchEvidence.Rejected);
            await Assert.That(roleReceipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        }
        finally { releaseRole.TrySetResult(); }
        await Assert.That((await role).Value.State).IsEqualTo(NativeProvisioningState.Succeeded);
        await Assert.That(roleReceipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
    }

    private sealed class OneToken : Azure.Core.TokenCredential
    {
        private int _used;
        internal int Requests => Volatile.Read(ref _used);
        public override Azure.Core.AccessToken GetToken(Azure.Core.TokenRequestContext requestContext,
            CancellationToken cancellationToken) => throw new InvalidOperationException("Async only.");
        public override ValueTask<Azure.Core.AccessToken> GetTokenAsync(Azure.Core.TokenRequestContext requestContext,
            CancellationToken cancellationToken) => Interlocked.Increment(ref _used) == 1
                ? ValueTask.FromResult(new Azure.Core.AccessToken("test-token", DateTimeOffset.MaxValue))
                : throw new InvalidOperationException("Fresh token unavailable.");
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task DeleteWithReturnedRoleChecksTheOriginalScope(bool matched)
    {
        var client = new VaultAdministration(new Credential(), new WireBackend((_, _) =>
            Task.FromResult(WireBackend.Json(200, AssignmentJson(matched ? null : "/wrong-scope")))));
        var scope = Assignment();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.DeleteRoleAssignment);
        var deleted = await client.Roles.DeleteRoleAssignmentAsync(scope, receipt);
        await Assert.That(deleted.Error?.Category).IsEqualTo(matched ? null : SecretErrorCategory.Unknown);
        await Assert.That(receipt.Evidence).IsEqualTo(matched ? DispatchEvidence.Applied : DispatchEvidence.PossiblyDispatched);
    }

    [Test]
    public async Task FaultWhileReadingNoContentDoesNotProveDeletion()
    {
        var backend = new WireBackend((_, _) => Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.NoContent)
        {
            Content = new StreamContent(new FaultingBody())
        }));
        var client = new VaultAdministration(new Credential(), backend);
        var scope = Assignment();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.DeleteRoleAssignment);
        var deleted = await client.Roles.DeleteRoleAssignmentAsync(scope, receipt);
        await Assert.That(deleted.Error?.Category).IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
    }

    private sealed class FaultingBody : MemoryStream
    {
        public override bool CanSeek => false;
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            => throw new NullReferenceException("Simulated processing fault after status.");
    }

    [Test]
    public async Task NativeSdkDeleteNoContentBaseline()
    {
        var backend = new WireBackend((_, _) => Task.FromResult(WireBackend.Json(204, "")));
        var options = new Azure.ResourceManager.ArmClientOptions { Transport = backend };
        options.Retry.MaxRetries = 0;
        options.Diagnostics.IsLoggingEnabled = false;
        options.Diagnostics.IsLoggingContentEnabled = false;
        options.Diagnostics.IsDistributedTracingEnabled = false;
        options.SetApiVersion("Microsoft.Authorization/roleAssignments", "2022-04-01");
        var client = new Azure.ResourceManager.ArmClient(new Credential(), null, options);
        Exception? observed = null;
        try
        {
            var operation = await client.GetRoleAssignmentResource(new Azure.Core.ResourceIdentifier(AssignmentPath))
                .DeleteAsync(Azure.WaitUntil.Started);
            _ = operation.HasCompleted;
        }
        catch (Exception exception)
        {
            observed = exception;
        }
        await Assert.That(observed).IsNotNull();
        await Assert.That(observed is NullReferenceException).IsTrue();
        Console.WriteLine("ROLE_DELETE_204_EXCEPTION_TYPE=" + observed!.GetType().FullName);
    }

    private static readonly Guid AssignmentId = Guid.Parse("33333333-3333-3333-3333-333333333333");
    private static readonly Guid DefinitionId = Guid.Parse("44444444-4444-4444-4444-444444444444");
    private static readonly Guid PrincipalId = Guid.Parse("55555555-5555-5555-5555-555555555555");
    private static RoleAssignmentScope Assignment() => new(ScopeInputs.Scope(), AssignmentId);
    private static RoleDefinitionScope Definition() =>
        new(ScopeInputs.Scope().ResourceGroup.Subscription, DefinitionId);
    private static string AssignmentPath =>
        $"{ScopeInputs.Id}/providers/Microsoft.Authorization/roleAssignments/{AssignmentId:D}";
    private static string DefinitionPath =>
        $"/subscriptions/{Definition().Subscription.SubscriptionId:D}/providers/Microsoft.Authorization/roleDefinitions/{DefinitionId:D}";
    private static string AssignmentJson(string? scope = null, Guid? principal = null) => JsonSerializer.Serialize(new
    {
        id = $"{scope ?? ScopeInputs.Id}/providers/Microsoft.Authorization/roleAssignments/{AssignmentId:D}",
        name = AssignmentId.ToString("D"),
        type = "Microsoft.Authorization/roleAssignments",
        properties = new
        {
            scope = scope ?? ScopeInputs.Id,
            roleDefinitionId = DefinitionPath,
            principalId = (principal ?? PrincipalId).ToString("D"),
            principalType = "ServicePrincipal",
            description = "protected-canary",
            condition = "protected-condition-canary",
            conditionVersion = "2.0"
        }
    });
    private static string DefinitionJson() => JsonSerializer.Serialize(new
    {
        id = DefinitionPath,
        name = DefinitionId.ToString("D"),
        type = "Microsoft.Authorization/roleDefinitions",
        properties = new
        {
            roleName = "protected-role-canary",
            description = "protected-description-canary",
            type = "CustomRole",
            permissions = new[] { new { actions = new[] { "Microsoft.KeyVault/vaults/read" },
                notActions = Array.Empty<string>(), dataActions = Array.Empty<string>(), notDataActions = Array.Empty<string>() } },
            assignableScopes = new[] { ScopeInputs.Id }
        }
    });

    [Test]
    public async Task NativeAncestorAssignmentsRemainMetadataNotMutationAuthority()
    {
        var vault = ScopeInputs.Scope();
        string group = $"/subscriptions/{vault.ResourceGroup.Subscription.SubscriptionId:D}/resourceGroups/{vault.ResourceGroup.ResourceGroup}";
        string subscription = $"/subscriptions/{vault.ResourceGroup.Subscription.SubscriptionId:D}";
        var backend = new WireBackend((_, _) => Task.FromResult(WireBackend.Json(200,
            "{\"value\":[" + AssignmentJson() + "," + AssignmentJson(group) + "," + AssignmentJson(subscription) + "]}")));
        var client = new VaultAdministration(new Credential(), backend);
        var rows = await client.Roles.ListRoleAssignmentsAsync(vault, new CollectionLimits());
        await Assert.That(rows.IsSuccess).IsTrue();
        await Assert.That(rows.Complete).IsTrue();
        await Assert.That(rows.Items.Count).IsEqualTo(3);
        bool denied = false;
        try
        {
            client.PrepareReceipt(rows.Items[1].Scope, ManagementMutation.CreateRoleAssignment);
        }
        catch (ArgumentException)
        {
            denied = true;
        }
        await Assert.That(denied).IsTrue();
        await Assert.That(JsonSerializer.Serialize(rows.Items[1])).IsEqualTo("{}");
    }

    [Test]
    public async Task SixOperationsUseActualSdkWithBoundCoordinatesAndRevision()
    {
        var credential = new Credential();
        var backend = new WireBackend(async (request, token) =>
        {
            var uri = request.RequestUri!;
            if (uri.Host != "management.azure.com" ||
                !uri.Query.Contains("api-version=2022-04-01", StringComparison.Ordinal))
                throw new InvalidOperationException("Wrong RBAC wire target.");
            if (request.Method == HttpMethod.Delete && uri.AbsolutePath == AssignmentPath)
                return WireBackend.Json(204, "");
            if (request.Method == HttpMethod.Put && uri.AbsolutePath == AssignmentPath)
            {
                using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(token));
                var properties = body.RootElement.GetProperty("properties");
                if (properties.GetProperty("principalId").GetString() != PrincipalId.ToString("D") ||
                    properties.GetProperty("roleDefinitionId").GetString() != DefinitionPath)
                    throw new InvalidOperationException("Wrong RBAC body.");
                return WireBackend.Json(201, AssignmentJson());
            }
            if (uri.AbsolutePath == AssignmentPath) return WireBackend.Json(200, AssignmentJson());
            if (uri.AbsolutePath == DefinitionPath) return WireBackend.Json(200, DefinitionJson());
            if (uri.AbsolutePath.EndsWith("/roleAssignments", StringComparison.Ordinal))
                return WireBackend.Json(200, "{\"value\":[" + AssignmentJson() + "]}");
            if (uri.AbsolutePath.EndsWith("/roleDefinitions", StringComparison.Ordinal))
                return WireBackend.Json(200, "{\"value\":[" + DefinitionJson() + "]}");
            throw new InvalidOperationException("Unexpected RBAC dispatch.");
        });
        var client = new VaultAdministration(credential, backend);
        var scope = Assignment();
        var definition = Definition();
        var create = client.PrepareReceipt(scope, ManagementMutation.CreateRoleAssignment);
        var created = await client.Roles.CreateRoleAssignmentAsync(scope, definition, PrincipalId, create);
        await Assert.That(created.IsSuccess).IsTrue();
        await Assert.That(create.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That((await client.Roles.GetRoleAssignmentAsync(scope)).Value.PrincipalId).IsEqualTo(PrincipalId);
        var assignments = await client.Roles.ListRoleAssignmentsAsync(ScopeInputs.Scope(), new CollectionLimits());
        await Assert.That(assignments.Complete).IsTrue();
        await Assert.That(assignments.Items.Count).IsEqualTo(1);
        var role = await client.Roles.GetRoleDefinitionAsync(definition);
        await Assert.That(role.IsSuccess).IsTrue();
        await Assert.That(role.Value.Permissions[0].Actions[0]).IsEqualTo("Microsoft.KeyVault/vaults/read");
        await Assert.That((await client.Roles.ListRoleDefinitionsAsync(definition.Subscription, new CollectionLimits())).Complete)
            .IsTrue();
        var delete = client.PrepareReceipt(scope, ManagementMutation.DeleteRoleAssignment);
        await Assert.That((await client.Roles.DeleteRoleAssignmentAsync(scope, delete)).IsSuccess).IsTrue();
        await Assert.That(delete.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(JsonSerializer.Serialize(created.Value)).IsEqualTo("{}");
        await Assert.That(JsonSerializer.Serialize(role.Value)).IsEqualTo("{}");
        await Assert.That(credential.Audiences.All(a => a == Azure.ResourceManager.ArmEnvironment.AzurePublicCloud.DefaultScope)).IsTrue();
    }

    [Test]
    public async Task ForeignReceiptAndDefinitionFailBeforeCredentials()
    {
        var credential = new Credential();
        var backend = new WireBackend((_, _) => throw new InvalidOperationException("Unexpected wire."));
        var client = new VaultAdministration(credential, backend);
        var scope = Assignment();
        var foreign = new VaultAdministration(new Credential(), backend)
            .PrepareReceipt(scope, ManagementMutation.CreateRoleAssignment);
        await Assert.That((await client.Roles.CreateRoleAssignmentAsync(scope, Definition(), PrincipalId, foreign)).Error?.Category)
            .IsEqualTo(SecretErrorCategory.Invalid);
        var receipt = client.PrepareReceipt(scope, ManagementMutation.CreateRoleAssignment);
        var definition = new RoleDefinitionScope(new SubscriptionScope(Guid.NewGuid()), DefinitionId);
        await Assert.That((await client.Roles.CreateRoleAssignmentAsync(scope, definition, PrincipalId, receipt)).Error?.Category)
            .IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
        await Assert.That(credential.Audiences.Count).IsEqualTo(0);
    }

    [Test]
    public async Task ForeignReturnedScopeIsNotPublished()
    {
        var backend = new WireBackend((_, _) =>
            Task.FromResult(WireBackend.Json(200, AssignmentJson(ScopeInputs.Id + "-other"))));
        var result = await new VaultAdministration(new Credential(), backend).Roles.GetRoleAssignmentAsync(Assignment());
        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
    }

    [Test]
    public async Task WrongPrincipalAfterCreateRetainsUncertainEvidenceAndCannotReplay()
    {
        bool exists = false;
        var backend = new WireBackend((_, _) =>
        {
            if (exists) throw new InvalidOperationException("Mutation replayed.");
            exists = true;
            return Task.FromResult(WireBackend.Json(201, AssignmentJson(principal: Guid.NewGuid())));
        });
        var client = new VaultAdministration(new Credential(), backend);
        var scope = Assignment();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.CreateRoleAssignment);
        await Assert.That((await client.Roles.CreateRoleAssignmentAsync(scope, Definition(), PrincipalId, receipt)).Error?.Category)
            .IsEqualTo(SecretErrorCategory.Unknown);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.PossiblyDispatched);
        await Assert.That((await client.Roles.CreateRoleAssignmentAsync(scope, Definition(), PrincipalId, receipt)).Error?.Category)
            .IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(exists).IsTrue();
    }
}

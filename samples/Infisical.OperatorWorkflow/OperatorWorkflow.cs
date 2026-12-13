using SecretKit.Core;
using SecretKit.Infisical;
using SecretKit.Infisical.Management;

namespace SecretKit.Samples.OperatorWorkflow;

// All coordinates and material in this executable are synthetic. It cannot contact a provider.
public static class OperatorWorkflow
{
    public static readonly Uri Origin = new("https://operator.invalid");
    public const string Organization = "11111111-1111-4111-8111-111111111111";
    public const string FolderId = "22222222-2222-4222-8222-222222222222";
    public const string EnvironmentId = "33333333-3333-4333-8333-333333333333";
    public static InfisicalNetworkOptions Network(HttpMessageHandler handler) =>
        new() { Transport = InfisicalTransportOptions.HostControlled(handler) };

    public static async Task<int> RunAsync(HttpMessageHandler provider, TextWriter output,
        TimeProvider? timeProvider = null, CancellationToken cancellationToken = default)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budget.CancelAfter(TimeSpan.FromSeconds(20));
        CancellationToken token = budget.Token;
        var network = Network(provider);
        using var authentication = new InfisicalUniversalAuthentication(Origin, network);
        using var bootstrap = SecretMaterial.FromText("offline-bootstrap");
        var attempt = authentication.CreateReceipt(); // Retained before login, including on cancellation.
        var acquired = await authentication.LoginAsync("offline-client", bootstrap, attempt, cancellationToken: token);
        if (!acquired.IsSuccess)
        {
            await output.WriteLineAsync($"LOGIN_{acquired.Error.Category}_{attempt.Evidence}");
            return 1;
        }
        using var login = acquired.Value;
        using var runtimeTokens = new InfisicalSuppliedTokenSource(login.Token.Material, login.Token.ExpiresAt);
        // Management/apply authority is selected separately, never a fallback from a failed runtime read.
        using var adminMaterial = SecretMaterial.FromText("operator-admin");
        using var adminTokens = new InfisicalSuppliedTokenSource(adminMaterial);
        await using var client = new InfisicalConnection(Origin, runtimeTokens, network);
        var clientSecrets = new InfisicalSecretClient(client);
        var clientInventory = new InfisicalInventoryClient(client);
        using var managementTransport = new ManagementTransport(Origin, network);
        var management = new ManagementClient(managementTransport);
        var admin = new ManagementAuthority(management.Authority, adminTokens, Organization, "project");
        using var revoker = new InfisicalProofAuthentication(Origin, network);
        var signoutReceipt = revoker.CreateRevocationReceipt();
        int result;
        try
        {
            result = await RunReviewedAsync();
        }
        catch (OperationCanceledException)
        {
            await output.WriteLineAsync("CANCELED");
            result = 1;
        }
        finally
        {
            // Sign-out has a separate deadline even when workflow cancellation occurred; never replay uncertainty.
            using var signoutBudget = new CancellationTokenSource(TimeSpan.FromSeconds(5), timeProvider ?? TimeProvider.System);
            try
            {
                await revoker.RevokeTokenAsync(login.Token.Material, signoutReceipt, signoutBudget.Token);
            }
            catch (OperationCanceledException) when (signoutBudget.IsCancellationRequested)
            {
                result = 1;
            }
            finally
            {
                await output.WriteLineAsync($"SIGNOUT_{signoutReceipt.Evidence}");
            }
        }
        return signoutReceipt.Evidence == DispatchEvidence.Applied ? result : 1;

        async Task<int> RunReviewedAsync()
        {
            using var request = ProjectOperations.GetProject(Organization, "project");
            var policy = await management.ExecuteAsync(request, admin,
                admin.IssueGrant(request.OperationId, new(Organization, "project")), cancellationToken: token);
            if (!policy.IsSuccess || !policy.Value.AutoCapitalization.IsPresent || policy.Value.AutoCapitalization.IsNull)
                return await StopAsync("POLICY_UNESTABLISHED");

            var selection = new InfisicalInventorySelection(client.Authority, "project", "dev", "/",
                includeImports: true, maximumItems: 10, maximumRequests: 4, timeout: TimeSpan.FromSeconds(5));
            var observed = await clientInventory.InspectNativeAsync(selection, token);
            if (!observed.IsSuccess) return await StopAsync($"INVENTORY_{observed.Error.Category}");
            if (!observed.Value.IsComplete) return await StopAsync("INVENTORY_INCOMPLETE");
            var entries = observed.Value.Entries;
            if (entries.Count != 2 || entries.Any(entry => entry.Origin != InfisicalInventoryOrigin.Direct ||
                entry.IsRotatedSecret != false || entry.Revision is null || entry.Reference is null))
                return await StopAsync("PREFLIGHT_BLOCKED");
            // Exact keys are prepared for human review. This offline host approves only its fixed demonstration intent.
            string[] reviewed = ["FIRST", "SECOND"];
            if (!entries.Select(entry => entry.Key).Order(StringComparer.Ordinal).SequenceEqual(reviewed) ||
                policy.Value.AutoCapitalization.Value && reviewed.Any(key => key != key.ToUpperInvariant()))
                return await StopAsync("PREFLIGHT_BLOCKED");
            foreach (var entry in entries)
            {
                var readiness = await clientSecrets.ReadAsync(entry.Reference!, token);
                if (!readiness.IsSuccess) return await StopAsync($"READINESS_{readiness.Error.Category}");
                readiness.Value.Dispose();
            }
            await output.WriteLineAsync("REVIEWED_TWO_UPDATES");
            // Immediate metadata recheck detects observed changes only: it is not CAS or a rotation lock.
            var fresh = await clientInventory.InspectNativeAsync(selection, token);
            if (!fresh.IsSuccess || !fresh.Value.IsComplete || fresh.Value.Entries.Count != entries.Count ||
                fresh.Value.Entries.Any(entry => entry.Origin != InfisicalInventoryOrigin.Direct ||
                    entry.IsRotatedSecret != false || !entries.Any(old => old.Key == entry.Key && old.Revision == entry.Revision)))
                return await StopAsync("REVIEW_CHANGED");
            using var replacement = SecretMaterial.FromText("replacement");
            InfisicalBulkSecret[] updates = reviewed.Select(key => new InfisicalBulkSecret(key, replacement)).ToArray();
            var target = new SecretReference(client.Authority, new InfisicalBulkAddress("project", "dev", "/", FolderId));
            var authority = new InfisicalNativeAuthority(client.Authority, adminTokens, "project", "dev", "/");
            var receipt = new InfisicalBulkReceipt(client, target, updates, InfisicalBulkOperation.Update);
            SecretOutcome<InfisicalBulkObservation> applied;
            try
            {
                applied = await clientSecrets.UpdateSecretsAsync(target, updates, authority, receipt, cancellationToken: token);
            }
            finally { await output.WriteLineAsync($"APPLY_{receipt.Evidence}"); }
            // Receipt survives failure; never turn Pending, partial application or response loss into success or replay.
            if (!applied.IsSuccess || !applied.Value.AllApplied || applied.Value.ApprovalPending)
                return 1;
            foreach (var entry in entries)
            {
                var delivered = await clientSecrets.ReadAsync(entry.Reference!, token);
                if (!delivered.IsSuccess) return await StopAsync($"READINESS_{delivered.Error.Category}");
                delivered.Value.Dispose();
            }
            await output.WriteLineAsync("READY");
            return 0;
        }

        async Task<int> StopAsync(string reason)
        {
            await output.WriteLineAsync(reason);
            return 1;
        }
    }
}

using System.Text.Json;
using System.Text.Json.Serialization;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.ResourceManager;
using SecretKit.AzureKeyVault.Management;
using SecretKit.Core;
using SecretKit.TestFixtures;

namespace SecretKit.AzureKeyVault.Conformance.Tests.Admission.Management;

// Tenant enumeration has no fixture-owned vault or subscription to provision.
// The witness service must use separately collected principal visibility and
// metadata; it never receives the SDK inventory or the selected ARM bearer.
internal static class SubscriptionInventoryEffects
{
    internal const string Operation = "a.management.VaultAdministration.ListSubscriptionsAsync";
    internal static readonly ManagementMember Member = new(Operation,
        "SecretKit.AzureKeyVault.Management.SubscriptionAdministration.ListSubscriptionsAsync(SecretKit.AzureKeyVault.Management.CollectionLimits,System.Threading.CancellationToken)",
        ["collection.bounded"], false);
    private const string Family = "subscriptionInventory";
    private static readonly Uri Origin = ArmEnvironment.AzurePublicCloud.Endpoint;
    private static readonly string Revision = OperationSupport.Inventory.Single(
        s => s.Operation == ManagementOperationFamily.SubscriptionList).ApiRevision!;

    internal sealed record Enrollment(Guid Tenant, Guid Administrative, Guid Denied, Guid Observer)
    {
        internal bool Distinct => Tenant != Guid.Empty &&
            new[] { Administrative, Denied, Observer }.All(id => id != Guid.Empty) &&
            new[] { Administrative, Denied, Observer }.Distinct().Count() == 3;
        public override string ToString() => "[SubscriptionInventoryEnrollment]";
    }

    internal sealed record Selection(Enrollment Enrollment, ManagementIdentities Identities, CollectionLimits Limits,
        OwnedManagementObserver Observer, HttpPipelineTransport Transport, TimeProvider Time)
    {
        public override string ToString() => "[SubscriptionInventorySelection]";
    }

    internal sealed record Plan(FixtureSelector Selector, Enrollment Enrollment, string Origin, string Revision,
        int MaximumPages, int MaximumItems, TimeSpan Timeout)
    {
        public override string ToString() => "[SubscriptionInventoryPlan]";
    }

    internal sealed record Row(string ResourceId, Guid SubscriptionId, string DisplayName,
        [property: JsonRequired] string? State, Guid TenantId)
    {
        public override string ToString() => "[SubscriptionInventoryRow]";
    }

    internal sealed record Armed(Plan Plan, Guid Id, DateTimeOffset ArmedAt, bool Complete, Row[] Rows)
    {
        public override string ToString() => "[SubscriptionInventoryArmed]";
    }

    internal sealed record Receipt(string RequestId, int Status)
    {
        public override string ToString() => "[SubscriptionInventoryReceipt]";
    }

    internal sealed record Observe(Guid Nonce, Guid ArmId)
    {
        public override string ToString() => "[SubscriptionInventoryObserve]";
    }

    internal sealed record Observation(Plan Plan, Guid ArmId, DateTimeOffset ObservedAt, bool Complete,
        Row[] Rows, Receipt[] Receipts)
    {
        public override string ToString() => "[SubscriptionInventoryObservation]";
    }

    internal static void Register(NativeCaseRegistry registry, OwnedAzureEnvironment env,
        IReadOnlyList<NativeCaseDefinition> expected, Selection? controlled = null) =>
        ManagementAdmission.Register(registry, env, expected, [Member], async (definition, probe, token) =>
        {
            if (controlled is null)
            {
                _ = env.RequireFamilyInput(Family);
                // Fixture declarations are not an enrollment proof. Do not
                // send remote requests until an independent authority producer
                // can bind these bearers and prove principal-specific visibility.
                throw new NativeCaseFailureException("missing-prerequisite");
            }
            await ObserveAsync(definition, controlled, token).ConfigureAwait(false);
            probe.Contract(true, NativeFailure.ContractMismatch);
            probe.Effect(NativeObservation.Matched);
        });

    private static async Task ObserveAsync(NativeCaseDefinition definition, Selection selection, CancellationToken token)
    {
        ManagementAdmission.Require(selection.Enrollment.Distinct);
        string scenario = definition.Key.Case;
        bool denied = scenario == "denied-authority";
        bool cancel = scenario == "cancellation-boundary";
        using var credential = selection.Identities.Select(denied ? NativeIdentityRole.Denied : NativeIdentityRole.Administrative);
        var selector = FixtureSelector.For(definition);
        var limits = selection.Limits;
        var plan = new Plan(selector, selection.Enrollment, Origin.GetLeftPart(UriPartial.Authority), Revision,
            limits.MaximumPages, limits.MaximumItems, limits.Timeout);
        var armStarted = selection.Time.GetUtcNow();
        var armed = await selection.Observer.PostAsync<Plan, Armed>(Family + "/arm", plan, token).ConfigureAwait(false);
        var now = selection.Time.GetUtcNow();
        ManagementAdmission.Require(armed.Plan == plan && armed.Id != Guid.Empty && armed.ArmedAt <= now &&
            armed.ArmedAt >= armStarted && armed.Complete &&
            TryIndex(armed.Rows, plan, out _), NativeFailure.ObserverUnavailable);

        using var boundary = CancellationTokenSource.CreateLinkedTokenSource(token);
        using var transport = new InventoryTransport(selection.Transport, boundary, limits.MaximumPages, cancel, denied);
        var client = new VaultAdministration(credential, transport);
        var original = client.Subscriptions.ListSubscriptionsAsync(limits, boundary.Token).AsTask();
        ManagementInventory<SubscriptionObservation>? result = null;
        bool canceled = false;
        try { result = await original.ConfigureAwait(false); }
        catch (OperationCanceledException) when (cancel && !token.IsCancellationRequested && transport.CanceledAtResponse)
        {
            canceled = true;
        }
        token.ThrowIfCancellationRequested();
        var receipts = transport.Receipts;
        ManagementAdmission.Require(!transport.Invalid && receipts.Count > 0 && (scenario switch
        {
            "denied-authority" => receipts is [{ Status: 403 }] &&
                result is { Error.Category: SecretErrorCategory.Denied, Complete: false, Items.Count: 0 },
            "cancellation-boundary" => receipts is [{ Status: 200 }] && canceled && result is null,
            _ => receipts.All(r => r.Status == 200) && result is { IsSuccess: true, Complete: true }
        }), NativeFailure.ContractMismatch);

        var completed = selection.Time.GetUtcNow();
        var measured = await selection.Observer.PostAsync<Observe, Observation>(Family + "/observe",
            new(selector.Nonce, armed.Id), token).ConfigureAwait(false);
        ManagementAdmission.Require(measured.Plan == plan && measured.ArmId == armed.Id &&
            measured.ObservedAt >= completed && measured.ObservedAt <= selection.Time.GetUtcNow() &&
            measured.Complete && measured.Receipts is not null && measured.Receipts.SequenceEqual(receipts),
            NativeFailure.ObserverUnavailable);
        bool validObserved = TryIndex(measured.Rows, plan, out var observedRows);
        ManagementAdmission.Require(validObserved && SameRows(armed.Rows, observedRows),
            NativeFailure.ObserverUnavailable);
        if (!denied && !cancel && result is not null)
        {
            var rows = result.Items.Select(s => new Row(s.Id.ToString(), s.SubscriptionId, s.DisplayName,
                s.State, s.TenantId ?? Guid.Empty)).ToArray();
            ManagementAdmission.Require(SameRows(rows, observedRows), NativeFailure.EffectMismatch);
        }
    }

    private static bool TryIndex(Row[]? rows, Plan plan, out Dictionary<Guid, Row> indexed)
    {
        Dictionary<Guid, Row> rowsById = [];
        indexed = rowsById;
        return rows is { Length: > 0 } && rows.Length <= plan.MaximumItems && rows.All(r =>
            r is not null && r.SubscriptionId != Guid.Empty && r.TenantId == plan.Enrollment.Tenant &&
            string.Equals(r.ResourceId, $"/subscriptions/{r.SubscriptionId:D}", StringComparison.OrdinalIgnoreCase) &&
            !string.IsNullOrWhiteSpace(r.DisplayName) && !r.DisplayName.Any(char.IsControl) &&
            rowsById.TryAdd(r.SubscriptionId, r));
    }

    private static bool SameRows(Row[] rows, Dictionary<Guid, Row> expected)
    {
        var seen = new HashSet<Guid>();
        return rows.Length == expected.Count && rows.All(r => seen.Add(r.SubscriptionId) &&
            expected.TryGetValue(r.SubscriptionId, out var e) && r.DisplayName == e.DisplayName &&
            r.State == e.State && r.TenantId == e.TenantId &&
            r.ResourceId.Equals(e.ResourceId, StringComparison.OrdinalIgnoreCase));
    }

    private sealed class InventoryTransport(HttpPipelineTransport inner, CancellationTokenSource boundary,
        int maximumPages, bool cancel, bool denied) : HttpPipelineTransport, IDisposable
    {
        private readonly OwnedArmResponse.Storage storage = new();
        private readonly List<Receipt> receipts = [];
        internal IReadOnlyList<Receipt> Receipts => receipts;
        internal bool Invalid { get; private set; }
        internal bool CanceledAtResponse { get; private set; }

        public override Request CreateRequest() => inner.CreateRequest();
        public override void Process(HttpMessage message) => ProcessAsync(message).AsTask().GetAwaiter().GetResult();

        public override async ValueTask ProcessAsync(HttpMessage message)
        {
            Uri uri = message.Request.Uri.ToUri();
            if (Invalid || receipts.Count >= maximumPages || (cancel || denied) && receipts.Count != 0 ||
                message.Request.Method != RequestMethod.Get || uri.GetLeftPart(UriPartial.Authority) != Origin.GetLeftPart(UriPartial.Authority) ||
                uri.AbsolutePath != "/subscriptions" || !MatchesRevision(uri))
                throw InvalidResponse();

            await inner.ProcessAsync(message).ConfigureAwait(false);
            var reply = message.Response;
            int status = reply.Status;
            if (status == 403 && denied)
            {
                OwnedArmResponse.Body body;
                try
                {
                    body = await OwnedArmResponse.CaptureAsync(message, 16 * 1024, storage).ConfigureAwait(false);
                    ValidateDenial(body.Bytes);
                }
                catch (Exception e) when (e is InvalidOperationException or JsonException)
                {
                    throw InvalidResponse();
                }
                receipts.Add(new(body.NativeRequestId, status));
            }
            else if (status == 200 && reply.Headers.TryGetValue("x-ms-request-id", out var id) &&
                id is { Length: > 0 and <= 256 } && id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.') &&
                receipts.All(r => r.RequestId != id))
                receipts.Add(new(id, status));
            else
            {
                reply.Dispose();
                throw InvalidResponse();
            }

            if (cancel)
            {
                CanceledAtResponse = true;
                boundary.Cancel();
            }
        }

        private static void ValidateDenial(ReadOnlyMemory<byte> bytes)
        {
            using var frame = JsonDocument.Parse(bytes,
                new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 32 });
            if (frame.RootElement.ValueKind != JsonValueKind.Object ||
                !frame.RootElement.TryGetProperty("error", out var error) || error.ValueKind != JsonValueKind.Object ||
                !error.TryGetProperty("code", out var code) || code.ValueKind != JsonValueKind.String ||
                string.IsNullOrWhiteSpace(code.GetString()))
                throw new JsonException();
        }

        private static bool MatchesRevision(Uri uri)
        {
            var versions = uri.Query.TrimStart('?').Split('&')
                .Select(x => x.Split('=', 2))
                .Where(p => Uri.UnescapeDataString(p[0]).Equals("api-version", StringComparison.OrdinalIgnoreCase))
                .ToArray();
            return versions is [[_, var revision]] && revision == Revision;
        }

        private IOException InvalidResponse()
        {
            Invalid = true;
            return new("subscription-witness-response");
        }

        public void Dispose() => storage.Dispose();
    }
}

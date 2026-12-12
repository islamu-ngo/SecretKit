using System.Collections;
using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.AzureKeyVault.Management.Tests;

public sealed class VaultSettingsTests
{
    [Test]
    public async Task PatchRejectsEmptyUnknownAndIrreversibleRequests()
    {
        await Assert.That(() => new VaultSettingsPatch()).Throws<ArgumentException>();
        await Assert.That(() => new VaultSettingsPatch(purgeProtection: VaultPurgeProtection.Disabled)).Throws<ArgumentException>();
        await Assert.That(() => new VaultSettingsPatch(authorization: (VaultAuthorization)77)).Throws<ArgumentException>();
        await Assert.That(() => new VaultSettingsPatch(purgeProtection: (VaultPurgeProtection)77)).Throws<ArgumentException>();
        await Assert.That(() => new VaultSettingsPatch(publicNetworkAccess: (VaultPublicNetworkAccess)77)).Throws<ArgumentException>();
    }

    [Test]
    public async Task PatchDistinguishesOmittedSettingsFromDisabledSettings()
    {
        var patch = new VaultSettingsPatch(authorization: VaultAuthorization.AccessPolicies,
            publicNetworkAccess: VaultPublicNetworkAccess.Disabled);

        await Assert.That(patch.EnableRbacAuthorization).IsFalse();
        await Assert.That(patch.EnablePurgeProtection).IsNull();
        await Assert.That(patch.PublicNetworkAccess).IsFalse();
    }

    [Test]
    public async Task AccessPolicyRejectsExplicitlyEmptyApplicationId()
    {
        await Assert.That(() => new SecretAccessPolicy(tenantId: Guid.Parse("22222222-2222-2222-2222-222222222222"),
            objectId: Guid.Parse("33333333-3333-3333-3333-333333333333"), [SecretPermission.Get],
            applicationId: Guid.Empty)).Throws<ArgumentException>();
    }

    [Test]
    public async Task FullConfigurationRequiresOneBoundedLocationSegment()
    {
        static VaultConfiguration Create(string location) => new(location,
            Guid.Parse("22222222-2222-2222-2222-222222222222"), VaultSku.Standard, VaultAuthorization.Rbac,
            VaultPurgeProtection.Enabled, 7, VaultPublicNetworkAccess.Disabled);

        string longest = new('a', 50);
        await Assert.That(Create(longest).Location).IsEqualTo(longest);
        await Assert.That(() => Create(longest + "a")).Throws<ArgumentException>();
        await Assert.That(() => Create("eastus/other")).Throws<ArgumentException>();
        await Assert.That(() => Create("..")).Throws<ArgumentException>();
    }

    [Test]
    public async Task FullConfigurationRequiresNonemptyTenantMatchingEveryPolicy()
    {
        await Assert.That(() => new VaultConfiguration("eastus", Guid.Empty, VaultSku.Standard,
            VaultAuthorization.AccessPolicies, VaultPurgeProtection.Enabled, 7, VaultPublicNetworkAccess.Disabled))
            .Throws<ArgumentException>();

        var foreign = new SecretAccessPolicy(tenantId: Guid.Parse("44444444-4444-4444-4444-444444444444"),
            objectId: Guid.Parse("33333333-3333-3333-3333-333333333333"), [SecretPermission.Get]);
        await Assert.That(() => new VaultConfiguration("eastus", Guid.Parse("22222222-2222-2222-2222-222222222222"),
            VaultSku.Standard, VaultAuthorization.AccessPolicies, VaultPurgeProtection.Enabled, 7,
            VaultPublicNetworkAccess.Disabled, [foreign])).Throws<ArgumentException>();
    }

    [Test]
    public async Task FullConfigurationStopsAtFirstExcessPolicy()
    {
        var tenant = Guid.Parse("22222222-2222-2222-2222-222222222222");
        var policy = new SecretAccessPolicy(tenantId: tenant, objectId: Guid.Parse("33333333-3333-3333-3333-333333333333"), [SecretPermission.Get]);
        IEnumerable<SecretAccessPolicy> TooMany()
        {
            for (int i = 0; i < 17; i++) yield return policy;
            throw new InvalidOperationException("The sixteenth policy is the last admissible input.");
        }

        await Assert.That(() => new VaultConfiguration("eastus", tenant, VaultSku.Standard,
            VaultAuthorization.AccessPolicies, VaultPurgeProtection.Enabled, 7, VaultPublicNetworkAccess.Disabled, TooMany()))
            .Throws<ArgumentException>();
    }

    [Test]
    public async Task PolicyChangeStopsAtFirstExcessPolicyBeforeDispatch()
    {
        var credential = new Credential();
        var client = new VaultAdministration(credential, new WireBackend((_, _) =>
            throw new InvalidOperationException("Excess policies must not reach ARM.")));
        var scope = ScopeAuthorityTests.Scope();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.AddAccessPolicy);

        var result = await client.ChangeAccessPoliciesAsync(scope, AccessPolicyChange.Add, new ExcessPolicies(), receipt);

        await Assert.That(result.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(credential.Audiences.Count).IsEqualTo(0);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);
    }

    [Test]
    public async Task UnknownPolicyChangeCannotClaimRemovalReceiptOrDispatch()
    {
        int requests = 0;
        var credential = new Credential();
        var client = new VaultAdministration(credential, new WireBackend((_, _) =>
        {
            requests++;
            return Task.FromResult(WireBackend.Json(200,
                $$$"""{"id":"{{{ScopeAuthorityTests.Id}}}","properties":{"accessPolicies":[]}}"""));
        }));
        var scope = ScopeAuthorityTests.Scope();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.RemoveAccessPolicy);
        var policy = new SecretAccessPolicy(tenantId: Guid.Parse("22222222-2222-2222-2222-222222222222"),
            objectId: Guid.Parse("33333333-3333-3333-3333-333333333333"), [SecretPermission.Get]);

        var rejected = await client.ChangeAccessPoliciesAsync(scope, (AccessPolicyChange)77, [policy], receipt);

        await Assert.That(rejected.Error?.Category).IsEqualTo(SecretErrorCategory.Invalid);
        await Assert.That(credential.Audiences.Count).IsEqualTo(0);
        await Assert.That(requests).IsEqualTo(0);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.NotDispatched);

        var removal = await client.ChangeAccessPoliciesAsync(scope, AccessPolicyChange.Remove, [policy], receipt);
        await Assert.That(removal.IsSuccess).IsTrue();
        await Assert.That(requests).IsEqualTo(1);
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
    }

    [Test]
    public async Task PolicyChangePreservesSixteenDistinctPolicyIdentities()
    {
        var backend = new WireBackend(async (request, token) =>
        {
            using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(token));
            var policies = body.RootElement.GetProperty("properties").GetProperty("accessPolicies");
            return WireBackend.Json(200,
                $$$"""{"id":"{{{ScopeAuthorityTests.Id}}}","properties":{"accessPolicies":{{{policies.GetRawText()}}}}}""");
        });
        var client = new VaultAdministration(new Credential(), backend);
        var scope = ScopeAuthorityTests.Scope();
        var receipt = client.PrepareReceipt(scope, ManagementMutation.AddAccessPolicy);
        var selected = new ExcessPolicies().Take(16).ToArray();

        var result = await client.ChangeAccessPoliciesAsync(scope, AccessPolicyChange.Add, selected, receipt);

        await Assert.That(result.IsSuccess).IsTrue();
        await Assert.That(receipt.Evidence).IsEqualTo(DispatchEvidence.Applied);
        await Assert.That(result.Value.Policies.Count).IsEqualTo(selected.Length);
        for (int i = 0; i < selected.Length; i++)
        {
            var policy = result.Value.Policies[i];
            await Assert.That(policy.TenantId).IsEqualTo(selected[i].TenantId);
            await Assert.That(policy.ObjectId).IsEqualTo(selected[i].ObjectId);
            await Assert.That(policy.ApplicationId).IsEqualTo(selected[i].ApplicationId);
        }
    }

    private sealed class ExcessPolicies : IReadOnlyList<SecretAccessPolicy>
    {
        public int Count => 18;
        public SecretAccessPolicy this[int index] => index < 17
            ? new SecretAccessPolicy(tenantId: Guid.Parse("22222222-2222-2222-2222-222222222222"),
                objectId: new Guid(index + 1, b: 0, c: 0, new byte[8]), [SecretPermission.Get],
                applicationId: index == 0 ? null : Guid.Parse("44444444-4444-4444-4444-444444444444"))
            : throw new InvalidOperationException("The seventeenth policy already exceeded the limit.");

        public IEnumerator<SecretAccessPolicy> GetEnumerator()
        {
            for (int i = 0; i < Count; i++) yield return this[i];
        }

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    [Test]
    public async Task FullConfigurationRequiresDefinedSelections()
    {
        var tenant = Guid.Parse("22222222-2222-2222-2222-222222222222");
        await Assert.That(() => new VaultConfiguration("eastus", tenant, VaultSku.Standard,
            (VaultAuthorization)77, VaultPurgeProtection.Enabled, 7, VaultPublicNetworkAccess.Disabled))
            .Throws<ArgumentException>();
        await Assert.That(() => new VaultConfiguration("eastus", tenant, VaultSku.Standard,
            VaultAuthorization.Rbac, (VaultPurgeProtection)77, 7, VaultPublicNetworkAccess.Disabled))
            .Throws<ArgumentException>();
        await Assert.That(() => new VaultConfiguration("eastus", tenant, VaultSku.Standard,
            VaultAuthorization.Rbac, VaultPurgeProtection.Enabled, 7, (VaultPublicNetworkAccess)77))
            .Throws<ArgumentException>();
    }
}

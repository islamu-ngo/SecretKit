namespace SecretKit.Infisical.Management.Tests;

public sealed class ResponsePresenceContractTests
{
    [Test]
    [Arguments(typeof(ProjectSummary), "Description", "DescriptionField", typeof(ProjectField<string>))]
    [Arguments(typeof(IdentitySummary), "ProjectId", "ProjectIdField", typeof(IdentityField<string>))]
    [Arguments(typeof(IdentitySearchRole), "Mode", "ModeField", typeof(ProjectField<string>))]
    [Arguments(typeof(ProjectMembershipRole), "CreatedAt", "CreatedAtField", typeof(ProjectField<string>))]
    [Arguments(typeof(GatewaySummary), "HeartbeatTTL", "HasHeartbeatTTL", typeof(ProjectField<double>))]
    [Arguments(typeof(ProxiedServiceSummary), "Credentials", "HasCredentials", typeof(ProjectField<IReadOnlyList<ProxiedServiceCredentialSummary>>))]
    public async Task ResponseFactHasOnePublicPresenceProperty(Type response, string name, string alias, Type fieldType)
    {
        await Assert.That(response.GetProperty(name)?.PropertyType).IsEqualTo(fieldType);
        await Assert.That(response.GetProperty(alias)).IsNull();
    }
}

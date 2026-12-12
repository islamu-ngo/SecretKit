using System.Globalization;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Gateways;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Gateway configuration and enrollment only; no agent deployment or authentication effects.</summary>
public static class GatewayAdministrationOperations
{
    // Original registry wire-facts-0983 through 0987; request and success unions are independent.
    private const string Path = "/api/v3/gateways";

    /// <summary>Builds disposable gateway configuration creation; does not deploy or authenticate an agent.</summary>
    public static ManagementRequest<GatewaySummary> Create(string organizationId, GatewayCreation creation)
    {
        ArgumentNullException.ThrowIfNull(creation);
        return ManagementRequest<GatewaySummary>.Create<CreateGatewayEvidence>(ManagementDescriptors.GatewayAdministrationOperations.Create,
            static body => ManagementWire.CreateGateway(body!), Path,
            CreationTarget(organizationId, creation), creation.Write,
            (wire, _) => new(wire.Body, name: creation.Name));
    }

    /// <summary>Builds independently approved gateway name and complete authentication-body intent.</summary>
    public static ManagementTarget CreationTarget(string organizationId, GatewayCreation creation)
    {
        ArgumentNullException.ThrowIfNull(creation);
        return GatewayJson.BodyTarget(org: organizationId, null, resource: creation.Name, creation.Write);
    }

    /// <summary>Builds lookup of one exact gateway UUID without performing agent health checks.</summary>
    public static ManagementRequest<GatewaySummary> Get(string organizationId, string gatewayId) =>
        ManagementRequest<GatewaySummary>.Create<GetGatewayEvidence>(ManagementDescriptors.GatewayAdministrationOperations.Get,
            _ => ManagementWire.GetGateway(gatewayId), GatewayPath(gatewayId),
            new(organizationId, resourceId: gatewayId), null, (wire, _) => new(wire.Body, gatewayId));

    /// <summary>Known PATCH inputs/results, not a merge, clearing or persistence guarantee.</summary>
    public static ManagementRequest<GatewaySummary> Update(string organizationId, string gatewayId, GatewayUpdate update)
    {
        ArgumentNullException.ThrowIfNull(update);
        return ManagementRequest<GatewaySummary>.Create<UpdateGatewayEvidence>(ManagementDescriptors.GatewayAdministrationOperations.Update,
            body => ManagementWire.UpdateGateway(gatewayId, body!), GatewayPath(gatewayId),
            UpdateTarget(organizationId, gatewayId, update), update.Write, (wire, _) => new(wire.Body, gatewayId));
    }

    /// <summary>Builds independent approval intent for the exact gateway and complete patch body.</summary>
    public static ManagementTarget UpdateTarget(string organizationId, string gatewayId, GatewayUpdate update)
    {
        ArgumentNullException.ThrowIfNull(update);
        GatewayJson.UuidInput(gatewayId);
        return GatewayJson.BodyTarget(org: organizationId, null, resource: gatewayId, update.Write);
    }

    /// <summary>Builds receipt-bearing enrollment-token issuance; dispose returned material after use and retain uncertainty evidence.</summary>
    public static ManagementRequest<GatewayEnrollmentToken> GenerateEnrollmentToken(string organizationId, string gatewayId) =>
        ManagementRequest<GatewayEnrollmentToken>.Create<MintGatewayEnrollmentTokenEvidence>(ManagementDescriptors.GatewayAdministrationOperations.GenerateEnrollmentToken,
            _ => ManagementWire.MintGatewayEnrollmentToken(gatewayId),
            GatewayPath(gatewayId) + "/token-auth/generate-enrollment-token",
            new(organizationId, resourceId: gatewayId), null, static (wire, custody) =>
            {
                var token = new GatewayEnrollmentToken(wire.Body);
                custody.Transfer(token.Material);
                return token;
            });

    private static string GatewayPath(string id)
    {
        GatewayJson.UuidInput(id);
        return Path + "/" + id;
    }
}

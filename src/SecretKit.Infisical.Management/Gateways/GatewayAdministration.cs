using System.Globalization;
using System.Text.Json;
using SecretKit.Core;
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
        return ManagementRequest<GatewaySummary>.Create<CreateGatewayEvidence>("infisical.post.v3.gateways",
            static body => ManagementWire.CreateGateway(body!),
            HttpMethod.Post, Path,
            CreationTarget(organizationId, creation), creation.Write,
            (wire, _) => new(wire.Body, name: creation.Name));
    }

    /// <summary>Builds independently approved gateway name and complete authentication-body intent.</summary>
    public static ManagementTarget CreationTarget(string organizationId, GatewayCreation creation)
    {
        ArgumentNullException.ThrowIfNull(creation);
        return GatewayJson.BodyTarget(organizationId, null, creation.Name, creation.Write);
    }

    /// <summary>Builds lookup of one exact gateway UUID without performing agent health checks.</summary>
    public static ManagementRequest<GatewaySummary> Get(string organizationId, string gatewayId) =>
        ManagementRequest<GatewaySummary>.Create<GetGatewayEvidence>("infisical.get.v3.gateways.by.gatewayId",
            _ => ManagementWire.GetGateway(gatewayId),
            HttpMethod.Get, GatewayPath(gatewayId),
            new(organizationId, resourceId: gatewayId), null, (wire, _) => new(wire.Body, gatewayId), false);

    /// <summary>Known PATCH inputs/results, not a merge, clearing or persistence guarantee.</summary>
    public static ManagementRequest<GatewaySummary> Update(string organizationId, string gatewayId, GatewayUpdate update)
    {
        ArgumentNullException.ThrowIfNull(update);
        return ManagementRequest<GatewaySummary>.Create<UpdateGatewayEvidence>("infisical.patch.v3.gateways.by.gatewayId",
            body => ManagementWire.UpdateGateway(gatewayId, body!),
            HttpMethod.Patch, GatewayPath(gatewayId),
            UpdateTarget(organizationId, gatewayId, update), update.Write, (wire, _) => new(wire.Body, gatewayId));
    }

    /// <summary>Builds independent approval intent for the exact gateway and complete patch body.</summary>
    public static ManagementTarget UpdateTarget(string organizationId, string gatewayId, GatewayUpdate update)
    {
        ArgumentNullException.ThrowIfNull(update);
        GatewayJson.UuidInput(gatewayId);
        return GatewayJson.BodyTarget(organizationId, null, gatewayId, update.Write);
    }

    /// <summary>Builds receipt-bearing enrollment-token issuance; dispose returned material after use and retain uncertainty evidence.</summary>
    public static ManagementRequest<GatewayEnrollmentToken> GenerateEnrollmentToken(string organizationId, string gatewayId) =>
        ManagementRequest<GatewayEnrollmentToken>.Create<MintGatewayEnrollmentTokenEvidence>("infisical.post.v3.gateways.by.gatewayId.token.auth.generate.enrollment.token",
            _ => ManagementWire.MintGatewayEnrollmentToken(gatewayId),
            HttpMethod.Post,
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

internal static class GatewayJson
{
    internal static byte[] Serialize(Action<Utf8JsonWriter> write) => ManagementJson.Serialize(write, "protected");

    internal static ManagementTarget BodyTarget(string org, string? project, string resource, Action<Utf8JsonWriter> write) =>
        new(org, project, resource, ManagementJson.IntentFingerprint(write, "protected"));

    internal static void InputText(string? text, int maximum, int minimum = 0)
    {
        if (text is not null && (text.Length < minimum || text.Length > maximum))
            throw new ArgumentException("Invalid protected text budget.");
    }

    internal static void UuidInput(string id)
    {
        if (!Guid.TryParseExact(id, "D", out _)) throw new ArgumentException("Invalid protected resource ID.");
    }

    internal static string Uuid(MembershipField<string> field)
    {
        string id = field.Required;
        if (!Guid.TryParseExact(id, "D", out _)) throw new ManagementContractException(SecretStatus.Unknown);
        return id;
    }

    internal static string? Text(MembershipField<string> field, bool required = false, bool nullable = true)
    {
        if (required && !field.Present || !nullable && field.IsNull) throw new ManagementContractException(SecretStatus.Unknown);
        return MembershipWireRow.Optional(field);
    }

    internal static string? Timestamp(MembershipField<string> field, bool required = true, bool nullable = false)
    {
        string? text = Text(field, required, nullable);
        if (text is not null && !DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind, out _)) throw new ManagementContractException(SecretStatus.Unknown);
        return text;
    }

    internal static string? OptionalUuid(MembershipField<string> field)
    {
        string? id = Text(field);
        if (id is not null && !Guid.TryParseExact(id, "D", out _)) throw new ManagementContractException(SecretStatus.Unknown);
        return id;
    }
}

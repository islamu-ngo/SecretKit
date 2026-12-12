using System.Text.Json;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Gateways;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Typed proxy configuration only, not proxy runtime, backend transport or principal acquisition.</summary>
public static class ProxiedServiceAdministrationOperations
{
    // Original wire-facts-0555 through 0563. Delete has no credentials; reads add canProxy.
    private const string Path = "/api/v1/proxied-services";

    /// <summary>Builds disposable proxy-service inventory for exact project/environment and optional path; dispose the successful list.</summary>
    public static ManagementRequest<ProxiedServiceList> List(string organizationId, string projectId,
        string environment, string? secretPath = null) =>
        ManagementRequest<ProxiedServiceList>.Create<ListProxiedServicesEvidence>(ManagementDescriptors.ProxiedServiceAdministrationOperations.List,
            _ => ManagementWire.ListProxiedServices(projectId, environment, secretPath), Path + Query(project: projectId, environment, secretPath),
            ListTarget(organizationId, projectId, environment, secretPath), null, static (wire, custody) => Publish(new ProxiedServiceList(wire.Body), custody));

    /// <summary>Builds independent list approval intent; null path omits filtering and differs from empty path.</summary>
    public static ManagementTarget ListTarget(string organizationId, string projectId, string environment, string? secretPath = null)
    {
        Query(project: projectId, environment, secretPath);
        return GatewayJson.BodyTarget(org: organizationId, project: projectId, resource: environment, writer => WriteSelection(writer, environment, secretPath));
    }

    /// <summary>Builds proxy configuration creation; does not start proxy traffic or acquire backend credentials.</summary>
    public static ManagementRequest<ProxiedServiceSummary> Create(string organizationId, ProxiedServiceCreation creation)
    {
        ArgumentNullException.ThrowIfNull(creation);
        return ManagementRequest<ProxiedServiceSummary>.Create<CreateProxiedServiceEvidence>(ManagementDescriptors.ProxiedServiceAdministrationOperations.Create,
            static body => ManagementWire.CreateProxiedService(body!), Path, CreationTarget(organizationId, creation),
            creation.Write, (wire, custody) => Publish(new ProxiedServiceSummary(wire.Body.Service.Required,
                ProxiedServiceProjection.CreatedOrUpdated, name: creation.Name), custody));
    }

    /// <summary>Builds independent approval for the complete copied proxy creation body.</summary>
    public static ManagementTarget CreationTarget(string organizationId, ProxiedServiceCreation creation)
    {
        ArgumentNullException.ThrowIfNull(creation);
        return GatewayJson.BodyTarget(org: organizationId, project: creation.ProjectId, resource: creation.Name, creation.Write);
    }

    /// <summary>Builds exact proxy configuration inspection; dispose returned placeholder material after use.</summary>
    public static ManagementRequest<ProxiedServiceSummary> Get(string organizationId, string projectId, string serviceId) =>
        ManagementRequest<ProxiedServiceSummary>.Create<GetProxiedServiceEvidence>(ManagementDescriptors.ProxiedServiceAdministrationOperations.Get,
            _ => ManagementWire.GetProxiedService(serviceId), ServicePath(serviceId),
            new(organizationId, projectId: new ProjectId(projectId).Value, resourceId: serviceId), null,
            (wire, custody) => Publish(new ProxiedServiceSummary(wire.Body.Service.Required,
                ProxiedServiceProjection.Read, serviceId), custody));

    /// <summary>Known PATCH inputs/results; nested replacement, merge, persistence and backend effects remain unverified.</summary>
    public static ManagementRequest<ProxiedServiceSummary> Update(string organizationId, string projectId,
        string serviceId, ProxiedServiceUpdate update)
    {
        ArgumentNullException.ThrowIfNull(update);
        return ManagementRequest<ProxiedServiceSummary>.Create<UpdateProxiedServiceEvidence>(ManagementDescriptors.ProxiedServiceAdministrationOperations.Update,
            body => ManagementWire.UpdateProxiedService(serviceId, body!), ServicePath(serviceId),
            UpdateTarget(organizationId, projectId, serviceId, update), update.Write,
            (wire, custody) => Publish(new ProxiedServiceSummary(wire.Body.Service.Required,
                ProxiedServiceProjection.CreatedOrUpdated, serviceId), custody));
    }

    /// <summary>Builds independent approval for the selected service UUID and complete patch body.</summary>
    public static ManagementTarget UpdateTarget(string organizationId, string projectId, string serviceId, ProxiedServiceUpdate update)
    {
        ArgumentNullException.ThrowIfNull(update);
        GatewayJson.UuidInput(serviceId);
        return GatewayJson.BodyTarget(org: organizationId, project: new ProjectId(projectId).Value, resource: serviceId, update.Write);
    }

    /// <summary>Builds proxy configuration deletion; deletion metadata omits credentials and does not attest backend cleanup.</summary>
    public static ManagementRequest<ProxiedServiceSummary> Delete(string organizationId, string projectId, string serviceId) =>
        ManagementRequest<ProxiedServiceSummary>.Create<DeleteProxiedServiceEvidence>(ManagementDescriptors.ProxiedServiceAdministrationOperations.Delete,
            _ => ManagementWire.DeleteProxiedService(serviceId), ServicePath(serviceId),
            new(organizationId, projectId: new ProjectId(projectId).Value, resourceId: serviceId), null,
            (wire, custody) => Publish(new ProxiedServiceSummary(wire.Body.Service.Required,
                ProxiedServiceProjection.Deleted, serviceId), custody));

    /// <summary>Builds name-based proxy configuration lookup under exact native scope.</summary>
    public static ManagementRequest<ProxiedServiceSummary> GetByName(string organizationId, string projectId,
        string environment, string name, string? secretPath = null) =>
        ManagementRequest<ProxiedServiceSummary>.Create<GetProxiedServiceBySlugEvidence>(ManagementDescriptors.ProxiedServiceAdministrationOperations.GetByName,
            _ => ManagementWire.GetProxiedServiceBySlug(name, projectId, environment, secretPath),
            Path + "/slug/" + Uri.EscapeDataString(Name(name)) + Query(project: projectId, environment, secretPath),
            NameTarget(organizationId, projectId, environment, name, secretPath), null,
            (wire, custody) => Publish(new ProxiedServiceSummary(wire.Body.Service.Required,
                ProxiedServiceProjection.Read, name: name), custody));

    /// <summary>Builds independent name-lookup approval preserving optional path omission.</summary>
    public static ManagementTarget NameTarget(string organizationId, string projectId, string environment, string name, string? secretPath = null)
    {
        Name(name);
        Query(project: projectId, environment, secretPath);
        return GatewayJson.BodyTarget(org: organizationId, project: projectId, resource: name, writer => WriteSelection(writer, environment, secretPath));
    }

    // Every retained placeholder belongs to the completed response; the request scope
    // still owns all of them if any service, credential or correspondence check fails.
    private static T Publish<T>(T result, WireMaterialScope custody) where T : IDisposable
    {
        custody.Transfer();
        return result;
    }

    private static void WriteSelection(Utf8JsonWriter writer, string environment, string? secretPath)
    {
        writer.WriteStartObject();
        writer.WriteString(propertyName: "environment", value: environment);
        if (secretPath is not null) writer.WriteString(propertyName: "secretPath", value: secretPath);
        writer.WriteEndObject();
    }

    private static string Name(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        GatewayJson.InputText(name, maximum: 64, minimum: 1);
        return name;
    }

    private static string ServicePath(string id)
    {
        GatewayJson.UuidInput(id);
        return Path + "/" + id;
    }

    private static string Query(string project, string environment, string? secretPath)
    {
        ManagementJson.Text(project);
        ManagementJson.Text(environment);
        if (secretPath is not null && (secretPath.Length > 16384 || !ManagementJson.IsValidText(secretPath)))
            throw new ArgumentException("Invalid protected proxy path.", nameof(secretPath));
        return "?projectId=" + Uri.EscapeDataString(project) + "&environment=" + Uri.EscapeDataString(environment) +
            (secretPath is null ? "" : "&secretPath=" + Uri.EscapeDataString(secretPath));
    }
}

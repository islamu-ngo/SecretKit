using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Infisical.Management.Internal.Access;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Protected integration authorization metadata, never credentials or effective permissions.</summary>
public sealed class ProjectConnectionAuthorization
{
    internal ProjectConnectionAuthorization(ListProjectIntegrationAuthorizationsPublicRow row)
    {
        Id = CloudAuthJson.Text(row.Id);
        ProjectId = CloudAuthJson.Text(row.ProjectId);
        Integration = CloudAuthJson.Text(row.Integration);
        CreatedAt = CloudAuthJson.Text(row.CreatedAt);
        UpdatedAt = CloudAuthJson.Text(row.UpdatedAt);
        TeamId = GroupText.Optional(row.TeamId);
        Url = GroupText.Optional(row.Url);
        Namespace = GroupText.Optional(row.Namespace);
        AccountId = GroupText.Optional(row.AccountId);
    }

    /// <summary>Gets the returned integration authorization identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned project identifier checked against the request.</summary>
    [JsonIgnore] public string ProjectId { get; }
    /// <summary>Gets the native integration discriminator.</summary>
    [JsonIgnore] public string Integration { get; }
    /// <summary>Gets returned team coordinate, or null when not supplied.</summary>
    [JsonIgnore] public string? TeamId { get; }
    /// <summary>Gets returned integration URL, or null when not supplied.</summary>
    [JsonIgnore] public string? Url { get; }
    /// <summary>Gets returned namespace selector, or null when not supplied.</summary>
    [JsonIgnore] public string? Namespace { get; }
    /// <summary>Gets returned account coordinate, or null when not supplied.</summary>
    [JsonIgnore] public string? AccountId { get; }
    /// <summary>Gets the returned authorization creation timestamp.</summary>
    [JsonIgnore] public string CreatedAt { get; }
    /// <summary>Gets the returned authorization update timestamp.</summary>
    [JsonIgnore] public string UpdatedAt { get; }
    /// <summary>Returns a marker without authorization coordinates.</summary>
    public override string ToString() => "[ProjectConnectionAuthorization]";
}

/// <summary>Environment coordinates returned with an integration, without project attestation.</summary>
public sealed class ProjectConnectionEnvironment
{
    internal ProjectConnectionEnvironment(ListProjectIntegrationsPublicRowEnvironment row, string environmentId)
    {
        GroupText.Compare(actual: row.Id, expected: environmentId);
        Id = CloudAuthJson.Text(row.Id);
        Name = CloudAuthJson.Text(row.Name);
        Slug = CloudAuthJson.Text(row.Slug);
    }

    /// <summary>Gets the returned environment identifier matched to the integration.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the returned environment name.</summary>
    [JsonIgnore] public string Name { get; }
    /// <summary>Gets the native environment slug.</summary>
    [JsonIgnore] public string Slug { get; }
    /// <summary>Returns a marker without environment coordinates.</summary>
    public override string ToString() => "[ProjectConnectionEnvironment]";
}

/// <summary>
/// Protected native integration configuration/status metadata. Returned rows do not
/// attest project or organization scope, successful secret delivery, or credentials.
/// </summary>
public sealed class ProjectConnectionIntegration
{
    internal ProjectConnectionIntegration(ListProjectIntegrationsPublicRow row)
    {
        Id = CloudAuthJson.Text(row.Id);
        Integration = CloudAuthJson.Text(row.Integration);
        CreatedAt = CloudAuthJson.Text(row.CreatedAt);
        UpdatedAt = CloudAuthJson.Text(row.UpdatedAt);
        IsActive = row.IsActive;
        AuthorizationId = row.IntegrationAuthId;
        EnvironmentId = row.EnvId;
        Environment = new(row.Environment, EnvironmentId);
        Url = GroupText.Optional(row.Url);
        App = GroupText.Optional(row.App);
        AppId = GroupText.Optional(row.AppId);
        TargetEnvironment = GroupText.Optional(row.TargetEnvironment);
        TargetEnvironmentId = GroupText.Optional(row.TargetEnvironmentId);
        TargetService = GroupText.Optional(row.TargetService);
        TargetServiceId = GroupText.Optional(row.TargetServiceId);
        Owner = GroupText.Optional(row.Owner);
        Path = GroupText.Optional(row.Path);
        Region = GroupText.Optional(row.Region);
        Scope = GroupText.Optional(row.Scope);
        SecretPath = GroupText.Optional(row.SecretPath);
        LastUsed = GroupText.Optional(row.LastUsed);
        LastSyncJobId = GroupText.Optional(row.LastSyncJobId);
        IsSynced = row.IsSynced.HasValue ? row.IsSynced.Value : null;
    }

    /// <summary>Gets the returned integration identifier.</summary>
    [JsonIgnore] public string Id { get; }
    /// <summary>Gets the reported active switch, not successful delivery evidence.</summary>
    [JsonIgnore] public bool IsActive { get; }
    /// <summary>Gets the native integration discriminator.</summary>
    [JsonIgnore] public string Integration { get; }
    /// <summary>Gets the referenced integration authorization identifier.</summary>
    [JsonIgnore] public string AuthorizationId { get; }
    /// <summary>Gets the referenced environment identifier.</summary>
    [JsonIgnore] public string EnvironmentId { get; }
    /// <summary>Gets returned environment metadata matched to the reference.</summary>
    [JsonIgnore] public ProjectConnectionEnvironment Environment { get; }
    /// <summary>Gets the returned creation timestamp.</summary>
    [JsonIgnore] public string CreatedAt { get; }
    /// <summary>Gets the returned update timestamp.</summary>
    [JsonIgnore] public string UpdatedAt { get; }
    /// <summary>Gets returned endpoint URL, or null when not supplied.</summary>
    [JsonIgnore] public string? Url { get; }
    /// <summary>Gets returned application name, or null when not supplied.</summary>
    [JsonIgnore] public string? App { get; }
    /// <summary>Gets returned application identifier, or null when not supplied.</summary>
    [JsonIgnore] public string? AppId { get; }
    /// <summary>Gets returned target environment name, or null when not supplied.</summary>
    [JsonIgnore] public string? TargetEnvironment { get; }
    /// <summary>Gets returned target environment identifier, or null when not supplied.</summary>
    [JsonIgnore] public string? TargetEnvironmentId { get; }
    /// <summary>Gets returned target service name, or null when not supplied.</summary>
    [JsonIgnore] public string? TargetService { get; }
    /// <summary>Gets returned target service identifier, or null when not supplied.</summary>
    [JsonIgnore] public string? TargetServiceId { get; }
    /// <summary>Gets returned owner selector, or null when not supplied.</summary>
    [JsonIgnore] public string? Owner { get; }
    /// <summary>Gets returned destination path, or null when not supplied.</summary>
    [JsonIgnore] public string? Path { get; }
    /// <summary>Gets returned region selector, or null when not supplied.</summary>
    [JsonIgnore] public string? Region { get; }
    /// <summary>Gets returned native scope text, not an authorization attestation.</summary>
    [JsonIgnore] public string? Scope { get; }
    /// <summary>Gets returned source secret path, or null when omitted.</summary>
    [JsonIgnore] public string? SecretPath { get; }
    /// <summary>Gets reported last-use text, or null when not supplied.</summary>
    [JsonIgnore] public string? LastUsed { get; }
    /// <summary>Gets reported last-sync job identifier without attributing it to a caller action.</summary>
    [JsonIgnore] public string? LastSyncJobId { get; }
    /// <summary>Gets reported sync state, or null when absent or explicitly null; not delivery proof.</summary>
    [JsonIgnore] public bool? IsSynced { get; }
    /// <summary>Returns a marker without integration coordinates or status details.</summary>
    public override string ToString() => "[ProjectConnectionIntegration]";
}

/// <summary>Constructs disposable read-only native project integration metadata requests, not a connector runtime.</summary>
public static class ProjectConnectionOperations
{
    // Public interface facts: https://app.infisical.com/api/docs/json, version 0.0.1,
    // retrieved 2026-10-09. Only projectId is an input; neither endpoint is paginated.
    /// <summary>Builds bounded unpaged authorization inventory with returned project correspondence checks.</summary>
    public static ManagementRequest<ManagementPage<ProjectConnectionAuthorization>> ListAuthorizations(
        string organizationId, string projectId) =>
        ManagementRequest<ManagementPage<ProjectConnectionAuthorization>>.Create<ListProjectIntegrationAuthorizationsEvidence>(ManagementDescriptors.ProjectConnectionOperations.ListAuthorizations,
            _ => ManagementWire.ListProjectIntegrationAuthorizations(projectId),
            ProjectOperations.ProjectPath(projectId) + "/authorizations", new(organizationId, projectId), null,
            (wire, _) => wire.Rows.Page(new() { Project = new(projectId) },
                static row => new ProjectConnectionAuthorization(row)));

    /// <summary>Builds bounded unpaged integration metadata inventory; returned rows do not attest scope or delivery.</summary>
    public static ManagementRequest<ManagementPage<ProjectConnectionIntegration>> ListIntegrations(
        string organizationId, string projectId) =>
        ManagementRequest<ManagementPage<ProjectConnectionIntegration>>.Create<ListProjectIntegrationsEvidence>(ManagementDescriptors.ProjectConnectionOperations.ListIntegrations,
            _ => ManagementWire.ListProjectIntegrations(projectId),
            ProjectOperations.ProjectPath(projectId) + "/integrations", new(organizationId, projectId), null,
            (wire, _) => wire.Rows.Page(default, static row => new ProjectConnectionIntegration(row)));
}

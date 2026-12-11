using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Infisical.Management.Internal.Access;

namespace SecretKit.Infisical.Management;

/// <summary>Closed native organization permission subjects; selecting one does not grant its capabilities.</summary>
public enum OrganizationRoleSubject
{
    /** <summary>Legacy workspace subject admitting project creation.</summary> */
    Workspace, /** <summary>Project provisioning and access-request administration.</summary> */ Project, /** <summary>Organization custom-role administration.</summary> */ Role, /** <summary>Child-organization administration and direct-access controls.</summary> */ SubOrganization, /** <summary>Organization member administration and privilege assignment.</summary> */ Member, /** <summary>Organization settings administration.</summary> */ Settings, /** <summary>Security incident contact administration.</summary> */ IncidentContact, /** <summary>Single sign-on configuration and enforcement controls.</summary> */ Sso, /** <summary>SCIM provisioning configuration.</summary> */ Scim,
    /** <summary>GitHub organization synchronization configuration.</summary> */
    GithubOrgSync, /** <summary>Manual GitHub organization synchronization configuration.</summary> */ GithubOrgSyncManual, /** <summary>LDAP directory configuration.</summary> */ Ldap, /** <summary>Organization group and group-member administration.</summary> */ Groups, /** <summary>Organization secret-scanning administration.</summary> */ SecretScanning, /** <summary>Billing inspection and billing-management authority.</summary> */ Billing, /** <summary>Machine-identity administration and authentication credential controls.</summary> */ Identity, /** <summary>Organization key-management administration.</summary> */ Kms,
    /** <summary>Audit log visibility and settings.</summary> */
    AuditLogs, /** <summary>Organization-owned project-template administration.</summary> */ ProjectTemplates, /** <summary>Native application-connection permissions; this SDK exposes no arbitrary connector runtime.</summary> */ AppConnections, /** <summary>Administrative access across organization projects.</summary> */ OrganizationAdminConsole, /** <summary>Organization secret-sharing settings.</summary> */ SecretShare, /** <summary>Organization KMIP proxy authority.</summary> */ Kmip,
    /** <summary>Machine-identity authentication template administration.</summary> */
    MachineIdentityAuthTemplate, /** <summary>Gateway creation, attachment and access revocation.</summary> */ Gateway, /** <summary>Gateway-pool administration and attachment.</summary> */ GatewayPool, /** <summary>Relay administration and access revocation.</summary> */ Relay, /** <summary>KMIP server administration and access revocation.</summary> */ KmipServer, /** <summary>Allowed email-domain registration and verification.</summary> */ EmailDomains,
    /** <summary>Certificate-manager instance and settings administration.</summary> */
    CertificateManager, /** <summary>Organization honey-token setup authority.</summary> */ HoneyTokens, /** <summary>OAuth client administration.</summary> */ OauthClients, /** <summary>Secrets-management insights, reports and value search.</summary> */ SecretsManagementInsights
}

/// <summary>Closed native organization actions; constructors validate applicability to the selected subject.</summary>
public enum OrganizationRoleAction
{
    /** <summary>Reads metadata for the selected organization subject.</summary> */
    Read, /** <summary>Creates a resource within the selected subject.</summary> */ Create, /** <summary>Changes configuration for an existing subject resource.</summary> */ Edit, /** <summary>Deletes an existing subject resource.</summary> */ Delete, /** <summary>Requests access to a project rather than granting direct access.</summary> */ RequestAccess, /** <summary>Selects direct child-organization access authority.</summary> */ DirectAccess, /** <summary>Links a group to a child organization.</summary> */ LinkGroup, /** <summary>Assigns privileges within the selected member, group or identity subject.</summary> */ GrantPrivileges,
    /** <summary>Bypasses native single sign-on enforcement.</summary> */
    BypassSsoEnforcement, /** <summary>Adds machine identities to groups.</summary> */ AddIdentities, /** <summary>Adds users to groups.</summary> */ AddMembers, /** <summary>Removes users from groups.</summary> */ RemoveMembers, /** <summary>Removes machine identities from groups.</summary> */ RemoveIdentities,
    /** <summary>Changes organization billing rather than merely reading billing details.</summary> */
    ManageBilling, /** <summary>Revokes machine-identity authentication configuration.</summary> */ RevokeAuth, /** <summary>Changes machine-identity authentication configuration.</summary> */ EditAuth, /** <summary>Issues machine-identity tokens.</summary> */ CreateToken, /** <summary>Retrieves machine-identity token data under native authority.</summary> */ GetToken, /** <summary>Deletes machine-identity tokens.</summary> */ DeleteToken, /** <summary>Uses a native application connection.</summary> */ Connect,
    /** <summary>Rotates native connection credentials.</summary> */
    RotateCredentials, /** <summary>Accesses projects through the administrative console.</summary> */ AccessAllProjects, /** <summary>Changes organization-level settings for the selected specialized subject.</summary> */ ManageSettings, /** <summary>Uses the native KMIP proxy.</summary> */ Proxy, /** <summary>Lists machine-identity authentication templates.</summary> */ ListTemplates, /** <summary>Changes machine-identity authentication templates.</summary> */ EditTemplates,
    /** <summary>Creates machine-identity authentication templates.</summary> */
    CreateTemplates, /** <summary>Deletes machine-identity authentication templates.</summary> */ DeleteTemplates, /** <summary>Unlinks identities from authentication templates.</summary> */ UnlinkTemplates, /** <summary>Attaches authentication templates to identities.</summary> */ AttachTemplates, /** <summary>Creates gateway configurations.</summary> */ CreateGateways,
    /** <summary>Lists gateway configurations.</summary> */
    ListGateways, /** <summary>Changes gateway configurations.</summary> */ EditGateways, /** <summary>Deletes gateway configurations.</summary> */ DeleteGateways, /** <summary>Attaches gateways to selected resources.</summary> */ AttachGateways, /** <summary>Revokes gateway access.</summary> */ RevokeGatewayAccess,
    /** <summary>Creates gateway pools.</summary> */
    CreateGatewayPools, /** <summary>Lists gateway pools.</summary> */ ListGatewayPools, /** <summary>Changes gateway pools.</summary> */ EditGatewayPools, /** <summary>Deletes gateway pools.</summary> */ DeleteGatewayPools, /** <summary>Attaches gateway pools to selected resources.</summary> */ AttachGatewayPools,
    /** <summary>Creates relay configurations.</summary> */
    CreateRelays, /** <summary>Lists relay configurations.</summary> */ ListRelays, /** <summary>Changes relay configurations.</summary> */ EditRelays, /** <summary>Deletes relay configurations.</summary> */ DeleteRelays, /** <summary>Revokes relay access.</summary> */ RevokeRelayAccess, /** <summary>Creates KMIP server configurations.</summary> */ CreateKmipServers,
    /** <summary>Lists KMIP server configurations.</summary> */
    ListKmipServers, /** <summary>Changes KMIP server configurations.</summary> */ EditKmipServers, /** <summary>Deletes KMIP server configurations.</summary> */ DeleteKmipServers, /** <summary>Revokes KMIP server access.</summary> */ RevokeKmipServerAccess, /** <summary>Verifies ownership of a registered email domain.</summary> */ VerifyDomain,
    /** <summary>Manages the certificate-manager instance.</summary> */
    ManageInstance, /** <summary>Initializes organization honey-token capability.</summary> */ Setup, /** <summary>Generates a secrets-management insights report.</summary> */ GenerateReport, /** <summary>Deletes a secrets-management insights report.</summary> */ DeleteReport, /** <summary>Searches secret values across the native insights scope.</summary> */ SearchAllSecretValues
}

/// <summary>One organization subject and its validated action selection; immutable owned input.</summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1711:Identifiers should not have incorrect suffix",
    Justification = "This native organization role permission describes provider policy, not Code Access Security.")]
public sealed class OrganizationRolePermission
{
    private readonly string _subject;
    private readonly string[] _actions;
    private readonly bool _scalar;
    private readonly bool? _inverted;
    private readonly RoleCondition[]? _conditions;

    /// <summary>Captures a scalar native organization action with optional inversion and copied conditions.</summary>
    public OrganizationRolePermission(OrganizationRoleSubject subject, OrganizationRoleAction action,
        bool? inverted = null, IReadOnlyList<RoleCondition>? conditions = null)
        : this(subject, [action], inverted, conditions) => _scalar = true;

    /// <summary>Copies validated organization actions; only application connections admit inversion and connection conditions.</summary>
    public static OrganizationRolePermission WithActions(OrganizationRoleSubject subject, IReadOnlyList<OrganizationRoleAction> actions,
        bool? inverted = null, IReadOnlyList<RoleCondition>? conditions = null) =>
        new(subject, actions, inverted, conditions);

    private OrganizationRolePermission(OrganizationRoleSubject subject, IReadOnlyList<OrganizationRoleAction> actions,
        bool? inverted, IReadOnlyList<RoleCondition>? conditions)
    {
        _subject = RolePermissionWire.Name(subject);
        _actions = RolePermissionWire.Actions(actions, OrganizationActions(subject));
        if (inverted is not null && subject != OrganizationRoleSubject.AppConnections)
            throw new ArgumentException("Inversion is not supported for this subject.");
        _inverted = inverted;
        _conditions = RolePermissionWire.Conditions(conditions, subject == OrganizationRoleSubject.AppConnections
            ? [RoleConditionField.ConnectionId] : []);
    }

    private static string OrganizationActions(OrganizationRoleSubject subject) => subject switch
    {
        OrganizationRoleSubject.Workspace => "create",
        OrganizationRoleSubject.Project => "create request-access",
        OrganizationRoleSubject.SubOrganization => "create edit delete direct-access link-group",
        OrganizationRoleSubject.Member => "read create edit delete grant-privileges",
        OrganizationRoleSubject.Sso => "read create edit delete bypass-sso-enforcement",
        OrganizationRoleSubject.Groups => "read create edit delete grant-privileges add-identities add-members remove-members remove-identities",
        OrganizationRoleSubject.Billing => "read manage-billing",
        OrganizationRoleSubject.Identity => "read create edit delete grant-privileges revoke-auth edit-auth create-token get-token delete-token",
        OrganizationRoleSubject.AuditLogs => "read edit",
        OrganizationRoleSubject.AppConnections => "read create edit delete connect rotate-credentials",
        OrganizationRoleSubject.OrganizationAdminConsole => "access-all-projects",
        OrganizationRoleSubject.SecretShare => "manage-settings",
        OrganizationRoleSubject.Kmip => "proxy",
        OrganizationRoleSubject.MachineIdentityAuthTemplate => "list-templates edit-templates create-templates delete-templates unlink-templates attach-templates",
        OrganizationRoleSubject.Gateway => "create-gateways list-gateways edit-gateways delete-gateways attach-gateways revoke-gateway-access",
        OrganizationRoleSubject.GatewayPool => "create-gateway-pools list-gateway-pools edit-gateway-pools delete-gateway-pools attach-gateway-pools",
        OrganizationRoleSubject.Relay => "create-relays list-relays edit-relays delete-relays revoke-relay-access",
        OrganizationRoleSubject.KmipServer => "create-kmip-servers list-kmip-servers edit-kmip-servers delete-kmip-servers revoke-kmip-server-access",
        OrganizationRoleSubject.EmailDomains => "read create verify-domain delete",
        OrganizationRoleSubject.CertificateManager => "read manage-instance manage-settings",
        OrganizationRoleSubject.HoneyTokens => "setup",
        OrganizationRoleSubject.SecretsManagementInsights => "read generate-report delete-report search-all-secret-values",
        OrganizationRoleSubject.Role or OrganizationRoleSubject.Settings or OrganizationRoleSubject.IncidentContact or
        OrganizationRoleSubject.Scim or OrganizationRoleSubject.GithubOrgSync or OrganizationRoleSubject.GithubOrgSyncManual or
        OrganizationRoleSubject.Ldap or OrganizationRoleSubject.SecretScanning or OrganizationRoleSubject.Kms or
        OrganizationRoleSubject.ProjectTemplates or OrganizationRoleSubject.OauthClients => "read create edit delete",
        _ => throw new ArgumentOutOfRangeException(nameof(subject))
    };

    internal void Write(Utf8JsonWriter writer) =>
        RolePermissionWire.Write(writer, _subject, _actions, _scalar, _inverted, _conditions, null, null);
    /// <summary>Returns a marker without permission conditions.</summary>
    public override string ToString() => "[OrganizationRolePermission]";
}

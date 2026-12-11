using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Infisical.Management.Internal.Access;

namespace SecretKit.Infisical.Management;

/// <summary>Finite active subjects; deprecated SSH/MCP compatibility branches are not authorable.</summary>
public enum ProjectRoleSubject
{
    /** <summary>Secret metadata and value permissions, whose read actions are distinct.</summary> */
    Secrets, /** <summary>Secret folder administration.</summary> */ SecretFolders, /** <summary>Secret import configuration.</summary> */ SecretImports, /** <summary>Dynamic-secret root credentials and lease issuance.</summary> */ DynamicSecrets, /** <summary>Project machine-identity administration and delegated privileges.</summary> */ Identity, /** <summary>PKI subscriber configuration and certificate issuance.</summary> */ PkiSubscribers,
    /** <summary>Certificate-template configuration and issuance.</summary> */
    CertificateTemplates, /** <summary>Native secret-rotation configuration and generated credentials.</summary> */ SecretRotation, /** <summary>Native secret-sync configuration and transfer controls.</summary> */ SecretSyncs, /** <summary>PKI synchronization configuration and transfer controls.</summary> */ PkiSyncs, /** <summary>Subscriptions to native secret lifecycle events.</summary> */ SecretEventSubscriptions,
    /** <summary>Certificate profile configuration and ACME binding controls.</summary> */
    CertificateProfiles, /** <summary>Certificate policy configuration.</summary> */ CertificatePolicies, /** <summary>Certificate application registration and listing.</summary> */ CertificateApplication, /** <summary>Certificate-authority administration and intermediate signing.</summary> */ CertificateAuthorities,
    /** <summary>Certificate administration and private-key access.</summary> */
    Certificates, /** <summary>Secret approval policy administration.</summary> */ SecretApproval, /** <summary>Secret rollback request administration.</summary> */ SecretRollback, /** <summary>Project user membership and delegated privilege assignment.</summary> */ Member, /** <summary>Project group membership and role assignment.</summary> */ Groups, /** <summary>Project custom-role administration.</summary> */ Role, /** <summary>Retained native project integration configuration.</summary> */ Integrations, /** <summary>Project webhook configuration.</summary> */ Webhooks,
    /** <summary>Project service-token administration.</summary> */
    ServiceTokens, /** <summary>Project settings administration.</summary> */ Settings, /** <summary>Secret validation-rule configuration.</summary> */ SecretValidationRules, /** <summary>Project environment administration.</summary> */ Environments, /** <summary>Secret tag administration.</summary> */ Tags, /** <summary>Project audit-log inspection and settings.</summary> */ AuditLogs, /** <summary>Project insights and report administration.</summary> */ Insights,
    /** <summary>Project network allowlist administration.</summary> */
    IpAllowlist, /** <summary>PKI alert configuration.</summary> */ PkiAlerts, /** <summary>PKI collection administration.</summary> */ PkiCollections, /** <summary>Certificate inventory-view administration.</summary> */ CertificateInventoryViews, /** <summary>PKI discovery configuration and scans.</summary> */ PkiDiscovery,
    /** <summary>Discovered certificate-installation administration.</summary> */
    PkiCertificateInstallations, /** <summary>Code-signer configuration and signing authority.</summary> */ CodeSigners, /** <summary>Native workspace-level project modification and deletion.</summary> */ Workspace, /** <summary>Project KMS configuration changes.</summary> */ Kms, /** <summary>Customer-managed encryption key administration and cryptographic operations.</summary> */ Cmek, /** <summary>KMIP client configuration and client-certificate generation.</summary> */ Kmip, /** <summary>Secret commit inspection and rollback execution.</summary> */ Commits,
    /** <summary>Secret-scanning data sources, scans and resources.</summary> */
    SecretScanningDataSources, /** <summary>Secret-scanning finding inspection and updates.</summary> */ SecretScanningFindings, /** <summary>Secret-scanning configuration inspection and updates.</summary> */ SecretScanningConfigs, /** <summary>Native application-connection administration; not an SDK connector execution surface.</summary> */ AppConnections,
    /** <summary>Hardware security module connector administration.</summary> */
    HsmConnectors, /** <summary>Honey-token configuration, credential access and reset.</summary> */ HoneyTokens, /** <summary>Proxy service configuration, runtime proxy authority and usage reporting.</summary> */ ProxiedServices, /** <summary>Agent Vault access-bundle administration and membership.</summary> */ AgentVaultAccessBundles, /** <summary>Agent Vault session creation and revocation.</summary> */ AgentVaultSessions,
    /** <summary>Agent Vault proxy administration and token issuance.</summary> */
    AgentVaultProxies, /** <summary>Approval request creation and inspection.</summary> */ ApprovalRequests, /** <summary>Approval-request grant inspection and revocation.</summary> */ ApprovalRequestGrants, /** <summary>Secret approval-request inspection.</summary> */ SecretApprovalRequest, /** <summary>Explicit project-folder grant administration.</summary> */ ProjectFolderGrant
}

/// <summary>Closed native project actions; valid combinations depend on the selected subject.</summary>
public enum ProjectRoleAction
{
    /** <summary>Reads the selected subject under its native semantics.</summary> */
    Read, /** <summary>Creates a resource for the selected subject.</summary> */ Create, /** <summary>Changes an existing subject resource.</summary> */ Edit, /** <summary>Deletes an existing subject resource.</summary> */ Delete, /** <summary>Inspects secret metadata without selecting value-read authority.</summary> */ DescribeSecret, /** <summary>Reads secret values separately from metadata description.</summary> */ ReadValue, /** <summary>Reads dynamic-secret root credential configuration.</summary> */ ReadRootCredential, /** <summary>Creates dynamic-secret root credential configuration.</summary> */ CreateRootCredential,
    /** <summary>Changes dynamic-secret root credential configuration.</summary> */
    EditRootCredential, /** <summary>Deletes dynamic-secret root credential configuration.</summary> */ DeleteRootCredential, /** <summary>Issues a dynamic-secret lease.</summary> */ Lease, /** <summary>Delegates privileges to selected members, groups or identities.</summary> */ GrantPrivileges, /** <summary>Assigns a native project role to a principal.</summary> */ AssignRole,
    /** <summary>Assigns additional project privileges.</summary> */
    AssignAdditionalPrivileges, /** <summary>Assumes delegated native privileges.</summary> */ AssumePrivileges, /** <summary>Revokes machine-identity authentication.</summary> */ RevokeAuth, /** <summary>Changes machine-identity authentication.</summary> */ EditAuth, /** <summary>Issues machine-identity tokens.</summary> */ CreateToken, /** <summary>Retrieves machine-identity token data.</summary> */ GetToken,
    /** <summary>Deletes machine-identity tokens.</summary> */
    DeleteToken, /** <summary>Issues certificates through the selected PKI subject.</summary> */ IssueCert, /** <summary>Lists certificates through the selected PKI subject.</summary> */ ListCerts, /** <summary>Retrieves generated rotation credential material.</summary> */ ReadGeneratedCredentials, /** <summary>Triggers native secret rotation.</summary> */ RotateSecrets, /** <summary>Transfers secrets through a native synchronization configuration.</summary> */ SyncSecrets,
    /** <summary>Imports secrets through a native synchronization configuration.</summary> */
    ImportSecrets, /** <summary>Removes synchronized secrets through native authority.</summary> */ RemoveSecrets, /** <summary>Transfers certificates through PKI synchronization.</summary> */ SyncCertificates, /** <summary>Imports certificates through PKI synchronization.</summary> */ ImportCertificates, /** <summary>Removes synchronized certificates through native authority.</summary> */ RemoveCertificates,
    /** <summary>Configures a command to run after native certificate synchronization.</summary> */
    SetPostSyncCommand, /** <summary>Configures a native target health-check command.</summary> */ SetHealthCheckCommand, /** <summary>Configures a native synchronization target host.</summary> */ SetTargetHost, /** <summary>Subscribes to secret creation events.</summary> */ SubscribeToCreationEvents,
    /** <summary>Subscribes to secret update events.</summary> */
    SubscribeToUpdateEvents, /** <summary>Subscribes to secret deletion events.</summary> */ SubscribeToDeletionEvents, /** <summary>Subscribes to secret-import mutation events.</summary> */ SubscribeToImportMutationEvents,
    /** <summary>Reveals the ACME external-account-binding secret.</summary> */
    RevealAcmeEabSecret, /** <summary>Rotates the ACME external-account-binding secret.</summary> */ RotateAcmeEabSecret, /** <summary>Changes certificate profile application attachments.</summary> */ ManageApplicationAttachments, /** <summary>Lists certificate applications without selecting detail-read authority.</summary> */ List,
    /** <summary>Issues a certificate-authority certificate.</summary> */
    IssueCaCertificate, /** <summary>Signs an intermediate certificate authority.</summary> */ SignIntermediate, /** <summary>Retrieves certificate private-key material.</summary> */ ReadPrivateKey, /** <summary>Imports certificate material under native authority.</summary> */ Import, /** <summary>Generates a report for the selected insights subject.</summary> */ GenerateReport, /** <summary>Deletes a report for the selected insights subject.</summary> */ DeleteReport,
    /** <summary>Starts a PKI discovery scan.</summary> */
    RunScan, /** <summary>Performs a signature operation through the selected native subject.</summary> */ Sign, /** <summary>Encrypts using a customer-managed key.</summary> */ Encrypt, /** <summary>Decrypts using a customer-managed key.</summary> */ Decrypt, /** <summary>Verifies a signature using a customer-managed key.</summary> */ Verify, /** <summary>Generates a message authentication code.</summary> */ GenerateMac, /** <summary>Verifies a message authentication code.</summary> */ VerifyMac, /** <summary>Rotates a customer-managed encryption key.</summary> */ Rotate, /** <summary>Exports customer-managed private-key material.</summary> */ ExportPrivateKey,
    /** <summary>Creates KMIP clients.</summary> */
    CreateClients, /** <summary>Changes KMIP clients.</summary> */ UpdateClients, /** <summary>Deletes KMIP clients.</summary> */ DeleteClients, /** <summary>Reads KMIP client configuration.</summary> */ ReadClients, /** <summary>Generates certificates for KMIP clients.</summary> */ GenerateClientCertificates,
    /** <summary>Executes native rollback for a secret commit.</summary> */
    PerformRollback, /** <summary>Reads secret-scanning data sources.</summary> */ ReadDataSources, /** <summary>Creates secret-scanning data sources.</summary> */ CreateDataSources, /** <summary>Changes secret-scanning data sources.</summary> */ EditDataSources, /** <summary>Deletes secret-scanning data sources.</summary> */ DeleteDataSources,
    /** <summary>Starts secret-scanning data-source scans.</summary> */
    TriggerDataSourceScans, /** <summary>Reads secret-scanning scan metadata.</summary> */ ReadDataSourceScans, /** <summary>Reads resources discovered in secret-scanning data sources.</summary> */ ReadDataSourceResources, /** <summary>Reads secret-scanning findings.</summary> */ ReadFindings,
    /** <summary>Changes secret-scanning finding state.</summary> */
    UpdateFindings, /** <summary>Reads secret-scanning configuration.</summary> */ ReadConfigs, /** <summary>Changes secret-scanning configuration.</summary> */ UpdateConfigs, /** <summary>Reads native application-connection configuration.</summary> */ ReadAppConnections, /** <summary>Creates native application connections.</summary> */ CreateAppConnections,
    /** <summary>Changes native application connections.</summary> */
    EditAppConnections, /** <summary>Deletes native application connections.</summary> */ DeleteAppConnections, /** <summary>Uses native application connections.</summary> */ ConnectAppConnections, /** <summary>Rotates native application-connection credentials.</summary> */ RotateCredentials,
    /** <summary>Reads HSM connector configuration.</summary> */
    ReadHsmConnectors, /** <summary>Creates HSM connectors.</summary> */ CreateHsmConnectors, /** <summary>Changes HSM connectors.</summary> */ EditHsmConnectors, /** <summary>Deletes HSM connectors.</summary> */ DeleteHsmConnectors,
    /** <summary>Tests native HSM connector connectivity.</summary> */
    TestHsmConnectors, /** <summary>Attaches HSM connectors to selected resources.</summary> */ AttachHsmConnectors, /** <summary>Retrieves honey-token credential material.</summary> */ ReadCredentials, /** <summary>Resets a honey token.</summary> */ Reset, /** <summary>Revokes honey tokens, Agent Vault sessions or proxies under their subject-specific semantics.</summary> */ Revoke, /** <summary>Uses the configured native proxy service.</summary> */ Proxy, /** <summary>Reports native proxy-service usage.</summary> */ ReportUsage,
    /** <summary>Changes Agent Vault access-bundle membership.</summary> */
    ManageMembers, /** <summary>Issues an Agent Vault proxy token.</summary> */ IssueToken, /** <summary>Reads a project-folder grant.</summary> */ ReadGrant, /** <summary>Creates a project-folder grant.</summary> */ CreateGrant, /** <summary>Revokes a project-folder grant.</summary> */ RevokeGrant
}

/// <summary>Immutable native project permission input; construction validates dialect, not effective provider authorization.</summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1711:Identifiers should not have incorrect suffix",
    Justification = "This native project role permission describes provider policy, not Code Access Security.")]
public sealed class ProjectRolePermission
{
    private readonly string _subject;
    private readonly string[] _actions;
    private readonly bool _scalar;
    private readonly bool? _inverted;
    private readonly RoleCondition[]? _conditions;
    private readonly RoleSecretTags? _tags;
    private readonly RoleMetadataMatch? _metadata;

    /// <summary>Captures a scalar action preserving its native shape and validating subject-specific constraints.</summary>
    public ProjectRolePermission(ProjectRoleSubject subject, ProjectRoleAction action,
        bool? inverted = null, IReadOnlyList<RoleCondition>? conditions = null, RoleSecretTags? secretTags = null,
        RoleMetadataMatch? metadata = null)
        : this(subject, [action], inverted, conditions, secretTags, metadata) => _scalar = true;

    /// <summary>Copies nonempty action selections and conditions; tags and metadata are admitted only for their native subjects.</summary>
    public static ProjectRolePermission WithActions(ProjectRoleSubject subject, IReadOnlyList<ProjectRoleAction> actions,
        bool? inverted = null, IReadOnlyList<RoleCondition>? conditions = null, RoleSecretTags? secretTags = null,
        RoleMetadataMatch? metadata = null) =>
        new(subject, actions, inverted, conditions, secretTags, metadata);

    private ProjectRolePermission(ProjectRoleSubject subject, IReadOnlyList<ProjectRoleAction> actions,
        bool? inverted, IReadOnlyList<RoleCondition>? conditions, RoleSecretTags? secretTags,
        RoleMetadataMatch? metadata)
    {
        _subject = RolePermissionWire.Name(subject);
        _actions = RolePermissionWire.Actions(actions, ProjectActions(subject));
        RoleConditionField[] fields = Fields(subject);
        if (inverted is not null && fields.Length == 0 && subject is not
            (ProjectRoleSubject.AgentVaultAccessBundles or ProjectRoleSubject.AgentVaultSessions or ProjectRoleSubject.AgentVaultProxies))
            throw new ArgumentException("Inversion is not supported for this subject.");
        _inverted = inverted;
        _conditions = RolePermissionWire.Conditions(conditions, fields, subject);
        if (secretTags is not null && subject != ProjectRoleSubject.Secrets)
            throw new ArgumentException("Tag conditions are not supported for this subject.");
        _tags = secretTags;
        if (metadata is not null && (subject is not (ProjectRoleSubject.DynamicSecrets or ProjectRoleSubject.Certificates) ||
            subject == ProjectRoleSubject.Certificates && metadata.HasNotEqual))
            throw new ArgumentException("Metadata comparisons are not supported for this subject.");
        _metadata = metadata;
    }

    private static RoleConditionField[] Fields(ProjectRoleSubject subject) => subject switch
    {
        ProjectRoleSubject.Secrets => [RoleConditionField.Environment, RoleConditionField.SecretPath, RoleConditionField.SecretName, RoleConditionField.EventType],
        ProjectRoleSubject.SecretFolders or ProjectRoleSubject.SecretImports or ProjectRoleSubject.DynamicSecrets or
        ProjectRoleSubject.Commits or ProjectRoleSubject.HoneyTokens or ProjectRoleSubject.ProxiedServices or
        ProjectRoleSubject.ProjectFolderGrant => [RoleConditionField.Environment, RoleConditionField.SecretPath],
        ProjectRoleSubject.SecretRotation or ProjectRoleSubject.SecretSyncs or ProjectRoleSubject.SecretEventSubscriptions =>
            [RoleConditionField.Environment, RoleConditionField.SecretPath, RoleConditionField.ConnectionId],
        ProjectRoleSubject.Identity => [RoleConditionField.IdentityId, RoleConditionField.AssignableRole, RoleConditionField.AssignableSubject, RoleConditionField.AssignableAction],
        ProjectRoleSubject.Member => [RoleConditionField.UserEmail, RoleConditionField.AssignableRole, RoleConditionField.AssignableSubject, RoleConditionField.AssignableAction],
        ProjectRoleSubject.Groups => [RoleConditionField.GroupName, RoleConditionField.AssignableRole],
        ProjectRoleSubject.PkiSubscribers or ProjectRoleSubject.CertificateTemplates or
        ProjectRoleSubject.CertificatePolicies or ProjectRoleSubject.CertificateAuthorities => [RoleConditionField.Name],
        ProjectRoleSubject.PkiSyncs => [RoleConditionField.Name, RoleConditionField.SubscriberName],
        ProjectRoleSubject.CertificateProfiles => [RoleConditionField.Slug],
        ProjectRoleSubject.Certificates => [RoleConditionField.CommonName, RoleConditionField.AltNames, RoleConditionField.SerialNumber, RoleConditionField.FriendlyName, RoleConditionField.Status],
        ProjectRoleSubject.AppConnections => [RoleConditionField.ConnectionId],
        _ => []
    };

    private static string ProjectActions(ProjectRoleSubject subject) => subject switch
    {
        ProjectRoleSubject.Secrets => "read describeSecret readValue create edit delete",
        ProjectRoleSubject.DynamicSecrets => "read-root-credential create-root-credential edit-root-credential delete-root-credential lease",
        ProjectRoleSubject.Identity => "read create edit delete grant-privileges assign-role assign-additional-privileges assume-privileges revoke-auth edit-auth create-token get-token delete-token",
        ProjectRoleSubject.PkiSubscribers or ProjectRoleSubject.CertificateTemplates => "read create edit delete issue-cert list-certs",
        ProjectRoleSubject.SecretRotation => "read read-generated-credentials create edit delete rotate-secrets",
        ProjectRoleSubject.SecretSyncs => "read create edit delete sync-secrets import-secrets remove-secrets",
        ProjectRoleSubject.PkiSyncs => "read create edit delete sync-certificates import-certificates remove-certificates set-post-sync-command set-health-check-command set-target-host",
        ProjectRoleSubject.SecretEventSubscriptions => "subscribe-to-creation-events subscribe-to-update-events subscribe-to-deletion-events subscribe-to-import-mutation-events",
        ProjectRoleSubject.CertificateProfiles => "read create edit delete issue-cert reveal-acme-eab-secret rotate-acme-eab-secret manage-application-attachments",
        ProjectRoleSubject.CertificateApplication => "read list create",
        ProjectRoleSubject.CertificateAuthorities => "read create edit delete issue-ca-certificate sign-intermediate",
        ProjectRoleSubject.Certificates => "read create edit delete read-private-key import",
        ProjectRoleSubject.SecretRollback or ProjectRoleSubject.ApprovalRequests => "read create",
        ProjectRoleSubject.Member => "read create edit delete grant-privileges assign-role assign-additional-privileges assume-privileges",
        ProjectRoleSubject.Groups => "read create edit delete grant-privileges assign-role",
        ProjectRoleSubject.AuditLogs => "read edit",
        ProjectRoleSubject.Insights => "read generate-report delete-report",
        ProjectRoleSubject.PkiDiscovery => "read create edit delete run-scan",
        ProjectRoleSubject.PkiCertificateInstallations => "read edit delete",
        ProjectRoleSubject.CodeSigners => "read create edit delete sign",
        ProjectRoleSubject.Workspace => "edit delete",
        ProjectRoleSubject.Kms => "edit",
        ProjectRoleSubject.Cmek => "read create edit delete encrypt decrypt sign verify generate-mac verify-mac rotate export-private-key",
        ProjectRoleSubject.Kmip => "create-clients update-clients delete-clients read-clients generate-client-certificates",
        ProjectRoleSubject.Commits => "read perform-rollback",
        ProjectRoleSubject.SecretScanningDataSources => "read-data-sources create-data-sources edit-data-sources delete-data-sources trigger-data-source-scans read-data-source-scans read-data-source-resources",
        ProjectRoleSubject.SecretScanningFindings => "read-findings update-findings",
        ProjectRoleSubject.SecretScanningConfigs => "read-configs update-configs",
        ProjectRoleSubject.AppConnections => "read-app-connections create-app-connections edit-app-connections delete-app-connections connect-app-connections rotate-credentials",
        ProjectRoleSubject.HsmConnectors => "read-hsm-connectors create-hsm-connectors edit-hsm-connectors delete-hsm-connectors test-hsm-connectors attach-hsm-connectors",
        ProjectRoleSubject.HoneyTokens => "read read-credentials create edit reset revoke",
        ProjectRoleSubject.ProxiedServices => "read create edit delete proxy report-usage",
        ProjectRoleSubject.AgentVaultAccessBundles => "read create edit delete manage-members",
        ProjectRoleSubject.AgentVaultSessions => "read create revoke",
        ProjectRoleSubject.AgentVaultProxies => "read create edit delete issue-token revoke",
        ProjectRoleSubject.ApprovalRequestGrants => "read revoke",
        ProjectRoleSubject.SecretApprovalRequest => "read",
        ProjectRoleSubject.ProjectFolderGrant => "read-grant create-grant revoke-grant",
        ProjectRoleSubject.SecretFolders or ProjectRoleSubject.SecretImports or ProjectRoleSubject.CertificatePolicies or
        ProjectRoleSubject.SecretApproval or ProjectRoleSubject.Role or ProjectRoleSubject.Integrations or
        ProjectRoleSubject.Webhooks or ProjectRoleSubject.ServiceTokens or ProjectRoleSubject.Settings or
        ProjectRoleSubject.SecretValidationRules or ProjectRoleSubject.Environments or ProjectRoleSubject.Tags or
        ProjectRoleSubject.IpAllowlist or ProjectRoleSubject.PkiAlerts or ProjectRoleSubject.PkiCollections or
        ProjectRoleSubject.CertificateInventoryViews => "read create edit delete",
        _ => throw new ArgumentOutOfRangeException(nameof(subject))
    };

    internal void Write(Utf8JsonWriter writer) =>
        RolePermissionWire.Write(writer, _subject, _actions, _scalar, _inverted, _conditions, _tags, _metadata);
    /// <summary>Returns a marker without project permission conditions.</summary>
    public override string ToString() => "[ProjectRolePermission]";
}

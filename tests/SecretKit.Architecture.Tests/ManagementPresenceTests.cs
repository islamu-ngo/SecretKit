using System.Reflection;
using SecretKit.Core;
using SecretKit.Infisical.Management;

namespace SecretKit.Architecture.Tests;

public sealed class ManagementPresenceTests
{
    [Test]
    public async Task ReviewedReadbackFieldsExposeOnlyTheirPreservingRepresentation()
    {
        // These pairs project the same wire member in each owner, not two similarly named facts.
        (Type Owner, Type Wrapper, string[] Properties)[] contracts =
        [
            (typeof(MembershipRoleMetadata), typeof(ProjectField<string>),
                ["CustomRoleId", "StartsAt", "EndsAt", "Mode", "Range"]),
            (typeof(IdentitySearchRole), typeof(ProjectField<string>),
                ["CustomRoleId", "CustomRoleName", "CustomRoleSlug", "Mode", "Range", "StartsAt", "EndsAt"]),
            (typeof(OrganizationIdentityMembershipSummary), typeof(IdentityField<string>),
                ["RoleId", "LastLoginAuthMethod", "LastLoginTime"]),
            (typeof(ProjectMembershipRole), typeof(ProjectField<string>),
                ["CustomRoleId", "CustomRoleName", "CustomRoleSlug", "Mode", "Range", "StartsAt", "EndsAt",
                    "CreatedAt", "UpdatedAt"]),
            (typeof(ProjectSummary), typeof(ProjectField<string>), ["Description"]),
            (typeof(ProjectEnvironment), typeof(ProjectField<string>), ["SoftDeletedAt", "DeleteAfter"]),
            (typeof(ProjectTag), typeof(ProjectField<string>), ["Color"]),
            (typeof(IdentitySummary), typeof(IdentityField<string>), ["ProjectId"]),
        ];

        List<string> failures = [];
        foreach (var (owner, wrapper, names) in contracts)
        {
            var properties = PublicReadbackProperties(owner);
            foreach (string name in names)
            {
                string alias = name + "Field";
                if (properties.ContainsKey(alias))
                    failures.Add($"{owner.Name}.{alias} is still exported alongside the canonical {name}");
                RequireWrapper(failures, owner, properties, name, wrapper);
            }
        }

        await Assert.That(string.Join(Environment.NewLine, failures)).IsEqualTo("");
    }

    [Test]
    public async Task SplitReadbackValuesAndPresenceFlagsCoalesceIntoOneWrapper()
    {
        // Each Has flag qualifies the projection of the paired value, including endpoint-gated
        // credential projections. This is not a naming rule for other Has properties.
        (Type Owner, Type Wrapper, string[] Properties)[] contracts =
        [
            (typeof(GatewaySummary), typeof(ProjectField<string>),
                ["DirectAddress", "DirectHeartbeat", "Heartbeat", "IdentityId", "RelayId"]),
            (typeof(GatewaySummary), typeof(ProjectField<double>), ["HeartbeatTTL"]),
            (typeof(IdentityTemplateConfigurationSummary), typeof(ProjectField<string>),
                ["KubernetesHost", "GatewayId", "GatewayPoolId"]),
            (typeof(ProxiedServiceCredentialSummary), typeof(ProjectField<string>),
                ["DynamicSecretField", "DynamicSecretName", "HeaderName", "HeaderPrefix", "HeaderPurpose",
                    "PlaceholderKey", "SecretKey"]),
            (typeof(ProxiedServiceCredentialSummary), typeof(ProjectField<bool>), ["CallerCanLease"]),
            (typeof(ProxiedServiceCredentialSummary), typeof(ProjectField<SecretMaterial>), ["PlaceholderValue"]),
            (typeof(ProxiedServiceCredentialSummary), typeof(ProjectField<IReadOnlyList<string>>),
                ["SubstitutionSurfaces"]),
            (typeof(ProxiedServiceSummary), typeof(ProjectField<bool>), ["IsEnabled"]),
            (typeof(ProxiedServiceSummary), typeof(ProjectField<string>), ["LastUsedAt"]),
            (typeof(ProxiedServiceSummary), typeof(ProjectField<IReadOnlyList<ProxiedServiceCredentialSummary>>),
                ["Credentials"]),
            (typeof(SqlSecretRotationSummary), typeof(ProjectField<string>),
                ["Description", "LastRotationJobId", "LastRotationMessage", "NextRotationAt"]),
        ];

        List<string> failures = [];
        foreach (var (owner, wrapper, names) in contracts)
        {
            var properties = PublicReadbackProperties(owner);
            foreach (string name in names)
            {
                RequireNoAlias(failures, owner, properties, alias: "Has" + name, canonical: name);
                RequireWrapper(failures, owner, properties, name, wrapper);
            }
        }

        await Assert.That(string.Join(Environment.NewLine, failures)).IsEqualTo("");
    }

    [Test]
    public async Task ReviewedPresenceFlagsDoNotDuplicateTheirReadbackWrappers()
    {
        // IncludesRoles is Roles.IsPresent. On permission rows these two flags read only
        // Conditions.IsPresent and Conditions.IsPresent && !Conditions.IsNull, respectively.
        (Type Owner, string Property, Type Wrapper, string[] Aliases)[] contracts =
        [
            (typeof(MembershipSummary), "Roles", typeof(ProjectField<IReadOnlyList<ProjectMembershipRole>>),
                ["IncludesRoles"]),
            (typeof(RolePermissionSummary), "Conditions", typeof(ProjectField<PermissionConditionSnapshot>),
                ["HasConditions", "IncludesConditionValues"]),
            (typeof(ProjectTemplatePermissionSummary), "Conditions", typeof(ProjectField<PermissionConditionSnapshot>),
                ["HasConditions", "IncludesConditionValues"]),
            // These flags observe the projected list, not its contents or effective permissions.
            (typeof(RoleSummary), "Permissions", typeof(IReadOnlyList<RolePermissionSummary>), ["IncludesPermissions"]),
            (typeof(IdentityPrivilegeSummary), "Permissions", typeof(IReadOnlyList<RolePermissionSummary>),
                ["IncludesPermissions"]),
        ];

        List<string> failures = [];
        foreach (var (owner, name, wrapper, aliases) in contracts)
        {
            var properties = PublicReadbackProperties(owner);
            RequireWrapper(failures, owner, properties, name, wrapper);
            foreach (string alias in aliases)
                RequireNoAlias(failures, owner, properties, alias, canonical: name);
        }

        // The template-wide aggregate summarizes multiple nested rows, not one wire node.
        Type template = typeof(ProjectTemplateSummary);
        RequireWrapper(failures, template, PublicReadbackProperties(template),
            nameof(ProjectTemplateSummary.IncludesPermissionConditionValues), typeof(bool));

        await Assert.That(string.Join(Environment.NewLine, failures)).IsEqualTo("");
    }

    [Test]
    public async Task EmbeddedRolesExposePermissionNodePresenceWithoutPermissionValues()
    {
        List<string> failures = [];
        foreach (Type owner in new[] { typeof(IdentityCustomRoleMetadata), typeof(ProjectRoleMetadata) })
        {
            var properties = PublicReadbackProperties(owner);
            const string name = "PermissionsPresence";
            RequireNoAlias(failures, owner, properties, alias: "HasPermissions", canonical: name);
            RequireNoAlias(failures, owner, properties, alias: "PermissionsIsNull", canonical: name);
            if (properties.ContainsKey("Permissions"))
                failures.Add($"{owner.Name}.Permissions unexpectedly exports permission values");

            Type? state = properties.GetValueOrDefault(name)?.PropertyType;
            if (state is not { IsEnum: true, FullName: "SecretKit.Infisical.Management.PermissionMetadataPresence" } ||
                !state.GetEnumNames().Order(StringComparer.Ordinal).SequenceEqual(["Absent", "Null", "Present"]))
                failures.Add($"{owner.Name}.{name} must be PermissionMetadataPresence with exactly Absent, Null, and Present states");
        }

        await Assert.That(string.Join(Environment.NewLine, failures)).IsEqualTo("");
    }

    private static Dictionary<string, PropertyInfo> PublicReadbackProperties(Type owner) =>
        owner.GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Where(property => property.GetMethod is { IsPublic: true })
            .ToDictionary(property => property.Name, StringComparer.Ordinal);

    private static void RequireWrapper(List<string> failures, Type owner, Dictionary<string, PropertyInfo> properties,
        string name, Type expected)
    {
        Type? actual = properties.GetValueOrDefault(name)?.PropertyType;
        if (actual != expected)
            failures.Add($"{owner.Name}.{name}: expected {expected}, found {actual?.ToString() ?? "(missing)"}");
    }

    private static void RequireNoAlias(List<string> failures, Type owner, Dictionary<string, PropertyInfo> properties,
        string alias, string canonical)
    {
        if (properties.ContainsKey(alias))
            failures.Add($"{owner.Name}.{alias} is still exported alongside the canonical {canonical}");
    }
}

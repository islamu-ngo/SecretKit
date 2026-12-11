using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native audit event categories; writable settings admit only authentication and authorization.</summary>
public enum AuditEventClass { /** <summary>Administrative configuration events.</summary> */ Management, /** <summary>Identity authentication events.</summary> */ Authentication, /** <summary>Authorization decision events.</summary> */ Authorization, /** <summary>Secret or other protected data access events.</summary> */ DataAccess }

/// <summary>One explicit native audit-class switch, not evidence that events were captured.</summary>
public sealed class AuditClassSetting
{
    /// <summary>Captures a known audit category and its explicit enabled state.</summary>
    public AuditClassSetting(AuditEventClass eventClass, bool isEnabled)
    {
        if (!Enum.IsDefined(eventClass)) throw new ArgumentException("Invalid audit class.");
        EventClass = eventClass;
        IsEnabled = isEnabled;
    }
    /// <summary>Gets the selected native audit category.</summary>
    public AuditEventClass EventClass { get; }
    /// <summary>Gets the explicit enabled state, not provider logging proof.</summary>
    public bool IsEnabled { get; }
    /// <summary>Returns a marker without additional policy details.</summary>
    public override string ToString() => "[AuditClassSetting]";
}

/// <summary>Returned audit settings, not permission or event-delivery evidence.</summary>
public sealed class AuditSettings
{
    internal AuditSettings(GetOrganizationAuditLogSettingsResultAuditLogSettings value)
    {
        if (value.EventClasses.Length > 4 || value.EventClasses.Any(item => item is null))
            throw new ManagementContractException(SecretErrorCode.Unknown);
        AuditClassSetting[] items = value.EventClasses.Select(item => new AuditClassSetting(
            GovernanceOperations.ParseClass(item.EventClass), item.IsEnabled)).ToArray();
        if (items.Select(item => item.EventClass).Distinct().Count() != items.Length)
        {
            throw new ManagementContractException(SecretErrorCode.Unknown);
        }
        Classes = Array.AsReadOnly(items);
        UsesNewPrivilegeSystem = value.ShouldUseNewPrivilegeSystem;
    }
    /// <summary>Gets bounded returned class settings; absent categories are not inferred.</summary>
    [JsonIgnore] public IReadOnlyList<AuditClassSetting> Classes { get; }
    /// <summary>Gets the provider-reported privilege-system flag.</summary>
    public bool UsesNewPrivilegeSystem { get; }
    /// <summary>Returns a marker without class settings.</summary>
    public override string ToString() => "[AuditSettings]";
}

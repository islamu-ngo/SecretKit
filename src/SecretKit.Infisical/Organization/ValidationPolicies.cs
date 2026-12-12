using System.Collections.ObjectModel;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Internal;
using SecretKit.Infisical.Internal.Organization;

namespace SecretKit.Infisical;

/// <summary>Native rule family; each family admits its own constraints and providers.</summary>
public enum InfisicalValidationKind { /** <summary>Static key/value rules.</summary> */ StaticSecrets, /** <summary>Dynamic password rules.</summary> */ DynamicSecrets, /** <summary>Rotation password rules.</summary> */ SecretRotations }
/// <summary>Closed provider selectors for supported validation-rule families.</summary>
public enum InfisicalValidationProvider
{
    /** <summary>Dynamic SQL database passwords.</summary> */
    SqlDatabase, /** <summary>Dynamic Milvus passwords.</summary> */ Milvus, /** <summary>PostgreSQL rotation credentials.</summary> */ PostgresCredentials, /** <summary>MySQL rotation credentials.</summary> */ MysqlCredentials, /** <summary>SQL Server rotation credentials.</summary> */ MssqlCredentials,
    /** <summary>Oracle rotation credentials.</summary> */
    OracleCredentials, /** <summary>Unix/Linux account rotation.</summary> */ UnixLinuxLocalAccount, /** <summary>LDAP password rotation.</summary> */ LdapPassword
}

/// <summary>Protected project/rule coordinates with explicit validation family and optional scope.</summary>
public sealed class InfisicalValidationAddress : InfisicalNativeAddress
{
    /// <summary>Selects a rule family and optional rule UUID/environment/path, without granting mutation authority.</summary>
    public InfisicalValidationAddress(string projectId, InfisicalValidationKind kind,
        string? ruleId = null, string? environment = null, string? secretPath = null)
        : base(projectId, environment, secretPath)
    {
        NativeText(projectId, 36);
        if (!Enum.IsDefined(kind) || (ruleId is not null && !Guid.TryParse(ruleId, out _)))
        {
            throw new ArgumentException("Invalid validation rule selector.");
        }
        if (environment is not null) { NativeText(environment, 64); }
        Kind = kind;
        RuleId = ruleId;
    }
    /// <summary>The explicitly selected native validation family.</summary>
    public InfisicalValidationKind Kind { get; }
    /// <summary>The native rule UUID, or null for creation/listing.</summary>
    [JsonIgnore]
    public string? RuleId { get; }
}

/// <summary>Wire constraints only. SecretKit does not execute provider regexes or enforce server policy locally.</summary>
public sealed class InfisicalTextConstraints
{
    /// <summary>Validates bounded constraint inputs; family-specific admission occurs at the operation boundary.</summary>
    public InfisicalTextConstraints(int? minimumLength = null, int? maximumLength = null,
        string? regexPattern = null, string? requiredPrefix = null, string? requiredSuffix = null,
        int? uniqueAcrossLastVersions = null, bool? uniqueWithinScope = null)
    {
        if (minimumLength is < 1 or > 65536 || maximumLength is < 1 or > 65536 ||
            (minimumLength is not null && maximumLength is not null && minimumLength > maximumLength) ||
            uniqueAcrossLastVersions is < 1 or > 25)
        {
            throw new ArgumentException("Invalid validation bounds.");
        }
        if (regexPattern is { Length: < 1 or > 4096 } ||
            requiredPrefix is { Length: < 1 or > 1024 } || requiredSuffix is { Length: < 1 or > 1024 })
        {
            throw new ArgumentException("Invalid constraint text length.");
        }
        MinimumLength = minimumLength;
        MaximumLength = maximumLength;
        RegexPattern = regexPattern;
        RequiredPrefix = requiredPrefix;
        RequiredSuffix = requiredSuffix;
        UniqueAcrossLastVersions = uniqueAcrossLastVersions;
        UniqueWithinScope = uniqueWithinScope;
    }
    /// <summary>Optional minimum native text length.</summary>
    [JsonIgnore]
    public int? MinimumLength { get; }
    /// <summary>Optional maximum native text length.</summary>
    [JsonIgnore]
    public int? MaximumLength { get; }
    /// <summary>Protected provider regex text; never executed locally.</summary>
    [JsonIgnore]
    public string? RegexPattern { get; }
    /// <summary>Optional protected required prefix.</summary>
    [JsonIgnore]
    public string? RequiredPrefix { get; }
    /// <summary>Optional protected required suffix.</summary>
    [JsonIgnore]
    public string? RequiredSuffix { get; }
    /// <summary>Optional static-value uniqueness window of 1..25 versions.</summary>
    [JsonIgnore]
    public int? UniqueAcrossLastVersions { get; }
    /// <summary>Optional static-value uniqueness within native scope.</summary>
    [JsonIgnore]
    public bool? UniqueWithinScope { get; }
    internal bool ValidFor(InfisicalValidationKind kind, bool value) =>
        (value || (UniqueAcrossLastVersions is null && UniqueWithinScope is null)) &&
        (kind == InfisicalValidationKind.StaticSecrets ||
            (MinimumLength is not > 2048 && MaximumLength is not > 2048 &&
                UniqueAcrossLastVersions is null && UniqueWithinScope is null));

    internal void WriteTo(Utf8JsonWriter writer)
    {
        writer.WriteStartObject();
        if (MinimumLength is { } minLength) writer.WriteNumber("minLength", minLength);
        if (MaximumLength is { } maxLength) writer.WriteNumber("maxLength", maxLength);
        InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "regexPattern", value: RegexPattern);
        InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "requiredPrefix", value: RequiredPrefix);
        InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "requiredSuffix", value: RequiredSuffix);
        if (UniqueAcrossLastVersions is { } uniqueVersions) writer.WriteNumber("uniqueAcrossLastVersions", uniqueVersions);
        if (UniqueWithinScope is { } uniqueScope) writer.WriteBoolean("uniqueWithinScope", uniqueScope);
        writer.WriteEndObject();
    }
    /// <summary>Returns a fixed label without protected constraint text.</summary>
    public override string ToString() => "[InfisicalTextConstraints]";
}

/// <summary>Fields to explicitly clear on a validation rule, subject to family and scope checks.</summary>
[Flags]
public enum InfisicalValidationClearFields
{
    /// <summary>Omit unchanged fields.</summary>
    None = 0,
    /// <summary>Remove the rule description.</summary>
    Description = 1,
    /// <summary>Remove the environment restriction, subject to authority for the resulting scope.</summary>
    Environment = 2,
    /// <summary>Remove static key constraints.</summary>
    KeyConstraints = 4,
    /// <summary>Remove static value constraints.</summary>
    ValueConstraints = 8
}

/// <summary>Absent fields stay unchanged. Explicit clears send null only where the contract accepts it.</summary>
public sealed class InfisicalValidationInput
{
    private const InfisicalValidationClearFields Supported = InfisicalValidationClearFields.Description |
        InfisicalValidationClearFields.Environment | InfisicalValidationClearFields.KeyConstraints |
        InfisicalValidationClearFields.ValueConstraints;

    /// <summary>Freezes explicitly selected rule changes, rejecting contradictory clear/value pairs.</summary>
    public InfisicalValidationInput(string? name = null, string? description = null, bool? isActive = null,
        InfisicalTextConstraints? keyConstraints = null, InfisicalTextConstraints? valueConstraints = null,
        InfisicalTextConstraints? passwordConstraints = null, IReadOnlyList<InfisicalValidationProvider>? providers = null,
        string? environment = null, string? secretPath = null, InfisicalValidationClearFields clear = InfisicalValidationClearFields.None)
    {
        if (name is not null) { InfisicalNativeAddress.NativeText(name, 64); }
        if (environment is not null) { InfisicalNativeAddress.NativeText(environment, 64); }
        if (secretPath is not null) { InfisicalNativeAddress.NativeFolder(secretPath); }
        if (description?.Length > 500 || (clear & ~Supported) != 0)
        {
            throw new ArgumentException("Invalid validation input.");
        }
        Name = name;
        Description = description;
        IsActive = isActive;
        KeyConstraints = keyConstraints;
        ValueConstraints = valueConstraints;
        PasswordConstraints = passwordConstraints;
        Environment = environment;
        SecretPath = secretPath;
        Clear = clear;
        ValidateClears();
        Providers = providers is null ? null : FreezeProviders(providers);
    }

    private void ValidateClears()
    {
        if ((Description is not null && Clears(InfisicalValidationClearFields.Description)) ||
            (Environment is not null && Clears(InfisicalValidationClearFields.Environment)) ||
            (KeyConstraints is not null && Clears(InfisicalValidationClearFields.KeyConstraints)) ||
            (ValueConstraints is not null && Clears(InfisicalValidationClearFields.ValueConstraints)))
            throw new ArgumentException("Cannot both set and clear a validation field.");
    }

    private static ReadOnlyCollection<InfisicalValidationProvider> FreezeProviders(IReadOnlyList<InfisicalValidationProvider> providers)
    {
        int count = providers.Count;
        if (count is < 1 or > 8) throw new ArgumentException("Invalid validation provider count.");
        var owned = providers.Take(count + 1).ToArray();
        if (owned.Length != count || owned.Any(provider => !Enum.IsDefined(provider)))
            throw new ArgumentException("Invalid validation provider selection.");
        return Array.AsReadOnly(owned);
    }

    private bool Clears(InfisicalValidationClearFields fields) => (Clear & fields) != 0;

    /// <summary>Optional protected rule name.</summary>
    [JsonIgnore]
    public string? Name { get; }
    /// <summary>Optional protected description; null alone means omitted.</summary>
    [JsonIgnore]
    public string? Description { get; }
    /// <summary>Optional native activation selection.</summary>
    public bool? IsActive { get; }
    /// <summary>Optional static-key constraints.</summary>
    [JsonIgnore]
    public InfisicalTextConstraints? KeyConstraints { get; }
    /// <summary>Optional static-value constraints.</summary>
    [JsonIgnore]
    public InfisicalTextConstraints? ValueConstraints { get; }
    /// <summary>Optional dynamic/rotation password constraints.</summary>
    [JsonIgnore]
    public InfisicalTextConstraints? PasswordConstraints { get; }
    /// <summary>Frozen native provider selection for dynamic/rotation rules.</summary>
    [JsonIgnore]
    public IReadOnlyList<InfisicalValidationProvider>? Providers { get; }
    /// <summary>Optional new environment; any scope change must match explicit authority.</summary>
    [JsonIgnore]
    public string? Environment { get; }
    /// <summary>Optional new absolute secret path.</summary>
    [JsonIgnore]
    public string? SecretPath { get; }
    /// <summary>Fields explicitly selected for clearing.</summary>
    [JsonIgnore]
    public InfisicalValidationClearFields Clear { get; }

    internal bool CanApply(InfisicalValidationAddress address, bool update)
    {
        if (update != (address.RuleId is not null)) return false;
        if (!update && (Name is null || address.Folder is null ||
            Clears(InfisicalValidationClearFields.Environment | InfisicalValidationClearFields.KeyConstraints |
                InfisicalValidationClearFields.ValueConstraints))) return false;
        return address.Kind == InfisicalValidationKind.StaticSecrets
            ? ValidStaticConstraints()
            : ValidPasswordConstraints(address.Kind, update);
    }

    private bool ValidStaticConstraints() =>
        PasswordConstraints is null && Providers is null &&
        KeyConstraints?.ValidFor(InfisicalValidationKind.StaticSecrets, value: false) != false &&
        ValueConstraints?.ValidFor(InfisicalValidationKind.StaticSecrets, value: true) != false;

    private bool ValidPasswordConstraints(InfisicalValidationKind kind, bool update)
    {
        if (KeyConstraints is not null || ValueConstraints is not null ||
            Clears(InfisicalValidationClearFields.KeyConstraints | InfisicalValidationClearFields.ValueConstraints)) return false;
        if (!update && (PasswordConstraints is null || Providers is null)) return false;
        return PasswordConstraints?.ValidFor(kind, value: false) != false &&
            Providers?.All(provider => ValidationProjection.ValidationProviderValid(kind, provider)) != false;
    }

    internal InfisicalValidationAddress ResultingScope(InfisicalValidationAddress address) =>
        new(address.ProjectId, address.Kind,
            environment: Clears(InfisicalValidationClearFields.Environment) ? null : Environment ?? address.Environment,
            secretPath: SecretPath ?? address.Folder);

    internal void WriteTo(Utf8JsonWriter writer, InfisicalValidationAddress address, bool update)
    {
        writer.WriteStartObject();
        WriteScope(writer, address, update);
        InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "name", value: Name);
        if (Description is not null || Clears(InfisicalValidationClearFields.Description))
            writer.WriteString(propertyName: "description", value: Description);
        if (IsActive is { } isActive) writer.WriteBoolean("isActive", isActive);
        WriteConstraintsProperty(writer, "keyConstraints", KeyConstraints, Clears(InfisicalValidationClearFields.KeyConstraints));
        WriteConstraintsProperty(writer, "valueConstraints", ValueConstraints, Clears(InfisicalValidationClearFields.ValueConstraints));
        WriteConstraintsProperty(writer, "passwordConstraints", PasswordConstraints, clear: false);
        if (Providers is not null)
        {
            writer.WriteStartArray("providers");
            foreach (InfisicalValidationProvider provider in Providers)
                writer.WriteStringValue(ValidationProjection.ValidationProviderWire(provider));
            writer.WriteEndArray();
        }
        writer.WriteEndObject();
    }

    private void WriteScope(Utf8JsonWriter writer, InfisicalValidationAddress address, bool update)
    {
        if (!update) writer.WriteString(propertyName: "projectId", value: address.ProjectId);
        InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "secretPath", value: SecretPath ?? (update ? null : address.Folder));
        if (Clears(InfisicalValidationClearFields.Environment)) writer.WriteNull("environment");
        else InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "environment", value: Environment ?? (update ? null : address.Environment));
    }

    private static void WriteConstraintsProperty(Utf8JsonWriter writer, string propertyName,
        InfisicalTextConstraints? constraints, bool clear)
    {
        if (constraints is not null)
        {
            writer.WritePropertyName(propertyName);
            constraints.WriteTo(writer);
        }
        else if (clear)
        {
            writer.WriteNull(propertyName);
        }
    }

    /// <summary>Returns a fixed label without rule fields.</summary>
    public override string ToString() => "[InfisicalValidationInput]";
}

/// <summary>Validated native validation-rule projection; does not enforce policy locally or prove remote effects elsewhere.</summary>
public sealed class InfisicalValidationRule
{
    internal InfisicalValidationRule(string id, string project, InfisicalValidationKind kind,
        string name, string? description, string? environment, string path, bool? active,
        InfisicalTextConstraints? key, InfisicalTextConstraints? value, InfisicalTextConstraints? password,
        IReadOnlyList<InfisicalValidationProvider>? providers)
    {
        Id = id;
        ProjectId = project;
        Kind = kind;
        Name = name;
        Description = description;
        Environment = environment;
        SecretPath = path;
        IsActive = active;
        KeyConstraints = key;
        ValueConstraints = value;
        PasswordConstraints = password;
        Providers = providers;
    }
    /// <summary>The observed native rule UUID.</summary>
    [JsonIgnore]
    public string Id { get; }
    /// <summary>The validated project identity.</summary>
    [JsonIgnore]
    public string ProjectId { get; }
    /// <summary>The validated native rule family.</summary>
    public InfisicalValidationKind Kind { get; }
    /// <summary>The protected returned rule name.</summary>
    [JsonIgnore]
    public string Name { get; }
    /// <summary>The optional protected returned description.</summary>
    [JsonIgnore]
    public string? Description { get; }
    /// <summary>The returned environment slug, or null for unscoped environment.</summary>
    [JsonIgnore]
    public string? Environment { get; }
    /// <summary>The returned absolute rule path.</summary>
    [JsonIgnore]
    public string SecretPath { get; }
    /// <summary>Reported activation state, or null when unreported.</summary>
    public bool? IsActive { get; }
    /// <summary>The returned static-key constraints.</summary>
    [JsonIgnore]
    public InfisicalTextConstraints? KeyConstraints { get; }
    /// <summary>The returned static-value constraints.</summary>
    [JsonIgnore]
    public InfisicalTextConstraints? ValueConstraints { get; }
    /// <summary>The returned dynamic/rotation password constraints.</summary>
    [JsonIgnore]
    public InfisicalTextConstraints? PasswordConstraints { get; }
    /// <summary>The admitted provider list for the returned rule family.</summary>
    [JsonIgnore]
    public IReadOnlyList<InfisicalValidationProvider>? Providers { get; }
    /// <summary>Returns a fixed label without protected rule fields.</summary>
    public override string ToString() => "[InfisicalValidationRule]";
}

public sealed partial class InfisicalPolicyClient
{
    /// <summary>Inspects one native validation rule without executing its constraints locally.</summary>
    public ValueTask<SecretOutcome<InfisicalValidationRule>> GetValidationRuleAsync(SecretReference target,
        CancellationToken cancellationToken = default) =>
        _validation.ValidationOperationAsync(target, HttpMethod.Get, payload: null, authority: null, receipt: null, cancellationToken);

    /// <summary>Creates a family-valid rule under explicit native authority with caller-held dispatch evidence.</summary>
    /// <remarks>Invalid selection is rejected locally; missing or unvalidated response evidence is Unknown.
    /// Retain the receipt after cancellation or uncertainty; no mutation replay occurs.</remarks>
    public ValueTask<SecretOutcome<InfisicalValidationRule>> CreateValidationRuleAsync(SecretReference target,
        InfisicalValidationInput input, InfisicalNativeAuthority authority, MutationReceipt receipt,
        CancellationToken cancellationToken = default) =>
        _validation.ChangeValidationRuleAsync(target, input, authority, receipt, update: false, cancellationToken);

    /// <summary>Applies explicit rule changes and validates resulting scope against the selected authority.</summary>
    public ValueTask<SecretOutcome<InfisicalValidationRule>> UpdateValidationRuleAsync(SecretReference target,
        InfisicalValidationInput input, InfisicalNativeAuthority authority, MutationReceipt receipt,
        CancellationToken cancellationToken = default) =>
        _validation.ChangeValidationRuleAsync(target, input, authority, receipt, update: true, cancellationToken);

    /// <summary>Deletes the selected rule with retained receipt evidence; cancellation is not rollback.</summary>
    public ValueTask<SecretOutcome<InfisicalValidationRule>> DeleteValidationRuleAsync(SecretReference target,
        InfisicalNativeAuthority authority, MutationReceipt receipt, CancellationToken cancellationToken = default) =>
        _validation.ValidationOperationAsync(target, HttpMethod.Delete, null, authority, receipt, cancellationToken);

    /// <summary>Lists bounded project rules for the selected family, or all admitted families when explicitly requested.</summary>
    /// <remarks>Requires an unselected project-wide address; completeness is response coverage, not a transaction.</remarks>
    public ValueTask<SecretOutcome<InfisicalNativeList<InfisicalValidationRule>>> ListValidationRulesAsync(
        SecretReference target, int maximumItems = 1000, bool allKinds = false, CancellationToken cancellationToken = default) =>
        _validation.ListValidationRulesAsync(target, maximumItems, allKinds, cancellationToken);
}

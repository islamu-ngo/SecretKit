using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;
using static SecretKit.Infisical.Internal.Organization.ValidationProjection;

namespace SecretKit.Infisical.Internal.Organization;

internal sealed class ValidationOperations(InfisicalConnection connection)
{
    internal ValueTask<SecretOutcome<InfisicalValidationRule>> ChangeValidationRuleAsync(SecretReference target,
        InfisicalValidationInput input, InfisicalNativeAuthority authority, MutationReceipt receipt, bool update,
        CancellationToken cancellationToken)
    {
        connection.Admission.Check(cancellationToken);
        ArgumentNullException.ThrowIfNull(input);
        if (target.Address is not InfisicalValidationAddress address || authority is null || receipt is null ||
            !connection.Dispatch.NativeTargetValid(target, authority, receipt) ||
            !input.CanApply(address, update) || !authority.Matches(connection.Authority, input.ResultingScope(address)))
        {
            return ValueTask.FromResult(SecretOutcome<InfisicalValidationRule>.Failure(new SecretError(SecretErrorCode.Invalid)));
        }
        return ValidationOperationAsync(target, update ? HttpMethod.Patch : HttpMethod.Post,
            maximum => InfisicalOperationBudget.Serialize(writer => input.WriteTo(writer, address, update), maximum),
            authority, receipt, cancellationToken);
    }

    internal ValueTask<SecretOutcome<InfisicalNativeList<InfisicalValidationRule>>> ListValidationRulesAsync(
        SecretReference target, int maximumItems, bool allKinds, CancellationToken cancellationToken)
    {
        connection.Admission.Check(cancellationToken);
        return InfisicalOperationBudget.RunWithBudgetAsync(connection.Timing.Timeout, connection.Timing.Clock, InfisicalOperation.Native,
            budget => ReadValidationListAsync(target, maximumItems, allKinds, budget),
            shutdown: connection.Admission.Shutdown, caller: cancellationToken);
    }

    internal ValueTask<SecretOutcome<InfisicalValidationRule>> ValidationOperationAsync(SecretReference target,
        HttpMethod method, Func<int, SecretOutcome<byte[]>>? payload, InfisicalNativeAuthority? authority, MutationReceipt? receipt,
        CancellationToken cancellationToken)
    {
        connection.Admission.Check(cancellationToken);
        return InfisicalOperationBudget.RunWithBudgetAsync(connection.Timing.Timeout, connection.Timing.Clock, InfisicalOperation.Native, ExecuteAsync,
            () => receipt?.Evidence ?? DispatchEvidence.NotDispatched, shutdown: connection.Admission.Shutdown, caller: cancellationToken);

        ValueTask<SecretOutcome<InfisicalValidationRule>> ExecuteAsync(OperationBudget budget)
        {
            if (target.Address is not InfisicalValidationAddress address ||
                (method != HttpMethod.Post && address.RuleId is null))
                return ValueTask.FromResult(SecretOutcome<InfisicalValidationRule>.Failure(new SecretError(SecretErrorCode.Invalid)));

            var context = ValidationWireContext.Default;
            return (address.Kind, method.Method) switch
            {
                (InfisicalValidationKind.StaticSecrets, "GET") => Read(context.GetStaticSecretsValidationRuleResult, w => Project(w.SecretValidationRule)),
                (InfisicalValidationKind.StaticSecrets, "POST") => Read(context.CreateStaticSecretsValidationRuleResult, w => Project(w.SecretValidationRule)),
                (InfisicalValidationKind.StaticSecrets, "PATCH") => Read(context.UpdateStaticSecretsValidationRuleResult, w => Project(w.SecretValidationRule)),
                (InfisicalValidationKind.StaticSecrets, "DELETE") => Read(context.DeleteStaticSecretsValidationRuleResult, w => Project(w.SecretValidationRule)),
                (InfisicalValidationKind.DynamicSecrets, "GET") => Read(context.GetDynamicSecretsValidationRuleResult, w => Project(w.SecretValidationRule)),
                (InfisicalValidationKind.DynamicSecrets, "POST") => Read(context.CreateDynamicSecretsValidationRuleResult, w => Project(w.SecretValidationRule)),
                (InfisicalValidationKind.DynamicSecrets, "PATCH") => Read(context.UpdateDynamicSecretsValidationRuleResult, w => Project(w.SecretValidationRule)),
                (InfisicalValidationKind.DynamicSecrets, "DELETE") => Read(context.DeleteDynamicSecretsValidationRuleResult, w => Project(w.SecretValidationRule)),
                (InfisicalValidationKind.SecretRotations, "GET") => Read(context.GetSecretRotationsValidationRuleResult, w => Project(w.SecretValidationRule)),
                (InfisicalValidationKind.SecretRotations, "POST") => Read(context.CreateSecretRotationsValidationRuleResult, w => Project(w.SecretValidationRule)),
                (InfisicalValidationKind.SecretRotations, "PATCH") => Read(context.UpdateSecretRotationsValidationRuleResult, w => Project(w.SecretValidationRule)),
                (InfisicalValidationKind.SecretRotations, "DELETE") => Read(context.DeleteSecretRotationsValidationRuleResult, w => Project(w.SecretValidationRule)),
                _ => ValueTask.FromResult(SecretOutcome<InfisicalValidationRule>.Failure(new SecretError(SecretErrorCode.Invalid)))
            };

            ValueTask<SecretOutcome<InfisicalValidationRule>> Read<TWire>(JsonTypeInfo<TWire> metadata,
                Func<TWire, InfisicalValidationRule> project) where TWire : class, IWireResponse =>
                ReadValidationAsync(target, new() { Method = method }, payload, authority, receipt, budget, metadata, (wire, _) =>
                {
                    InfisicalValidationRule rule = project(wire);
                    if (!MatchesValidationTarget(rule, address, method)) throw new JsonException();

                    // PATCH can change scope; the reported scope must still match explicit authority.
                    if (authority is not null && !authority.Matches(connection.Authority, new InfisicalValidationAddress(
                        rule.ProjectId, rule.Kind, ruleId: rule.Id, rule.Environment, rule.SecretPath)))
                        throw new JsonException();
                    return rule;
                });
        }
    }

    private static bool MatchesValidationTarget(InfisicalValidationRule rule, InfisicalValidationAddress address,
        HttpMethod method) =>
        rule.ProjectId == address.ProjectId && rule.Kind == address.Kind &&
        (address.RuleId is null || rule.Id == address.RuleId) &&
        (method == HttpMethod.Patch || ((address.Environment is null || rule.Environment == address.Environment) &&
            (address.Folder is null || rule.SecretPath == address.Folder)));

    private ValueTask<SecretOutcome<InfisicalNativeList<InfisicalValidationRule>>> ReadValidationListAsync(
        SecretReference target, int maximumItems, bool allKinds, OperationBudget budget)
    {
        InfisicalDispatch.ValidateItemLimit(maximumItems);
        if (target.Address is not InfisicalValidationAddress { RuleId: null, Environment: null, Folder: null } address)
            return ValueTask.FromResult(SecretOutcome<InfisicalNativeList<InfisicalValidationRule>>.Failure(new SecretError(SecretErrorCode.Invalid)));

        var context = ValidationWireContext.Default;
        var operation = new InfisicalNativeOperation
        {
            Method = HttpMethod.Get,
            Kind = allKinds ? InfisicalNativeOperationKind.ListValidationRules : InfisicalNativeOperationKind.Standard
        };
        if (allKinds)
            return Read(context.ListSecretValidationRulesResult, w => w.SecretValidationRules, Project);
        return address.Kind switch
        {
            InfisicalValidationKind.StaticSecrets => Read(context.ListStaticSecretsValidationRulesResult, w => w.SecretValidationRules, Project),
            InfisicalValidationKind.DynamicSecrets => Read(context.ListDynamicSecretsValidationRulesResult, w => w.SecretValidationRules, Project),
            InfisicalValidationKind.SecretRotations => Read(context.ListSecretRotationsValidationRulesResult, w => w.SecretValidationRules, Project),
            _ => ValueTask.FromResult(SecretOutcome<InfisicalNativeList<InfisicalValidationRule>>.Failure(new SecretError(SecretErrorCode.Invalid)))
        };

        ValueTask<SecretOutcome<InfisicalNativeList<InfisicalValidationRule>>> Read<TWire, TItem>(
            JsonTypeInfo<TWire> metadata, Func<TWire, TItem[]> items, Func<TItem, InfisicalValidationRule> project)
            where TWire : class, IWireResponse where TItem : class =>
            ReadValidationAsync(target, operation, payload: null, authority: null, receipt: null, budget, metadata, (wire, token) =>
            {
                TItem[] rows = items(wire);
                int count = Math.Min(val1: rows.Length, val2: maximumItems);
                var rules = new List<InfisicalValidationRule>(count);
                foreach (TItem item in rows)
                {
                    token.ThrowIfCancellationRequested();
                    // Validate the entire response even if only a prefix will be published.
                    if (item is null) throw new JsonException();
                    InfisicalValidationRule rule = project(item);
                    if (rule.ProjectId != address.ProjectId || (!allKinds && rule.Kind != address.Kind))
                        throw new JsonException();
                    if (rules.Count < count) rules.Add(rule);
                }
                return new InfisicalNativeList<InfisicalValidationRule>(rules, count == rows.Length);
            });
    }

    private ValueTask<SecretOutcome<TResult>> ReadValidationAsync<TWire, TResult>(SecretReference target,
        InfisicalNativeOperation operation, Func<int, SecretOutcome<byte[]>>? payload, InfisicalNativeAuthority? authority,
        MutationReceipt? receipt, OperationBudget budget, JsonTypeInfo<TWire> metadata,
        Func<TWire, CancellationToken, TResult> project) where TWire : class, IWireResponse where TResult : class =>
        connection.Dispatch.NativeResponseAsync(target, operation, payload, authority, receipt,
            (request, dispatchBudget) => connection.Dispatch.ReadResponseAsync<TResult>(request, dispatchBudget, async (response, limit, token) =>
            {
                TWire? wire = await WireMaterialScope.ReadAsync(response, limit, metadata, token).ConfigureAwait(false);
                if (wire is null) return null;
                TResult result;
                try { result = project(wire, token); }
                catch (ArgumentException) { throw new JsonException(); }

                // Only a validated mutation acknowledgement is Applied; this is not enforcement evidence.
                if (receipt is not null) connection.Dispatch.RecordApplied(receipt);
                dispatchBudget.Check();
                return result;
            }, receipt, target, authority?.Tokens, typedResponse: true), budget);
}

internal static class ValidationProjection
{
    internal static string ValidationProviderWire(InfisicalValidationProvider provider) => provider switch
    {
        InfisicalValidationProvider.SqlDatabase => "sql-database",
        InfisicalValidationProvider.Milvus => "milvus",
        InfisicalValidationProvider.PostgresCredentials => "postgres-credentials",
        InfisicalValidationProvider.MysqlCredentials => "mysql-credentials",
        InfisicalValidationProvider.MssqlCredentials => "mssql-credentials",
        InfisicalValidationProvider.OracleCredentials => "oracledb-credentials",
        InfisicalValidationProvider.UnixLinuxLocalAccount => "unix-linux-local-account",
        InfisicalValidationProvider.LdapPassword => "ldap-password",
        _ => throw new ArgumentOutOfRangeException(nameof(provider))
    };
    internal static bool ValidationProviderValid(InfisicalValidationKind kind, InfisicalValidationProvider provider) =>
        kind == InfisicalValidationKind.DynamicSecrets
            ? provider is InfisicalValidationProvider.SqlDatabase or InfisicalValidationProvider.Milvus
            : kind == InfisicalValidationKind.SecretRotations && provider is not (InfisicalValidationProvider.SqlDatabase or InfisicalValidationProvider.Milvus);

    internal static InfisicalValidationRule Project(ListSecretValidationRulesResultSecretValidationRulesItem item) =>
        item switch
        {
            { Variant1: { } row } => Project(row),
            { Variant2: { } row } => Project(row),
            { Variant3: { } row } => Project(row),
            _ => throw new JsonException()
        };

    private static InfisicalValidationRule Policy(string type, InfisicalValidationKind kind, string id, string project,
        string name, string? description, string path, string? environment, bool? active,
        InfisicalTextConstraints? key = null, InfisicalTextConstraints? value = null,
        InfisicalTextConstraints? password = null, string[]? providers = null)
    {
        string expectedType = kind switch
        {
            InfisicalValidationKind.StaticSecrets => "static-secrets",
            InfisicalValidationKind.DynamicSecrets => "dynamic-secrets",
            InfisicalValidationKind.SecretRotations => "secret-rotations",
            _ => throw new JsonException()
        };
        if (type != expectedType || (password?.ValidFor(kind, value: false) == false)) throw new JsonException();
        InfisicalNativeAddress.NativeFolder(path);
        IReadOnlyList<InfisicalValidationProvider>? parsedProviders = null;
        if (providers is not null)
        {
            if (providers.Length is < 1 or > 8) throw new JsonException();
            var parsed = new InfisicalValidationProvider[providers.Length];
            InfisicalValidationProvider[] supported = Enum.GetValues<InfisicalValidationProvider>();
            for (int i = 0; i < providers.Length; i++)
            {
                int index = Array.FindIndex(supported, candidate => ValidationProviderWire(candidate) == providers[i]);
                if (index < 0 || !ValidationProviderValid(kind, supported[index])) throw new JsonException();
                parsed[i] = supported[index];
            }
            parsedProviders = Array.AsReadOnly(parsed);
        }
        return new(id, project, kind, name, description, environment, path, active, key, value, password, parsedProviders);
    }

    private static InfisicalTextConstraints Constraints(long? min, long? max, string? regex, string? prefix,
        string? suffix, long? uniqueVersions = null, bool? uniqueScope = null)
    {
        if (min is < 1 or > 65536 || max is < 1 or > 65536 || uniqueVersions is < 1 or > 25)
            throw new JsonException();
        return new(minimumLength: (int?)min, maximumLength: (int?)max, regexPattern: regex, requiredPrefix: prefix, requiredSuffix: suffix, (int?)uniqueVersions, uniqueScope);
    }

    // Generated operation DTOs are nominally distinct even where the source gives them the same shape.
    internal static InfisicalValidationRule Project(ListSecretValidationRulesResultSecretValidationRulesItemVariant1 r) =>
        Policy(r.Type, InfisicalValidationKind.StaticSecrets, r.Id, project: r.ProjectId, r.Name, r.Description, path: r.SecretPath,
            environment: r.Environment?.Slug, r.HasIsActive ? r.IsActive : null,
            key: r.HasKeyConstraints ? Constraints(r.KeyConstraints) : null, value: r.HasValueConstraints ? Constraints(r.ValueConstraints) : null);

    internal static InfisicalValidationRule Project(ListStaticSecretsValidationRulesResultSecretValidationRulesItem r) =>
        Policy(r.Type, InfisicalValidationKind.StaticSecrets, r.Id, project: r.ProjectId, r.Name, r.Description, path: r.SecretPath,
            environment: r.Environment?.Slug, r.HasIsActive ? r.IsActive : null,
            key: r.HasKeyConstraints ? Constraints(r.KeyConstraints) : null, value: r.HasValueConstraints ? Constraints(r.ValueConstraints) : null);

    internal static InfisicalValidationRule Project(CreateStaticSecretsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.StaticSecrets, r.Id, project: r.ProjectId, r.Name, r.Description, path: r.SecretPath,
            environment: r.Environment?.Slug, r.HasIsActive ? r.IsActive : null,
            key: r.HasKeyConstraints ? Constraints(r.KeyConstraints) : null, value: r.HasValueConstraints ? Constraints(r.ValueConstraints) : null);

    internal static InfisicalValidationRule Project(GetStaticSecretsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.StaticSecrets, r.Id, project: r.ProjectId, r.Name, r.Description, path: r.SecretPath,
            environment: r.Environment?.Slug, r.HasIsActive ? r.IsActive : null,
            key: r.HasKeyConstraints ? Constraints(r.KeyConstraints) : null, value: r.HasValueConstraints ? Constraints(r.ValueConstraints) : null);

    internal static InfisicalValidationRule Project(UpdateStaticSecretsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.StaticSecrets, r.Id, project: r.ProjectId, r.Name, r.Description, path: r.SecretPath,
            environment: r.Environment?.Slug, r.HasIsActive ? r.IsActive : null,
            key: r.HasKeyConstraints ? Constraints(r.KeyConstraints) : null, value: r.HasValueConstraints ? Constraints(r.ValueConstraints) : null);

    internal static InfisicalValidationRule Project(DeleteStaticSecretsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.StaticSecrets, r.Id, project: r.ProjectId, r.Name, r.Description, path: r.SecretPath,
            environment: r.Environment?.Slug, r.HasIsActive ? r.IsActive : null,
            key: r.HasKeyConstraints ? Constraints(r.KeyConstraints) : null, value: r.HasValueConstraints ? Constraints(r.ValueConstraints) : null);

    internal static InfisicalValidationRule Project(ListSecretValidationRulesResultSecretValidationRulesItemVariant2 r) =>
        Policy(r.Type, InfisicalValidationKind.DynamicSecrets, r.Id, project: r.ProjectId, r.Name, r.Description, path: r.SecretPath,
            environment: r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    internal static InfisicalValidationRule Project(ListDynamicSecretsValidationRulesResultSecretValidationRulesItem r) =>
        Policy(r.Type, InfisicalValidationKind.DynamicSecrets, r.Id, project: r.ProjectId, r.Name, r.Description, path: r.SecretPath,
            environment: r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    internal static InfisicalValidationRule Project(CreateDynamicSecretsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.DynamicSecrets, r.Id, project: r.ProjectId, r.Name, r.Description, path: r.SecretPath,
            environment: r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    internal static InfisicalValidationRule Project(GetDynamicSecretsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.DynamicSecrets, r.Id, project: r.ProjectId, r.Name, r.Description, path: r.SecretPath,
            environment: r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    internal static InfisicalValidationRule Project(UpdateDynamicSecretsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.DynamicSecrets, r.Id, project: r.ProjectId, r.Name, r.Description, path: r.SecretPath,
            environment: r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    internal static InfisicalValidationRule Project(DeleteDynamicSecretsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.DynamicSecrets, r.Id, project: r.ProjectId, r.Name, r.Description, path: r.SecretPath,
            environment: r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    internal static InfisicalValidationRule Project(ListSecretValidationRulesResultSecretValidationRulesItemVariant3 r) =>
        Policy(r.Type, InfisicalValidationKind.SecretRotations, r.Id, project: r.ProjectId, r.Name, r.Description, path: r.SecretPath,
            environment: r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    internal static InfisicalValidationRule Project(ListSecretRotationsValidationRulesResultSecretValidationRulesItem r) =>
        Policy(r.Type, InfisicalValidationKind.SecretRotations, r.Id, project: r.ProjectId, r.Name, r.Description, path: r.SecretPath,
            environment: r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    internal static InfisicalValidationRule Project(CreateSecretRotationsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.SecretRotations, r.Id, project: r.ProjectId, r.Name, r.Description, path: r.SecretPath,
            environment: r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    internal static InfisicalValidationRule Project(GetSecretRotationsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.SecretRotations, r.Id, project: r.ProjectId, r.Name, r.Description, path: r.SecretPath,
            environment: r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    internal static InfisicalValidationRule Project(UpdateSecretRotationsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.SecretRotations, r.Id, project: r.ProjectId, r.Name, r.Description, path: r.SecretPath,
            environment: r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    internal static InfisicalValidationRule Project(DeleteSecretRotationsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.SecretRotations, r.Id, project: r.ProjectId, r.Name, r.Description, path: r.SecretPath,
            environment: r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    private static InfisicalTextConstraints Constraints(ListSecretValidationRulesResultSecretValidationRulesItemVariant1KeyConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(ListStaticSecretsValidationRulesResultSecretValidationRulesItemKeyConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(CreateStaticSecretsValidationRuleResultSecretValidationRuleKeyConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(GetStaticSecretsValidationRuleResultSecretValidationRuleKeyConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(UpdateStaticSecretsValidationRuleResultSecretValidationRuleKeyConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(DeleteStaticSecretsValidationRuleResultSecretValidationRuleKeyConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix);

    private static InfisicalTextConstraints Constraints(ListSecretValidationRulesResultSecretValidationRulesItemVariant1ValueConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix,
            c.HasUniqueAcrossLastVersions ? c.UniqueAcrossLastVersions : null, c.HasUniqueWithinScope ? c.UniqueWithinScope : null);
    private static InfisicalTextConstraints Constraints(ListStaticSecretsValidationRulesResultSecretValidationRulesItemValueConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix,
            c.HasUniqueAcrossLastVersions ? c.UniqueAcrossLastVersions : null, c.HasUniqueWithinScope ? c.UniqueWithinScope : null);
    private static InfisicalTextConstraints Constraints(CreateStaticSecretsValidationRuleResultSecretValidationRuleValueConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix,
            c.HasUniqueAcrossLastVersions ? c.UniqueAcrossLastVersions : null, c.HasUniqueWithinScope ? c.UniqueWithinScope : null);
    private static InfisicalTextConstraints Constraints(GetStaticSecretsValidationRuleResultSecretValidationRuleValueConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix,
            c.HasUniqueAcrossLastVersions ? c.UniqueAcrossLastVersions : null, c.HasUniqueWithinScope ? c.UniqueWithinScope : null);
    private static InfisicalTextConstraints Constraints(UpdateStaticSecretsValidationRuleResultSecretValidationRuleValueConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix,
            c.HasUniqueAcrossLastVersions ? c.UniqueAcrossLastVersions : null, c.HasUniqueWithinScope ? c.UniqueWithinScope : null);
    private static InfisicalTextConstraints Constraints(DeleteStaticSecretsValidationRuleResultSecretValidationRuleValueConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix,
            c.HasUniqueAcrossLastVersions ? c.UniqueAcrossLastVersions : null, c.HasUniqueWithinScope ? c.UniqueWithinScope : null);

    private static InfisicalTextConstraints Constraints(ListSecretValidationRulesResultSecretValidationRulesItemVariant2PasswordConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(ListDynamicSecretsValidationRulesResultSecretValidationRulesItemPasswordConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(CreateDynamicSecretsValidationRuleResultSecretValidationRulePasswordConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(GetDynamicSecretsValidationRuleResultSecretValidationRulePasswordConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(UpdateDynamicSecretsValidationRuleResultSecretValidationRulePasswordConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(DeleteDynamicSecretsValidationRuleResultSecretValidationRulePasswordConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix);

    private static InfisicalTextConstraints Constraints(ListSecretValidationRulesResultSecretValidationRulesItemVariant3PasswordConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(ListSecretRotationsValidationRulesResultSecretValidationRulesItemPasswordConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(CreateSecretRotationsValidationRuleResultSecretValidationRulePasswordConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(GetSecretRotationsValidationRuleResultSecretValidationRulePasswordConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(UpdateSecretRotationsValidationRuleResultSecretValidationRulePasswordConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(DeleteSecretRotationsValidationRuleResultSecretValidationRulePasswordConstraints c) =>
        Constraints(min: c.HasMinLength ? c.MinLength : null, max: c.HasMaxLength ? c.MaxLength : null, regex: c.RegexPattern, prefix: c.RequiredPrefix, suffix: c.RequiredSuffix);
}

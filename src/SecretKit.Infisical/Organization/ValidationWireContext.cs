using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SecretKit.Core;
using SecretKit.Infisical.Wire;
using SecretKit.Internal;

namespace SecretKit.Infisical;

[JsonSerializable(typeof(ListSecretValidationRulesResult))]
[JsonSerializable(typeof(ListSecretValidationRulesResultSecretValidationRulesItemVariant1))]
[JsonSerializable(typeof(ListSecretValidationRulesResultSecretValidationRulesItemVariant2))]
[JsonSerializable(typeof(ListSecretValidationRulesResultSecretValidationRulesItemVariant3))]
[JsonSerializable(typeof(ListStaticSecretsValidationRulesResult))]
[JsonSerializable(typeof(CreateStaticSecretsValidationRuleResult))]
[JsonSerializable(typeof(GetStaticSecretsValidationRuleResult))]
[JsonSerializable(typeof(UpdateStaticSecretsValidationRuleResult))]
[JsonSerializable(typeof(DeleteStaticSecretsValidationRuleResult))]
[JsonSerializable(typeof(ListDynamicSecretsValidationRulesResult))]
[JsonSerializable(typeof(CreateDynamicSecretsValidationRuleResult))]
[JsonSerializable(typeof(GetDynamicSecretsValidationRuleResult))]
[JsonSerializable(typeof(UpdateDynamicSecretsValidationRuleResult))]
[JsonSerializable(typeof(DeleteDynamicSecretsValidationRuleResult))]
[JsonSerializable(typeof(ListSecretRotationsValidationRulesResult))]
[JsonSerializable(typeof(CreateSecretRotationsValidationRuleResult))]
[JsonSerializable(typeof(GetSecretRotationsValidationRuleResult))]
[JsonSerializable(typeof(UpdateSecretRotationsValidationRuleResult))]
[JsonSerializable(typeof(DeleteSecretRotationsValidationRuleResult))]
[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata, MaxDepth = 32,
    AllowDuplicateProperties = false, RespectNullableAnnotations = true,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    Converters = [typeof(WireDateTimeOffsetConverter)])]
internal sealed partial class ValidationWireContext : JsonSerializerContext;

public sealed partial class InfisicalPolicyClient
{
    private ValueTask<SecretOutcome<InfisicalValidationRule>> ValidationOperationAsync(SecretReference target,
        HttpMethod method, Func<int, byte[]>? payload, InfisicalNativeAuthority? authority, MutationReceipt? receipt,
        CancellationToken cancellationToken)
    {
        Connection.ThrowIfDisposed(cancellationToken);
        return InfisicalOperationBudget.RunWithBudgetAsync(Connection.OperationTimeout, Connection.Time, InfisicalOperation.Native, ExecuteAsync,
            () => receipt?.Evidence ?? DispatchEvidence.NotDispatched, shutdown: Connection.Shutdown, caller: cancellationToken);

        ValueTask<SecretOutcome<InfisicalValidationRule>> ExecuteAsync(OperationBudget budget)
        {
            if (target.Address is not InfisicalValidationAddress address ||
                (method != HttpMethod.Post && address.RuleId is null))
                return ValueTask.FromResult(SecretOutcome<InfisicalValidationRule>.Failure(SecretStatus.Invalid));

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
                _ => ValueTask.FromResult(SecretOutcome<InfisicalValidationRule>.Failure(SecretStatus.Invalid))
            };

            ValueTask<SecretOutcome<InfisicalValidationRule>> Read<TWire>(JsonTypeInfo<TWire> metadata,
                Func<TWire, InfisicalValidationRule> project) where TWire : class, IWireResponse =>
                ReadValidationAsync(target, new(method), payload, authority, receipt, budget, metadata, (wire, _) =>
                {
                    InfisicalValidationRule rule = project(wire);
                    if (rule.ProjectId != address.ProjectId || rule.Kind != address.Kind ||
                        (address.RuleId is not null && rule.Id != address.RuleId) ||
                        (method != HttpMethod.Patch && ((address.Environment is not null && rule.Environment != address.Environment) ||
                            (address.Folder is not null && rule.SecretPath != address.Folder))))
                        throw new JsonException();

                    // PATCH can change scope; the reported scope must still match explicit authority.
                    if (authority is not null && !authority.Matches(Authority, new InfisicalValidationAddress(
                        rule.ProjectId, rule.Kind, rule.Id, rule.Environment, rule.SecretPath)))
                        throw new JsonException();
                    return rule;
                });
        }
    }

    private ValueTask<SecretOutcome<InfisicalNativeList<InfisicalValidationRule>>> ReadValidationListAsync(
        SecretReference target, int maximumItems, bool allKinds, OperationBudget budget)
    {
        InfisicalDispatch.ValidateItemLimit(maximumItems);
        if (target.Address is not InfisicalValidationAddress { RuleId: null, Environment: null, Folder: null } address)
            return ValueTask.FromResult(SecretOutcome<InfisicalNativeList<InfisicalValidationRule>>.Failure(SecretStatus.Invalid));

        var context = ValidationWireContext.Default;
        var operation = new InfisicalNativeOperation(HttpMethod.Get,
            allKinds ? InfisicalNativeOperationKind.ListValidationRules : InfisicalNativeOperationKind.Standard);
        if (allKinds)
            return Read(context.ListSecretValidationRulesResult, w => w.SecretValidationRules, Project);
        return address.Kind switch
        {
            InfisicalValidationKind.StaticSecrets => Read(context.ListStaticSecretsValidationRulesResult, w => w.SecretValidationRules, Project),
            InfisicalValidationKind.DynamicSecrets => Read(context.ListDynamicSecretsValidationRulesResult, w => w.SecretValidationRules, Project),
            InfisicalValidationKind.SecretRotations => Read(context.ListSecretRotationsValidationRulesResult, w => w.SecretValidationRules, Project),
            _ => ValueTask.FromResult(SecretOutcome<InfisicalNativeList<InfisicalValidationRule>>.Failure(SecretStatus.Invalid))
        };

        ValueTask<SecretOutcome<InfisicalNativeList<InfisicalValidationRule>>> Read<TWire, TItem>(
            JsonTypeInfo<TWire> metadata, Func<TWire, TItem[]> items, Func<TItem, InfisicalValidationRule> project)
            where TWire : class, IWireResponse where TItem : class =>
            ReadValidationAsync(target, operation, null, null, null, budget, metadata, (wire, token) =>
            {
                TItem[] rows = items(wire);
                int count = Math.Min(rows.Length, maximumItems);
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
        InfisicalNativeOperation operation, Func<int, byte[]>? payload, InfisicalNativeAuthority? authority,
        MutationReceipt? receipt, OperationBudget budget, JsonTypeInfo<TWire> metadata,
        Func<TWire, CancellationToken, TResult> project) where TWire : class, IWireResponse where TResult : class =>
        Connection.Dispatch.NativeResponseAsync(target, operation, payload, authority, receipt,
            (request, dispatchBudget) => Connection.Dispatch.ReadResponseAsync<TResult>(request, dispatchBudget, async (response, limit, token) =>
            {
                TWire? wire = await WireMaterialScope.ReadAsync(response, limit, metadata, token).ConfigureAwait(false);
                if (wire is null) return null;
                TResult result;
                try { result = project(wire, token); }
                catch (ArgumentException) { throw new JsonException(); }

                // Only a validated mutation acknowledgement is Applied; this is not enforcement evidence.
                if (receipt is not null) Connection.Receipts.Record(receipt, DispatchEvidence.Applied);
                dispatchBudget.Check();
                return result;
            }, receipt, target, authority?.Tokens, typedResponse: true), budget);

    private static InfisicalValidationRule Project(ListSecretValidationRulesResultSecretValidationRulesItem item) =>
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
        if (type != expectedType || (password?.ValidFor(kind, false) == false)) throw new JsonException();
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
        return new((int?)min, (int?)max, regex, prefix, suffix, (int?)uniqueVersions, uniqueScope);
    }

    // Generated operation DTOs are nominally distinct even where the source gives them the same shape.
    private static InfisicalValidationRule Project(ListSecretValidationRulesResultSecretValidationRulesItemVariant1 r) =>
        Policy(r.Type, InfisicalValidationKind.StaticSecrets, r.Id, r.ProjectId, r.Name, r.Description, r.SecretPath,
            r.Environment?.Slug, r.HasIsActive ? r.IsActive : null,
            r.HasKeyConstraints ? Constraints(r.KeyConstraints) : null, r.HasValueConstraints ? Constraints(r.ValueConstraints) : null);

    private static InfisicalValidationRule Project(ListStaticSecretsValidationRulesResultSecretValidationRulesItem r) =>
        Policy(r.Type, InfisicalValidationKind.StaticSecrets, r.Id, r.ProjectId, r.Name, r.Description, r.SecretPath,
            r.Environment?.Slug, r.HasIsActive ? r.IsActive : null,
            r.HasKeyConstraints ? Constraints(r.KeyConstraints) : null, r.HasValueConstraints ? Constraints(r.ValueConstraints) : null);

    private static InfisicalValidationRule Project(CreateStaticSecretsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.StaticSecrets, r.Id, r.ProjectId, r.Name, r.Description, r.SecretPath,
            r.Environment?.Slug, r.HasIsActive ? r.IsActive : null,
            r.HasKeyConstraints ? Constraints(r.KeyConstraints) : null, r.HasValueConstraints ? Constraints(r.ValueConstraints) : null);

    private static InfisicalValidationRule Project(GetStaticSecretsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.StaticSecrets, r.Id, r.ProjectId, r.Name, r.Description, r.SecretPath,
            r.Environment?.Slug, r.HasIsActive ? r.IsActive : null,
            r.HasKeyConstraints ? Constraints(r.KeyConstraints) : null, r.HasValueConstraints ? Constraints(r.ValueConstraints) : null);

    private static InfisicalValidationRule Project(UpdateStaticSecretsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.StaticSecrets, r.Id, r.ProjectId, r.Name, r.Description, r.SecretPath,
            r.Environment?.Slug, r.HasIsActive ? r.IsActive : null,
            r.HasKeyConstraints ? Constraints(r.KeyConstraints) : null, r.HasValueConstraints ? Constraints(r.ValueConstraints) : null);

    private static InfisicalValidationRule Project(DeleteStaticSecretsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.StaticSecrets, r.Id, r.ProjectId, r.Name, r.Description, r.SecretPath,
            r.Environment?.Slug, r.HasIsActive ? r.IsActive : null,
            r.HasKeyConstraints ? Constraints(r.KeyConstraints) : null, r.HasValueConstraints ? Constraints(r.ValueConstraints) : null);

    private static InfisicalValidationRule Project(ListSecretValidationRulesResultSecretValidationRulesItemVariant2 r) =>
        Policy(r.Type, InfisicalValidationKind.DynamicSecrets, r.Id, r.ProjectId, r.Name, r.Description, r.SecretPath,
            r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    private static InfisicalValidationRule Project(ListDynamicSecretsValidationRulesResultSecretValidationRulesItem r) =>
        Policy(r.Type, InfisicalValidationKind.DynamicSecrets, r.Id, r.ProjectId, r.Name, r.Description, r.SecretPath,
            r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    private static InfisicalValidationRule Project(CreateDynamicSecretsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.DynamicSecrets, r.Id, r.ProjectId, r.Name, r.Description, r.SecretPath,
            r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    private static InfisicalValidationRule Project(GetDynamicSecretsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.DynamicSecrets, r.Id, r.ProjectId, r.Name, r.Description, r.SecretPath,
            r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    private static InfisicalValidationRule Project(UpdateDynamicSecretsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.DynamicSecrets, r.Id, r.ProjectId, r.Name, r.Description, r.SecretPath,
            r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    private static InfisicalValidationRule Project(DeleteDynamicSecretsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.DynamicSecrets, r.Id, r.ProjectId, r.Name, r.Description, r.SecretPath,
            r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    private static InfisicalValidationRule Project(ListSecretValidationRulesResultSecretValidationRulesItemVariant3 r) =>
        Policy(r.Type, InfisicalValidationKind.SecretRotations, r.Id, r.ProjectId, r.Name, r.Description, r.SecretPath,
            r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    private static InfisicalValidationRule Project(ListSecretRotationsValidationRulesResultSecretValidationRulesItem r) =>
        Policy(r.Type, InfisicalValidationKind.SecretRotations, r.Id, r.ProjectId, r.Name, r.Description, r.SecretPath,
            r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    private static InfisicalValidationRule Project(CreateSecretRotationsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.SecretRotations, r.Id, r.ProjectId, r.Name, r.Description, r.SecretPath,
            r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    private static InfisicalValidationRule Project(GetSecretRotationsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.SecretRotations, r.Id, r.ProjectId, r.Name, r.Description, r.SecretPath,
            r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    private static InfisicalValidationRule Project(UpdateSecretRotationsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.SecretRotations, r.Id, r.ProjectId, r.Name, r.Description, r.SecretPath,
            r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    private static InfisicalValidationRule Project(DeleteSecretRotationsValidationRuleResultSecretValidationRule r) =>
        Policy(r.Type, InfisicalValidationKind.SecretRotations, r.Id, r.ProjectId, r.Name, r.Description, r.SecretPath,
            r.Environment?.Slug, r.HasIsActive ? r.IsActive : null, password: Constraints(r.PasswordConstraints), providers: r.Providers);

    private static InfisicalTextConstraints Constraints(ListSecretValidationRulesResultSecretValidationRulesItemVariant1KeyConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(ListStaticSecretsValidationRulesResultSecretValidationRulesItemKeyConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(CreateStaticSecretsValidationRuleResultSecretValidationRuleKeyConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(GetStaticSecretsValidationRuleResultSecretValidationRuleKeyConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(UpdateStaticSecretsValidationRuleResultSecretValidationRuleKeyConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(DeleteStaticSecretsValidationRuleResultSecretValidationRuleKeyConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix);

    private static InfisicalTextConstraints Constraints(ListSecretValidationRulesResultSecretValidationRulesItemVariant1ValueConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix,
            c.HasUniqueAcrossLastVersions ? c.UniqueAcrossLastVersions : null, c.HasUniqueWithinScope ? c.UniqueWithinScope : null);
    private static InfisicalTextConstraints Constraints(ListStaticSecretsValidationRulesResultSecretValidationRulesItemValueConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix,
            c.HasUniqueAcrossLastVersions ? c.UniqueAcrossLastVersions : null, c.HasUniqueWithinScope ? c.UniqueWithinScope : null);
    private static InfisicalTextConstraints Constraints(CreateStaticSecretsValidationRuleResultSecretValidationRuleValueConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix,
            c.HasUniqueAcrossLastVersions ? c.UniqueAcrossLastVersions : null, c.HasUniqueWithinScope ? c.UniqueWithinScope : null);
    private static InfisicalTextConstraints Constraints(GetStaticSecretsValidationRuleResultSecretValidationRuleValueConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix,
            c.HasUniqueAcrossLastVersions ? c.UniqueAcrossLastVersions : null, c.HasUniqueWithinScope ? c.UniqueWithinScope : null);
    private static InfisicalTextConstraints Constraints(UpdateStaticSecretsValidationRuleResultSecretValidationRuleValueConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix,
            c.HasUniqueAcrossLastVersions ? c.UniqueAcrossLastVersions : null, c.HasUniqueWithinScope ? c.UniqueWithinScope : null);
    private static InfisicalTextConstraints Constraints(DeleteStaticSecretsValidationRuleResultSecretValidationRuleValueConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix,
            c.HasUniqueAcrossLastVersions ? c.UniqueAcrossLastVersions : null, c.HasUniqueWithinScope ? c.UniqueWithinScope : null);

    private static InfisicalTextConstraints Constraints(ListSecretValidationRulesResultSecretValidationRulesItemVariant2PasswordConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(ListDynamicSecretsValidationRulesResultSecretValidationRulesItemPasswordConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(CreateDynamicSecretsValidationRuleResultSecretValidationRulePasswordConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(GetDynamicSecretsValidationRuleResultSecretValidationRulePasswordConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(UpdateDynamicSecretsValidationRuleResultSecretValidationRulePasswordConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(DeleteDynamicSecretsValidationRuleResultSecretValidationRulePasswordConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix);

    private static InfisicalTextConstraints Constraints(ListSecretValidationRulesResultSecretValidationRulesItemVariant3PasswordConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(ListSecretRotationsValidationRulesResultSecretValidationRulesItemPasswordConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(CreateSecretRotationsValidationRuleResultSecretValidationRulePasswordConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(GetSecretRotationsValidationRuleResultSecretValidationRulePasswordConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(UpdateSecretRotationsValidationRuleResultSecretValidationRulePasswordConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix);
    private static InfisicalTextConstraints Constraints(DeleteSecretRotationsValidationRuleResultSecretValidationRulePasswordConstraints c) =>
        Constraints(c.HasMinLength ? c.MinLength : null, c.HasMaxLength ? c.MaxLength : null, c.RegexPattern, c.RequiredPrefix, c.RequiredSuffix);
}

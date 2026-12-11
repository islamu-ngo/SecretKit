using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.TestFixtures;

namespace SecretKit.Infisical.Conformance.Tests;

internal interface IProxyBackendObserver
{
    // Provision fresh credentials and backend within the newly owned project, not a canned pass report.
    ValueTask<ProxyCredentialFixture> PrepareAsync(string organizationId, string projectId,
        string environment, string ownedName, IInfisicalTokenSource setup, CancellationToken token);
    ValueTask<ProxyBackendFacts> SendThroughAsync(string serviceId, string challenge,
        ProxiedServiceCredentialRole role, ProxiedServiceSubstitutionSurface surface,
        IInfisicalTokenSource selectedIdentity, CancellationToken token);
    ValueTask<SecretErrorCategory?> RemoveFixtureAsync(string projectId, string ownedName,
        IInfisicalTokenSource setup, CancellationToken token);
}

internal sealed class ProxyCredentialFixture(string secretKey, string dynamicSecretName, string dynamicSecretField,
    string hostPattern, SecretMaterial expectedValue) : IDisposable
{
    [JsonIgnore] public string SecretKey { get; } = secretKey;
    [JsonIgnore] public string DynamicSecretName { get; } = dynamicSecretName;
    [JsonIgnore] public string DynamicSecretField { get; } = dynamicSecretField;
    [JsonIgnore] public string HostPattern { get; } = hostPattern;
    [JsonIgnore] public SecretMaterial ExpectedValue { get; } = expectedValue;
    public void Dispose() => ExpectedValue.Dispose();
    public override string ToString() => "[ProxyCredentialFixture]";
}

internal sealed class ProxyBackendFacts(string serviceId, string challenge, SecretErrorCategory? status,
    int backendRequests, SecretMaterial? substitutedValue, ProxiedServiceCredentialRole? observedRole = null,
    ProxiedServiceSubstitutionSurface? observedSurface = null, string? headerName = null) : IDisposable
{
    [JsonIgnore] public string ServiceId { get; } = serviceId;
    [JsonIgnore] public string Challenge { get; } = challenge;
    public SecretErrorCategory? Status { get; } = status;
    public int BackendRequests { get; } = backendRequests;
    [JsonIgnore] public SecretMaterial? SubstitutedValue { get; } = substitutedValue;
    public ProxiedServiceCredentialRole? ObservedRole { get; } = observedRole;
    public ProxiedServiceSubstitutionSurface? ObservedSurface { get; } = observedSurface;
    [JsonIgnore] public string? HeaderName { get; } = headerName;
    public void Dispose() => SubstitutedValue?.Dispose();
    public override string ToString() => "[ProxyBackendFacts]";
}

internal static class ProxiedServiceAdministrationEffects
{
    internal static string? UnavailableReason(NativeCaseDefinition d) =>
        d.Key.Operation.EndsWith(".Update", StringComparison.Ordinal) ? "primary-patch-persistence-contract" : null;

    internal static async ValueTask ExecuteAsync(ProjectFamilyContext c, GovernanceObservers observers,
        CancellationToken token)
    {
        IProxyBackendObserver observer = observers.Proxy ?? InfisicalProxyObserver.FromInputs(c.Environment) ??
            throw new NativeCaseFailureException("missing-input");
        bool serviceClear = true, fixtureClear = true;
        await c.EnsureProjectAsync(token, true, mayRemove: () => serviceClear && fixtureClear);
        string environment = "witness";
        await c.NeedAsync(() => ProjectOperations.CreateEnvironment(c.OrganizationId, c.ProjectId,
            "Witness", environment), NativeIdentityRole.Setup, token);
        string name = ProjectFamilyContext.FreshName();
        fixtureClear = false;
        c.Cleanup(async ct =>
        {
            if (!serviceClear) return false;
            fixtureClear = await observer.RemoveFixtureAsync(c.ProjectId, name,
                c.Environment.Tokens(NativeIdentityRole.Setup), ct) is null or SecretErrorCategory.Absent;
            return fixtureClear;
        });
        using ProxyCredentialFixture fixture = await observer.PrepareAsync(c.OrganizationId, c.ProjectId,
            environment, name, c.Environment.Tokens(NativeIdentityRole.Setup), token);
        string v = c.Variant;
        string? path = v.EndsWith("secretPath.value", StringComparison.Ordinal) ? "/" : null;
        ProxiedServiceCredentialRole role = v is "credential.role.CredentialSubstitution" or
            "credential.surface.Header" or "credential.surface.Path" or "credential.surface.Query" or
            "credential.surface.Body" || v.Contains("placeholder", StringComparison.Ordinal) ||
            v.Contains("substitutionSurfaces", StringComparison.Ordinal) ?
            ProxiedServiceCredentialRole.CredentialSubstitution : ProxiedServiceCredentialRole.HeaderRewrite;
        ProxiedServiceSubstitutionSurface surface = v switch
        {
            "credential.surface.Path" => ProxiedServiceSubstitutionSurface.Path,
            "credential.surface.Query" => ProxiedServiceSubstitutionSurface.Query,
            "credential.surface.Body" => ProxiedServiceSubstitutionSurface.Body,
            _ => ProxiedServiceSubstitutionSurface.Header
        };
        bool dynamic = v == "credential.dynamic-secret" || v.Contains("dynamicSecret", StringComparison.Ordinal);
        bool Omitted(string field) => v == "ProxiedServiceCredentialInput." + field + ".omitted";
        string? headerName = Omitted("headerName") ? null : "X-SecretKit-Witness";
        string? prefix = v == "ProxiedServiceCredentialInput.headerPrefix.value" ? "Witness " : null;
        string? key = !dynamic && !Omitted("secretKey") || v == "ProxiedServiceCredentialInput.secretKey.value" ?
            fixture.SecretKey : null;
        using SecretMaterial? placeholder = v == "ProxiedServiceCredentialInput.placeholderValue.value" ?
            SecretMaterial.FromText("SK_PLACEHOLDER") : null;
        using var credential = new ProxiedServiceCredentialInput(role,
            dynamic && !Omitted("dynamicSecretField") ? fixture.DynamicSecretField : null,
            dynamic && !Omitted("dynamicSecretName") ? fixture.DynamicSecretName : null,
            headerName, prefix,
            Omitted("headerPurpose") ? null : v == "ProxiedServiceCredentialInput.headerPurpose.Username" ?
                ProxiedServiceHeaderPurpose.Username : ProxiedServiceHeaderPurpose.Password,
            role == ProxiedServiceCredentialRole.CredentialSubstitution && !Omitted("placeholderKey") ? "SK_PLACEHOLDER" : null,
            placeholder, key,
            role == ProxiedServiceCredentialRole.CredentialSubstitution && !Omitted("substitutionSurfaces") ? [surface] : null);
        bool? enabled = v == "ProxiedServiceCreation.isEnabled.false" ? false :
            v == "ProxiedServiceCreation.isEnabled.true" ? true : null;
        using var creation = new ProxiedServiceCreation(c.ProjectId, environment, name, fixture.HostPattern,
            [credential], path, enabled);
        string? id = null;
        ManagementReceipt? createReceipt = null;
        bool DefinitivelyNotCreated() =>
            createReceipt?.Evidence is DispatchEvidence.Rejected or DispatchEvidence.NotDispatched;
        Func<ManagementRequest<ProxiedServiceSummary>> lookup = () =>
            ProxiedServiceAdministrationOperations.GetByName(c.OrganizationId, c.ProjectId, environment, name, path);
        Func<ManagementRequest<ProxiedServiceSummary>> exactLookup = () =>
            ProxiedServiceAdministrationOperations.Get(c.OrganizationId, c.ProjectId, id!);
        async ValueTask<bool> AbsentAsync(SecretOutcome<ProxiedServiceSummary> exact, string? selectedId,
            CancellationToken ct)
        {
            using var selected = exact.IsSuccess ? exact.Value : null;
            if (!AbsenceWitness.Concealed(exact)) return false;
            var listed = await c.ExecuteAsync(
                () => ProxiedServiceAdministrationOperations.List(c.OrganizationId, c.ProjectId, environment, path),
                NativeIdentityRole.Observer, ct);
            using var inventory = listed.IsSuccess ? listed.Value : null;
            return AbsenceWitness.Holds(exact, listed, c.ProjectSlug,
                new AbsenceTarget<ProxiedServiceSummary>(selectedId, name, s => s.Id, s => s.Name));
        }
        c.Cleanup(async ct =>
        {
            if (serviceClear) return true;
            if (id is null && !DefinitivelyNotCreated()) return false;
            var found = await c.ExecuteAsync(lookup, NativeIdentityRole.Observer, ct);
            using var service = found.IsSuccess ? found.Value : null;
            if (AbsenceWitness.Concealed(found))
            {
                var exact = id is null ? found : await c.ExecuteAsync(exactLookup, NativeIdentityRole.Observer, ct);
                return serviceClear = await AbsentAsync(exact, id, ct);
            }
            if (id is null || service is null || service.Id != id || service.HostPattern != fixture.HostPattern)
                return false;
            SecretOutcome<ProxiedServiceSummary> removed = await c.ExecuteAsync(
                () => ProxiedServiceAdministrationOperations.Delete(c.OrganizationId, c.ProjectId, id),
                NativeIdentityRole.Setup, ct);
            using var deleted = removed.IsSuccess ? removed.Value : null;
            if (!removed.IsSuccess && !AbsenceWitness.Concealed(removed)) return false;
            var absent = await c.ExecuteAsync(exactLookup, NativeIdentityRole.Observer, ct);
            return serviceClear = await AbsentAsync(absent, id, ct);
        });
        bool Match(ProxiedServiceSummary service)
        {
            if (service.Name != name || service.HostPattern != fixture.HostPattern ||
                id is not null && service.Id != id) return false;
            if (c.Operation == "Delete") return true;
            if (enabled is not null && (service.IsEnabled is not { IsPresent: true, IsNull: false } ||
                service.IsEnabled.Value != enabled) || service.Credentials is not { IsPresent: true, IsNull: false } ||
                service.Credentials.Value.Count != 1) return false;
            ProxiedServiceCredentialSummary actual = service.Credentials.Value[0];
            static string? Text(ProjectField<string> field) =>
                field is { IsPresent: true, IsNull: false } ? field.Value : null;
            return actual.Role == (role == ProxiedServiceCredentialRole.HeaderRewrite ? "header-rewrite" : "credential-substitution") &&
                (headerName is null || Text(actual.HeaderName) == headerName) && (prefix is null || Text(actual.HeaderPrefix) == prefix) &&
                (Omitted("headerPurpose") || Text(actual.HeaderPurpose) ==
                    (v == "ProxiedServiceCredentialInput.headerPurpose.Username" ? "username" : "password")) &&
                (key is null || Text(actual.SecretKey) == key) &&
                (placeholder is null || actual.PlaceholderValue is { IsPresent: true, IsNull: false } &&
                    SameMaterial(actual.PlaceholderValue.Value, placeholder)) &&
                (role != ProxiedServiceCredentialRole.CredentialSubstitution || Omitted("placeholderKey") ||
                    Text(actual.PlaceholderKey) == "SK_PLACEHOLDER") &&
                (!dynamic || Omitted("dynamicSecretName") || Text(actual.DynamicSecretName) == fixture.DynamicSecretName) &&
                (!dynamic || Omitted("dynamicSecretField") || Text(actual.DynamicSecretField) == fixture.DynamicSecretField) &&
                (role != ProxiedServiceCredentialRole.CredentialSubstitution || Omitted("substitutionSurfaces") ||
                    actual.SubstitutionSurfaces is { IsPresent: true, IsNull: false } &&
                    actual.SubstitutionSurfaces.Value.SequenceEqual([surface.ToString().ToLowerInvariant()]));
        }
        bool Acknowledge(ProxiedServiceSummary service)
        {
            if (createReceipt?.Evidence != DispatchEvidence.Applied || !Match(service)) return false;
            id = service.Id;
            return true;
        }
        serviceClear = false;
        if (c.Operation != "Create")
        {
            using var seeded = await c.NeedAsync(
                () => ProxiedServiceAdministrationOperations.Create(c.OrganizationId, creation),
                NativeIdentityRole.Setup, token, receipt => createReceipt = receipt);
            c.Probe.Contract(Acknowledge(seeded), NativeFailure.MissingPrerequisite);
            if (c.Operation == "Delete")
            {
                using var observed = await c.NeedAsync(lookup, NativeIdentityRole.Observer, token);
                c.Probe.Contract(Match(observed), NativeFailure.MissingPrerequisite);
            }
        }
        async ValueTask<bool> Observe(bool applied, CancellationToken ct)
        {
            if (c.Operation == "Create")
            {
                if (applied && id is null) throw new NativeCaseFailureException("observer-unavailable");
                if (!applied && !DefinitivelyNotCreated()) return false;
            }
            var found = await c.ExecuteAsync(lookup, NativeIdentityRole.Observer, ct);
            using var service = found.IsSuccess ? found.Value : null;
            bool absent = c.Operation == "Create" && !applied || c.Operation == "Delete" && applied;
            if (absent)
            {
                if (!AbsenceWitness.Concealed(found)) return false;
                var exact = id is null ? found : await c.ExecuteAsync(exactLookup, NativeIdentityRole.Observer, ct);
                return await AbsentAsync(exact, id, ct);
            }
            if (id is not { } serviceId || service is null || !Match(service)) return false;
            string challenge = ProjectFamilyContext.FreshName();
            using ProxyBackendFacts allowed = await observer.SendThroughAsync(serviceId, challenge, role, surface,
                c.Environment.Tokens(NativeIdentityRole.Runtime), ct);
            using ProxyBackendFacts denied = await observer.SendThroughAsync(serviceId, challenge, role, surface,
                c.Environment.Tokens(NativeIdentityRole.Denied), ct);
            if (denied.ServiceId != serviceId || denied.Challenge != challenge || denied.Status != SecretErrorCategory.Denied ||
                denied.BackendRequests != 0 || denied.SubstitutedValue is not null) return false;
            if (allowed.ServiceId != serviceId || allowed.Challenge != challenge) return false;
            if (enabled == false)
                return allowed.Status is SecretErrorCategory.Denied or SecretErrorCategory.Absent &&
                    allowed.BackendRequests == 0 && allowed.SubstitutedValue is null;
            bool matched = allowed.Status == null && allowed.BackendRequests == 1 &&
                allowed.ObservedRole == role && allowed.ObservedSurface == surface &&
                (surface != ProxiedServiceSubstitutionSurface.Header || headerName is null || allowed.HeaderName == headerName) &&
                allowed.SubstitutedValue is not null && SameMaterial(allowed.SubstitutedValue, fixture.ExpectedValue, prefix);
            if (matched)
                foreach (string prerequisite in new[] { "selected-runtime-identity", "owned-proxy-agent",
                    "proxy-backend-observer", "proxy-entitlement" })
                    c.Environment.ConfirmPrerequisite(c.Definition.Key.Scope, prerequisite, NativeObservation.Matched);
            return matched;
        }
        if (c.Operation == "List")
            await c.CaseAsync(() => ProxiedServiceAdministrationOperations.List(c.OrganizationId, c.ProjectId, environment, path),
                list => list.ProjectSlug == c.ProjectSlug && list.Services.Count(s => Match(s)) == 1, Observe, token);
        else
        {
            Func<ManagementRequest<ProxiedServiceSummary>> factory = c.Operation switch
            {
                "Create" => () => ProxiedServiceAdministrationOperations.Create(c.OrganizationId, creation),
                "Get" => () => ProxiedServiceAdministrationOperations.Get(c.OrganizationId, c.ProjectId, id!),
                "GetByName" => () => ProxiedServiceAdministrationOperations.GetByName(c.OrganizationId, c.ProjectId, environment, name, path),
                "Delete" => () => ProxiedServiceAdministrationOperations.Delete(c.OrganizationId, c.ProjectId, id!),
                _ => throw new NativeCaseFailureException("contract-mismatch")
            };
            if (c.Operation == "Create")
                await c.CaseAsync(factory, Acknowledge, Observe, token, captureReceipt: receipt => createReceipt = receipt);
            else
                await c.CaseAsync(factory, Match, Observe, token);
        }
    }

    internal static bool SameMaterial(SecretMaterial actual, SecretMaterial expected, string? prefix = null)
    {
        char[] a = actual.ExportCharacters(), e = expected.ExportCharacters();
        try
        {
            ReadOnlySpan<char> value = a;
            if (prefix is not null)
            {
                if (!value.StartsWith(prefix, StringComparison.Ordinal)) return false;
                value = value[prefix.Length..];
            }
            return value.SequenceEqual(e);
        }
        finally { Array.Clear(a); Array.Clear(e); }
    }
}

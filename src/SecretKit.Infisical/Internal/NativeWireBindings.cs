using System.Globalization;
using System.Net.Http.Headers;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Internal;

internal static class NativeWireBindings
{
    // These switches bind protected typed addresses to internal request factories.
    // No caller can choose an endpoint, arbitrary method, raw body or wire request.
    internal static string Boolean(bool value) => value ? "true" : "false";

    internal static HttpRequestMessage BuildNativeRequest(Uri origin, InfisicalNativeAddress address,
        InfisicalNativeOperation operation, byte[]? payload, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        HttpMethod method = operation.Method;
        ByteArrayContent? content = payload is null ? null : new ByteArrayContent(payload);
        if (content is not null) { content.Headers.ContentType = new MediaTypeHeaderValue("application/json"); }
        bool transferred = false;
        try
        {
            HttpRequestMessage request = address switch
            {
                InfisicalEnvironmentAddress environment => BuildEnvironmentRequest(environment, operation, content),
                InfisicalTagAddress tag when operation.Kind == InfisicalNativeOperationKind.Standard => BuildTagRequest(tag, method, content),
                InfisicalFolderAddress folder => BuildFolderRequest(folder, operation, content),
                InfisicalImportAddress import => BuildImportRequest(import, operation, content),
                InfisicalBulkAddress when operation.Kind == InfisicalNativeOperationKind.Standard => method.Method switch
                {
                    "POST" => RuntimeWire.CreateManySecretsV4(content!),
                    "PATCH" => RuntimeWire.UpdateManySecretsV4(content!),
                    "DELETE" => RuntimeWire.DeleteManySecretsV4(content!),
                    _ => throw new InvalidOperationException("Invalid native bulk binding.")
                },
                InfisicalValidationAddress validation => BuildValidationRequest(validation, operation, content),
                _ => throw new InvalidOperationException("Invalid native address binding.")
            };
            Uri uri = request.RequestUri is { } returned ? new Uri(baseUri: origin, relativeUri: returned) :
                throw new InvalidOperationException("Native request has no destination.");
            if (!MatchesOrigin(uri, origin) || request.Method != method)
            {
                request.Dispose();
                throw new InvalidOperationException("Invalid native destination.");
            }
            request.RequestUri = uri;
            transferred = true;
            return request;
        }
        finally
        {
            if (!transferred) { content?.Dispose(); }
        }
    }

    private static bool MatchesOrigin(Uri uri, Uri origin) =>
        uri.Scheme == origin.Scheme && uri.Host == origin.Host && uri.Port == origin.Port &&
        uri.UserInfo.Length == 0 && uri.Fragment.Length == 0;

    private static HttpRequestMessage BuildEnvironmentRequest(InfisicalEnvironmentAddress address,
        InfisicalNativeOperation operation, HttpContent? content) =>
        (operation.Method.Method, operation.Kind) switch
        {
            ("GET", InfisicalNativeOperationKind.Standard) when address.Selection == InfisicalOrganizationSelector.Slug =>
                RuntimeWire.GetEnvironmentBySlug(address.ProjectId, envSlug: address.Selector),
            ("GET", InfisicalNativeOperationKind.Standard) => RuntimeWire.GetEnvironmentById(envId: address.Selector, address.ProjectId),
            ("POST", InfisicalNativeOperationKind.RestoreEnvironment) =>
                RuntimeWire.RestoreEnvironment(address.ProjectId, id: address.Selector),
            ("POST", InfisicalNativeOperationKind.Standard) => RuntimeWire.CreateEnvironment(address.ProjectId, content!),
            ("PATCH", InfisicalNativeOperationKind.Standard) => RuntimeWire.UpdateEnvironment(address.ProjectId, id: address.Selector, content!),
            ("DELETE", InfisicalNativeOperationKind.Standard) => RuntimeWire.DeleteEnvironment(address.ProjectId, id: address.Selector,
                hardDelete: Boolean(operation.HardDelete)),
            _ => throw new InvalidOperationException("Invalid environment binding.")
        };

    private static HttpRequestMessage BuildTagRequest(InfisicalTagAddress address, HttpMethod method,
        HttpContent? content) => method.Method switch
        {
            "GET" when address.Selector is null => RuntimeWire.ListSecretTags(address.ProjectId),
            "GET" when address.Selection == InfisicalOrganizationSelector.Slug =>
                RuntimeWire.GetSecretTagBySlug(address.ProjectId, address.Selector!),
            "GET" => RuntimeWire.GetSecretTagById(address.ProjectId, address.Selector!),
            "POST" => RuntimeWire.CreateSecretTag(address.ProjectId, content!),
            "PATCH" => RuntimeWire.UpdateSecretTag(address.ProjectId, address.Selector!, content!),
            "DELETE" => RuntimeWire.DeleteSecretTag(address.ProjectId, address.Selector!),
            _ => throw new InvalidOperationException("Invalid tag binding.")
        };

    private static HttpRequestMessage BuildFolderRequest(InfisicalFolderAddress address, InfisicalNativeOperation operation,
        HttpContent? content) => (operation.Method.Method, operation.Kind) switch
        {
            ("GET", InfisicalNativeOperationKind.ListFolders) =>
                RuntimeWire.ListSecretFolders(address.ProjectId, address.Environment!,
                    operation.LastSecretModified?.UtcDateTime.ToString("O", CultureInfo.InvariantCulture),
                    address.Folder!, Boolean(operation.Recursive)),
            ("GET", InfisicalNativeOperationKind.Standard) => RuntimeWire.GetSecretFolderById(address.Id!),
            ("POST", InfisicalNativeOperationKind.MoveFolder) => RuntimeWire.MoveSecretFolder(content!),
            ("POST", InfisicalNativeOperationKind.Standard) => RuntimeWire.CreateSecretFolder(content!),
            ("PATCH", InfisicalNativeOperationKind.UpdateFolders) => RuntimeWire.UpdateSecretFoldersBatch(content!),
            ("PATCH", InfisicalNativeOperationKind.Standard) => RuntimeWire.UpdateSecretFolder(address.Id!, content!),
            ("DELETE", InfisicalNativeOperationKind.Standard) => RuntimeWire.DeleteSecretFolder(address.Id ?? address.Name!, content!),
            _ => throw new InvalidOperationException("Invalid folder binding.")
        };

    private static HttpRequestMessage BuildImportRequest(InfisicalImportAddress address, InfisicalNativeOperation operation,
        HttpContent? content) => (operation.Method.Method, operation.Kind) switch
        {
            ("GET", InfisicalNativeOperationKind.ReadImportedSecrets) =>
                RuntimeWire.GetRawSecretsFromImports(address.ProjectId, address.Environment!, address.Folder!),
            ("GET", InfisicalNativeOperationKind.Standard) when address.ImportId is null =>
                RuntimeWire.ListSecretImports(address.ProjectId, address.Environment!, address.Folder!),
            ("GET", InfisicalNativeOperationKind.Standard) => RuntimeWire.GetSecretImport(address.ImportId!),
            ("POST", InfisicalNativeOperationKind.Standard) => RuntimeWire.CreateSecretImport(content!),
            ("PATCH", InfisicalNativeOperationKind.Standard) => RuntimeWire.UpdateSecretImport(address.ImportId!, content!),
            ("DELETE", InfisicalNativeOperationKind.Standard) => RuntimeWire.DeleteSecretImport(address.ImportId!, content!),
            _ => throw new InvalidOperationException("Invalid import binding.")
        };

    private static HttpRequestMessage BuildValidationRequest(InfisicalValidationAddress address, InfisicalNativeOperation operation,
        HttpContent? content)
    {
        if (operation.Method == HttpMethod.Get && operation.Kind == InfisicalNativeOperationKind.ListValidationRules)
        {
            return RuntimeWire.ListSecretValidationRules(address.ProjectId);
        }
        if (operation.Kind != InfisicalNativeOperationKind.Standard)
        {
            throw new InvalidOperationException("Invalid validation binding.");
        }
        return (address.Kind, operation.Method.Method, address.RuleId is null) switch
        {
            (InfisicalValidationKind.StaticSecrets, "GET", true) => RuntimeWire.ListStaticSecretsValidationRules(address.ProjectId),
            (InfisicalValidationKind.StaticSecrets, "GET", false) => RuntimeWire.GetStaticSecretsValidationRule(address.RuleId!),
            (InfisicalValidationKind.StaticSecrets, "POST", _) => RuntimeWire.CreateStaticSecretsValidationRule(content!),
            (InfisicalValidationKind.StaticSecrets, "PATCH", _) => RuntimeWire.UpdateStaticSecretsValidationRule(address.RuleId!, content!),
            (InfisicalValidationKind.StaticSecrets, "DELETE", _) => RuntimeWire.DeleteStaticSecretsValidationRule(address.RuleId!),
            (InfisicalValidationKind.DynamicSecrets, "GET", true) => RuntimeWire.ListDynamicSecretsValidationRules(address.ProjectId),
            (InfisicalValidationKind.DynamicSecrets, "GET", false) => RuntimeWire.GetDynamicSecretsValidationRule(address.RuleId!),
            (InfisicalValidationKind.DynamicSecrets, "POST", _) => RuntimeWire.CreateDynamicSecretsValidationRule(content!),
            (InfisicalValidationKind.DynamicSecrets, "PATCH", _) => RuntimeWire.UpdateDynamicSecretsValidationRule(address.RuleId!, content!),
            (InfisicalValidationKind.DynamicSecrets, "DELETE", _) => RuntimeWire.DeleteDynamicSecretsValidationRule(address.RuleId!),
            (InfisicalValidationKind.SecretRotations, "GET", true) => RuntimeWire.ListSecretRotationsValidationRules(address.ProjectId),
            (InfisicalValidationKind.SecretRotations, "GET", false) => RuntimeWire.GetSecretRotationsValidationRule(address.RuleId!),
            (InfisicalValidationKind.SecretRotations, "POST", _) => RuntimeWire.CreateSecretRotationsValidationRule(content!),
            (InfisicalValidationKind.SecretRotations, "PATCH", _) => RuntimeWire.UpdateSecretRotationsValidationRule(address.RuleId!, content!),
            (InfisicalValidationKind.SecretRotations, "DELETE", _) => RuntimeWire.DeleteSecretRotationsValidationRule(address.RuleId!),
            _ => throw new InvalidOperationException("Invalid validation binding.")
        };
    }

}

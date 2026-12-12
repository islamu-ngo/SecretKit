using Azure.ResourceManager.KeyVault.Models;

namespace SecretKit.AzureKeyVault.Management.Internal;

internal readonly record struct ArmCallTarget(string Path, ArmMethodContract Contract)
{
    internal static ArmCallTarget At(ArmMethodContract contract, ManagementScope scope) =>
        new(scope.ResourceId, contract);

    // Keep the caller's complete SDK-built resource ID as the authority. Take only
    // the child/action suffix from the pinned method, never from a response URL.
    internal static ArmCallTarget Below(ArmMethodContract contract, ManagementScope scope, AccessPolicyUpdateKind? operationKind = null)
    {
        string parent = scope.ResourceId;
        string template = contract.RequestPath;
        if (template.StartsWith("/{scope}/", StringComparison.Ordinal))
        {
            string providerScope = scope is NotificationScope notification ? notification.Vault.ResourceId : parent;
            template = providerScope + template["/{scope}".Length..];
        }

        var suffix = VerifyParent(segments: template.Split('/'), prefix: parent.Split('/'));
        for (int i = 0; i < suffix.Length; i++)
        {
            if (suffix[i] == "{operationKind}" && operationKind is { } kind)
            {
                suffix[i] = Enum.GetName(kind) ?? throw new ControlledTransport.BoundaryException();
                operationKind = null;
            }
            else if (suffix[i].Contains('{')) throw new ControlledTransport.BoundaryException();
        }
        if (operationKind is not null) throw new ControlledTransport.BoundaryException();
        return new(parent + "/" + string.Join('/', suffix), contract);
    }

    private static string[] VerifyParent(string[] segments, string[] prefix)
    {
        if (segments.Length <= prefix.Length) throw new ControlledTransport.BoundaryException();
        for (int i = 0; i < prefix.Length; i++)
        {
            if (!(segments[i].StartsWith('{') && segments[i].EndsWith('}')) &&
                !segments[i].Equals(prefix[i], StringComparison.OrdinalIgnoreCase))
                throw new ControlledTransport.BoundaryException();
        }
        return segments[prefix.Length..];
    }
}

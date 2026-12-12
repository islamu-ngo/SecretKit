using System.Text.Json;

namespace SecretKit.AzureKeyVault.Management.Internal;

internal static class ArmResponse
{
    internal static bool Validate(MemoryStream buffer, ManagementRoute route, ManagementReceipt? receipt,
        ControlledTransport.StatusCheckScope? check)
    {
        // Parse in place and release the document before publishing the response.
        using var document = JsonDocument.Parse(buffer.GetBuffer().AsMemory(start: 0, length: (int)buffer.Length),
            new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 32 });
        var root = document.RootElement;
        if (check is not null && root.TryGetProperty("status", out var state) && state.ValueKind == JsonValueKind.String)
            check.RecordState(ProvisioningState(state.GetString()));

        bool continuation = ValidateContinuation(root, route);
        if (receipt is not null) ValidateMutation(root, receipt, check);
        return continuation;
    }

    private static void ValidateMutation(JsonElement root, ManagementReceipt receipt, ControlledTransport.StatusCheckScope? check)
    {
        if (check is null && RequiresResource(receipt.Operation) && !Matches(root, property: "id", expected: receipt.Scope.ResourceId))
            throw new ControlledTransport.BoundaryException();
        if (receipt.Scope is NotificationScope notification && root.TryGetProperty("id", out _))
            ValidateNotification(root, notification);
        if (check is null && receipt.Operation is
            ManagementMutation.CreateOrUpdateNotification or ManagementMutation.UpdateNotification)
            ValidateNotificationState(root);
    }

    private static NativeProvisioningState ProvisioningState(string? state) => state?.ToLowerInvariant() switch
    {
        "succeeded" => NativeProvisioningState.Succeeded,
        "failed" => NativeProvisioningState.Failed,
        "canceled" or "cancelled" => NativeProvisioningState.Canceled,
        "inprogress" or "running" or "accepted" => NativeProvisioningState.Pending,
        _ => NativeProvisioningState.Unknown
    };

    private static bool ValidateContinuation(JsonElement root, ManagementRoute route)
    {
        if (!root.TryGetProperty("nextLink", out var nextLink) || nextLink.ValueKind == JsonValueKind.Null)
            return false;
        if (!Uri.TryCreate(nextLink.GetString(), UriKind.Absolute, out var next) ||
            !route.Trusted(next) || !route.Revision(next) ||
            !next.AbsolutePath.Equals(route.Path, StringComparison.OrdinalIgnoreCase))
            throw new ControlledTransport.BoundaryException();
        return true;
    }

    private static bool RequiresResource(ManagementMutation operation) => operation is
        ManagementMutation.CreateOrUpdateVault or ManagementMutation.RecoverVault or
        ManagementMutation.UpdateVault or ManagementMutation.UpdatePrivateConnection or
        ManagementMutation.AddAccessPolicy or ManagementMutation.ReplaceAccessPolicy or
        ManagementMutation.RemoveAccessPolicy or ManagementMutation.CreateOrUpdateNotification or
        ManagementMutation.UpdateNotification;

    private static void ValidateNotification(JsonElement root, NotificationScope notification)
    {
        if (!Matches(root, property: "id", expected: notification.ResourceId) || !Matches(root, property: "name", expected: notification.SubscriptionName) ||
            !root.TryGetProperty("properties", out var properties) ||
            !Matches(properties, property: "topic", expected: notification.Vault.ResourceId))
            throw new ControlledTransport.BoundaryException();
    }

    private static bool Matches(JsonElement root, string property, string expected) =>
        root.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String &&
        string.Equals(value.GetString(), expected, StringComparison.OrdinalIgnoreCase);

    private static void ValidateNotificationState(JsonElement root)
    {
        if (!root.TryGetProperty("properties", out var properties) ||
            !properties.TryGetProperty("provisioningState", out var state) ||
            state.ValueKind != JsonValueKind.String ||
            state.GetString()?.ToLowerInvariant() is not
                ("succeeded" or "creating" or "updating" or "accepted" or "running" or "inprogress"))
            throw new ControlledTransport.BoundaryException();
    }
}

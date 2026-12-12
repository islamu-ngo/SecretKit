namespace SecretKit.AzureKeyVault.Management.Internal;

// Authority for the initial SDK request, exact continuation and native status targets.
internal sealed class ManagementRoute(Uri origin, string? path, string? apiVersion)
{
    internal string? Path { get; } = path;
    internal bool RequiresValidation => apiVersion is not null;

    internal bool IsOriginal(Uri uri, string? captured) =>
        (Path is null ? uri.AbsoluteUri.Equals(captured, StringComparison.Ordinal) :
            uri.AbsolutePath.Equals(Path, StringComparison.OrdinalIgnoreCase)) && Revision(uri);

    internal bool Trusted(Uri uri) => uri.IsAbsoluteUri && uri.Scheme == Uri.UriSchemeHttps &&
        uri.Scheme == origin.Scheme && uri.Host.Equals(origin.Host, StringComparison.OrdinalIgnoreCase) &&
        uri.Port == origin.Port &&
        uri.UserInfo.Length == 0 && uri.Fragment.Length == 0;

    internal bool Revision(Uri uri)
    {
        if (apiVersion is null)
        {
            return uri.Query.Length == 0;
        }

        if (uri.Query.Length == 0) return false;
        string? revision = null;
        foreach (string parameter in uri.Query[1..].Split('&'))
        {
            int separator = parameter.IndexOf('=');
            string key = separator < 0 ? parameter : parameter[..separator];
            if (!Uri.UnescapeDataString(key).Equals("api-version", StringComparison.OrdinalIgnoreCase)) continue;
            if (revision is not null || separator < 0 || separator == parameter.Length - 1) return false;
            revision = parameter[(separator + 1)..];
        }
        return revision == apiVersion;
    }

    internal bool AcceptsOperation(Uri candidate, ManagementReceipt receipt, string header, string issued)
    {
        if (!Trusted(candidate) || !Revision(candidate)) return false;
        if (receipt.Scope is not NotificationScope) return IsOperationPath(candidate.AbsolutePath);
        // Only Event Grid DELETE also issues the 2025-02-15 operation URLs.
        return candidate.AbsolutePath.Equals(Path, StringComparison.OrdinalIgnoreCase) ||
            receipt.Operation == ManagementMutation.DeleteNotification && header != "Operation-Location" &&
            IsNotificationOperationTarget(candidate, issued);
    }

    private static bool ValidSegment(string value) =>
        value.Length is >= 1 and <= 50 && value.All(char.IsAsciiLetterOrDigit);

    private bool IsOperationPath(string candidate)
    {
        if (Path is null) return false;
        string[] source = Path.Split('/');
        string[] parts = candidate.Split('/');
        return source.Length > 2 && parts.Length == 9 &&
            parts[1].Equals("subscriptions", StringComparison.OrdinalIgnoreCase) &&
            parts[2].Equals(source[2], StringComparison.OrdinalIgnoreCase) &&
            parts[3].Equals("providers", StringComparison.OrdinalIgnoreCase) &&
            parts[4].Equals("Microsoft.KeyVault", StringComparison.OrdinalIgnoreCase) &&
            parts[5].Equals("locations", StringComparison.OrdinalIgnoreCase) &&
            ValidSegment(parts[6]) && IsOperation(kind: parts[7], id: parts[8]);
    }

    private static bool IsOperation(string kind, string id) =>
        (kind.Equals("operations", StringComparison.OrdinalIgnoreCase) ||
            kind.Equals("operationResults", StringComparison.OrdinalIgnoreCase)) && Guid.TryParse(id, out _);

    private bool IsNotificationOperationTarget(Uri candidate, string issued)
    {
        if (Path is null || candidate.AbsoluteUri != issued || issued.Contains('%') ||
            candidate.Query != $"?api-version={apiVersion}")
            return false;
        string[] parts = candidate.AbsolutePath.Split('/');
        return parts.Length == 13 && parts.Take(5).SequenceEqual(Path.Split('/').Take(5), StringComparer.OrdinalIgnoreCase) &&
            parts[5].Equals("providers", StringComparison.OrdinalIgnoreCase) &&
            parts[6].Equals("Microsoft.EventGrid", StringComparison.OrdinalIgnoreCase) &&
            IsNotificationOperation(parts);
    }

    private static bool IsNotificationOperation(string[] parts) =>
        parts[7] == "locations" && ValidSegment(parts[8]) &&
        (parts[9] == "operationResults" && Guid.TryParseExact(input: parts[10], format: "D", out _) &&
            ValidSegment(parts[11]) && parts[12] == "default" ||
         parts[9] == "operationStatus" && parts[10] == "default" &&
            parts[11] == "operationId" && Guid.TryParseExact(input: parts[12], format: "D", out _));
}

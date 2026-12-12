namespace SecretKit.Infisical.Internal.Transport;

// Expected coordinates come from the typed operation, never from the request builder.
internal sealed class InfisicalNativeRequestIntent
{
    private readonly HttpMethod _method;
    private readonly string _escapedPath;
    private readonly KeyValuePair<string, string>[] _query;

    internal InfisicalNativeRequestIntent(HttpMethod method, string escapedPath,
        IReadOnlyDictionary<string, string>? query = null)
    {
        _method = method;
        _escapedPath = escapedPath;
        _query = query?.ToArray() ?? [];
    }

    // The caller owns request/content disposal on either outcome.
    internal bool TryBind(HttpRequestMessage request, Uri origin)
    {
        if (!MatchesIntent(request) || !ValidOrigin(origin) ||
            request.RequestUri is not { } selected ||
            !TryCoordinates(selected, path: out string path, query: out string query) ||
            path != _escapedPath)
            return false;

        if (!Uri.TryCreate(baseUri: origin, relativeUri: selected, result: out Uri? absolute) ||
            !MatchesDestination(absolute, origin) || !MatchesQuery(query))
            return false;

        request.RequestUri = absolute;
        return true;
    }

    private bool MatchesIntent(HttpRequestMessage request) =>
        _method is not null && request.Method == _method && ValidPath(_escapedPath);

    private static bool ValidOrigin(Uri origin) =>
        origin.IsAbsoluteUri && origin.Scheme is "https" or "http" && origin.UserInfo.Length == 0 &&
        TryCoordinates(origin, path: out string path, query: out string query) && path == "/" && query.Length == 0 &&
        origin.Query.Length == 0;

    private bool MatchesDestination(Uri absolute, Uri origin) =>
        absolute.Scheme == origin.Scheme && absolute.Host == origin.Host && absolute.Port == origin.Port &&
        absolute.UserInfo.Length == 0 && absolute.Fragment.Length == 0 && absolute.AbsolutePath == _escapedPath;

    private bool MatchesQuery(string query)
    {
        var expected = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var pair in _query)
        {
            if (string.IsNullOrEmpty(pair.Key) || pair.Key.Any(char.IsControl) ||
                pair.Value is null || pair.Value.Any(char.IsControl) ||
                !expected.TryAdd(pair.Key, pair.Value))
                return false;
        }
        return MatchesComponents(query, expected);
    }

    private static bool MatchesComponents(string query, Dictionary<string, string> expected)
    {
        if (query.Length == 0) return expected.Count == 0;
        foreach (string component in query.Split('&'))
        {
            string[] pair = component.Split('=', 2);
            if (pair.Length != 2)
                return false;
            // Removing each expected name rejects both duplicates and unselected fields.
            if (!expected.Remove(key: Uri.UnescapeDataString(pair[0]), value: out string? value) ||
                value != Uri.UnescapeDataString(pair[1]))
                return false;
        }
        return expected.Count == 0;
    }

    private static bool TryCoordinates(Uri uri, out string path, out string query)
    {
        path = query = "";
        string original = uri.OriginalString;
        if (!ValidOriginalString(uri) || !TryPathStart(uri, out int start))
            return false;

        int queryStart = original.IndexOf('?', start);
        path = queryStart < 0 ? original[start..] : original[start..queryStart];
        if (!path.StartsWith('/'))
            path = "/" + path;
        query = queryStart < 0 ? "" : original[(queryStart + 1)..];
        return true;
    }

    private static bool ValidOriginalString(Uri uri)
    {
        string original = uri.OriginalString;
        return uri.IsWellFormedOriginalString() && !original.Contains('#') && !original.Contains('\\') &&
            !original.Any(char.IsControl) && ValidEscapes(original);
    }

    private static bool TryPathStart(Uri uri, out int start)
    {
        start = 0;
        string original = uri.OriginalString;
        if (uri.IsAbsoluteUri)
        {
            int separator = original.IndexOf("://", StringComparison.Ordinal);
            if (separator < 0)
                return false;
            int authorityStart = separator + 3;
            start = original.IndexOfAny(['/', '?'], authorityStart);
            int authorityEnd = start < 0 ? original.Length : start;
            if (original.AsSpan(start: authorityStart, length: authorityEnd - authorityStart).Contains('@'))
                return false;
            if (start < 0)
                start = original.Length;
        }
        else if (original.StartsWith("//", StringComparison.Ordinal))
            return false;

        return true;
    }

    private static bool ValidPath(string path)
    {
        if (string.IsNullOrEmpty(path) || !path.StartsWith('/') ||
            path.StartsWith("//", StringComparison.Ordinal) || path.Contains('?') || path.Contains('#') ||
            path.Contains('\\') || !ValidEscapes(path))
            return false;
        return path.Split('/').All(ValidSegment);
    }

    private static bool ValidSegment(string segment)
    {
        string decoded = Uri.UnescapeDataString(segment);
        return !decoded.Any(char.IsControl) && !decoded.Contains('\\') &&
            !decoded.Split('/').Any(part => part is "." or "..") &&
            Uri.EscapeDataString(decoded) == segment;
    }

    private static bool ValidEscapes(string value)
    {
        for (int index = 0; index < value.Length; index++)
        {
            if (value[index] != '%')
                continue;
            if (index + 2 >= value.Length || !Uri.IsHexDigit(value[index + 1]) ||
                !Uri.IsHexDigit(value[index + 2]))
                return false;
            index += 2;
        }
        return true;
    }
}

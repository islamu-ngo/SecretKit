internal static class ManagementDescriptorTemplate
{
    internal const string Source = """

        internal enum ManagementDescriptorReadPolicy
        {
            BoundedJson,
            Acknowledgement,
            NoContent
        }

        internal sealed class ManagementDescriptor<TProjection, TWire>(
            string wireId, string grantOperationId, HttpMethod method, string pathTemplate,
            int successStatus, ManagementDescriptorReadPolicy readPolicy, string[] repeatedQueryKeys)
            where TProjection : notnull where TWire : class, IWireResponse
        {
            private readonly string[] _segments = pathTemplate.Split('/');
            internal string WireId { get; } = wireId;
            internal string GrantOperationId { get; } = grantOperationId;
            internal HttpMethod Method { get; } = method;
            internal string PathTemplate { get; } = pathTemplate;
            internal int SuccessStatus { get; } = successStatus;
            internal ManagementDescriptorReadPolicy ReadPolicy { get; } = readPolicy;
            internal bool IsMutation => ReadPolicy != ManagementDescriptorReadPolicy.BoundedJson;
            internal IReadOnlyList<string> RepeatedQueryKeys { get; } = Array.AsReadOnly(repeatedQueryKeys);

            // This does not substitute for the independent exact path/query check
            // against the built wire request. It checks the fixed descriptor shape.
            internal void VerifyRoute(string checkedPath)
            {
                var route = checkedPath.AsSpan();
                int queryStart = route.IndexOf('?');
                if (queryStart >= 0) route = route[..queryStart];
                int position = 0;
                foreach (var range in route.Split('/'))
                {
                    if (position == _segments.Length) throw RouteMismatch();
                    string template = _segments[position++];
                    var segment = route[range];
                    if (!template.StartsWith('{'))
                    {
                        if (!segment.SequenceEqual(template)) throw RouteMismatch();
                    }
                    else if (!IsEscapedSegment(segment)) throw RouteMismatch();
                }
                if (position != _segments.Length) throw RouteMismatch();
            }

            private static bool IsEscapedSegment(ReadOnlySpan<char> segment)
            {
                if (segment.IsEmpty || segment.SequenceEqual(".") || segment.SequenceEqual("..")) return false;
                for (int i = 0; i < segment.Length; i++)
                {
                    char c = segment[i];
                    if (char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or '~') continue;
                    if (c != '%' || i + 2 >= segment.Length ||
                        !char.IsAsciiHexDigit(segment[i + 1]) || !char.IsAsciiHexDigit(segment[i + 2])) return false;
                    i += 2;
                }
                return true;
            }

            private static InvalidOperationException RouteMismatch() =>
                new("Checked request path does not match the generated management route.");
        }

        """;
}

using System.Text;
using System.Text.Json;

namespace SecretKit.Release;

internal static class SelectionValidation
{
    internal static string Key(VerificationHost rule) =>
        FormattableString.Invariant($"{rule.Name}:{rule.Filter}:{rule.Minimum}");

    internal static void Validate(VerificationHost rule, ReadOnlyMemory<byte> output, string expected)
    {
        const string invalid = "verification-discovery";
        try
        {
            using JsonDocument document = JsonDocument.Parse(output,
                new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 16 });
            JsonElement root = document.RootElement;
            Guard.Require(root.GetProperty("schemaVersion").GetInt32() == 1, invalid);
            JsonElement tests = root.GetProperty("tests");
            Guard.Require(rule.Minimum > 0 && tests.GetArrayLength() >= rule.Minimum, invalid);

            var rows = new List<string>();
            var identities = new HashSet<string>(StringComparer.Ordinal);
            foreach (JsonElement test in tests.EnumerateArray())
            {
                JsonElement type = test.GetProperty("type");
                string suite = Value(type, "typeName");
                string method = Value(type, "methodName");
                string uid = Value(test, "uid");
                Guard.Require(Value(type, "assemblyFullName").Split(',')[0] == rule.Name &&
                    Value(type, "namespace") == rule.Name && identities.Add(uid), invalid);

                // Display text and source paths are neither stable identities nor safe diagnostics.
                string row = Convert.ToBase64String(Encoding.UTF8.GetBytes(uid));
                rows.Add($"{suite}\t{method}\t{row}\n");
            }
            string digest = Manifest.Hash(Encoding.UTF8.GetBytes(string.Concat(rows.Order(StringComparer.Ordinal))));
            Guard.Require(digest == expected, invalid);
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException
            or FormatException or KeyNotFoundException)
        {
            throw new ReleaseException(invalid);
        }

        static string Value(JsonElement item, string property)
        {
            string? value = item.GetProperty(property).GetString();
            Guard.Require(!string.IsNullOrWhiteSpace(value) && !value.Any(char.IsControl), invalid);
            return value!;
        }
    }

    internal static async Task RunApprovedAsync(IEnumerable<VerificationHost> rules,
        Func<VerificationHost, CancellationToken, Task<byte[]>> discover,
        Func<VerificationHost, CancellationToken, Task> execute, Action verify,
        IReadOnlyDictionary<string, string> expected, CancellationToken cancellationToken)
    {
        VerificationHost[] batch = rules.ToArray();
        Guard.Require(batch.Length > 0 && batch.Distinct().Count() == batch.Length, "verification-batch");
        var options = new ParallelOptions { MaxDegreeOfParallelism = 2, CancellationToken = cancellationToken };
        await Parallel.ForEachAsync(batch, options, async (rule, token) =>
        {
            string digest = expected[Key(rule)];
            Validate(rule, await discover(rule, token), digest);
        });
        verify();
        await Parallel.ForEachAsync(batch, options, async (rule, token) => await execute(rule, token));
        verify();
    }
}

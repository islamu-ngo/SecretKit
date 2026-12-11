using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecretKit.Infisical.Management.Internal.Access;

internal static class RolePermissionWire
{
    internal static void Text(string value, int maximum, bool allowEmpty = false)
    {
        ArgumentNullException.ThrowIfNull(value);
        if ((!allowEmpty && value.Length == 0) || value.Length > maximum || value.Any(char.IsControl))
            throw new ArgumentException("Invalid protected role input.");
    }

    internal static string[] CopyStrings(IReadOnlyList<string> values)
    {
        string[] copy = values.Take(101).ToArray();
        if (copy.Length > 100) throw new ArgumentException("Invalid role condition budget.");
        foreach (string value in copy) Text(value, 1024);
        return copy;
    }

    internal static string Name<T>(T value) where T : struct, Enum
    {
        if (!Enum.IsDefined(value)) throw new ArgumentOutOfRangeException(nameof(value));
        string name = value.ToString();
        if (name is "DescribeSecret" or "ReadValue") return char.ToLowerInvariant(name[0]) + name[1..];
        var result = new StringBuilder();
        for (int i = 0; i < name.Length; i++)
        {
            if (i > 0 && char.IsUpper(name[i])) result.Append('-');
            result.Append(char.ToLowerInvariant(name[i]));
        }
        return result.ToString();
    }

    internal static string[] Actions<T>(IReadOnlyList<T> actions, string allowed) where T : struct, Enum
    {
        ArgumentNullException.ThrowIfNull(actions);
        T[] copy = actions.Take(101).ToArray();
        if (copy.Length is < 1 or > 100) throw new ArgumentException("Invalid role action budget.");
        string[] result = copy.Select(Name).ToArray();
        string[] permitted = allowed.Split(' ');
        if (result.Any(action => !permitted.Contains(action, StringComparer.Ordinal)))
            throw new ArgumentException("An action is outside its selected subject domain.");
        return result;
    }

    internal static RoleCondition[]? Conditions(IReadOnlyList<RoleCondition>? values, RoleConditionField[] allowed,
        ProjectRoleSubject? project = null)
    {
        if (values is null) return null;
        RoleCondition[] copy = values.Take(21).ToArray();
        if (allowed.Length == 0 || copy.Length > 20 ||
            copy.Any(value => value is null) || copy.Select(value => value.Field).Distinct().Count() != copy.Length)
            throw new ArgumentException("Invalid role condition selection.");
        foreach (RoleCondition value in copy)
        {
            if (!allowed.Contains(value.Field)) throw new ArgumentException("A condition is outside its selected subject domain.");
            bool glob = value.Field is not (RoleConditionField.ConnectionId or RoleConditionField.EventType or
                RoleConditionField.IdentityId or RoleConditionField.AssignableRole) &&
                !(project == ProjectRoleSubject.SecretFolders && value.Field == RoleConditionField.Environment);
            if (value.Clause.HasGlob && !glob || value.Clause.HasNotEqual && project == ProjectRoleSubject.PkiSubscribers)
                throw new ArgumentException("A comparison is not supported for this subject field.");
        }
        return copy;
    }

    internal static void Strings(Utf8JsonWriter writer, string field, IReadOnlyList<string> values)
    {
        writer.WriteStartArray(field);
        foreach (string value in values) writer.WriteStringValue(value);
        writer.WriteEndArray();
    }

    internal static void Write(Utf8JsonWriter writer, string subject, string[] actions, bool scalar,
        bool? inverted, RoleCondition[]? conditions, RoleSecretTags? tags, RoleMetadataMatch? metadata)
    {
        writer.WriteStartObject();
        writer.WriteString("subject", subject);
        if (scalar) writer.WriteString("action", actions[0]);
        else Strings(writer, "action", actions);
        if (inverted is { } deny) writer.WriteBoolean("inverted", deny);
        if (conditions is not null || tags is not null || metadata is not null)
        {
            writer.WriteStartObject("conditions");
            foreach (RoleCondition condition in conditions ?? [])
            {
                string name = condition.Field.ToString();
                writer.WritePropertyName(char.ToLowerInvariant(name[0]) + name[1..]);
                condition.Clause.Write(writer);
            }
            tags?.Write(writer);
            metadata?.Write(writer);
            writer.WriteEndObject();
        }
        writer.WriteEndObject();
    }
}

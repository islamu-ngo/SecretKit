using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Infisical.Management.Internal.Transport;

namespace SecretKit.Infisical.Management.Internal.Access;

internal enum RoleActionShape { Array, Scalar }

internal static class RolePermissionWire
{
    internal static void Text(string value, int maximum, bool allowEmpty = false)
    {
        ArgumentNullException.ThrowIfNull(value);
        if ((!allowEmpty && value.Length == 0) || value.Length > maximum || !ManagementJson.IsValidText(value))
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

    internal static T[] Actions<T>(IReadOnlyList<T> actions, ReadOnlySpan<T> allowed) where T : struct, Enum
    {
        ArgumentNullException.ThrowIfNull(actions);
        T[] copy = actions.Take(101).ToArray();
        if (copy.Length is < 1 or > 100) throw new ArgumentException("Invalid role action budget.");
        foreach (T action in copy)
        {
            if (!Enum.IsDefined(action)) throw new ArgumentOutOfRangeException(nameof(actions));
            if (!allowed.Contains(action, EqualityComparer<T>.Default))
                throw new ArgumentException("An action is outside its selected subject domain.");
        }
        return copy;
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
            CheckComparison(value, project);
        }
        return copy;
    }

    private static void CheckComparison(RoleCondition value, ProjectRoleSubject? project)
    {
        bool glob = value.Field is not (RoleConditionField.ConnectionId or RoleConditionField.EventType or
            RoleConditionField.IdentityId or RoleConditionField.AssignableRole) &&
            !(project == ProjectRoleSubject.SecretFolders && value.Field == RoleConditionField.Environment);
        if (value.Clause.HasGlob && !glob || value.Clause.HasNotEqual && project == ProjectRoleSubject.PkiSubscribers)
            throw new ArgumentException("A comparison is not supported for this subject field.");
    }

    internal static void Strings(Utf8JsonWriter writer, string field, IReadOnlyList<string> values)
    {
        writer.WriteStartArray(field);
        foreach (string value in values) writer.WriteStringValue(value);
        writer.WriteEndArray();
    }

    internal static void WriteActions<T>(Utf8JsonWriter writer, string field, T[] actions) where T : struct, Enum
    {
        writer.WriteStartArray(field);
        foreach (T action in actions) writer.WriteStringValue(Name(action));
        writer.WriteEndArray();
    }

    internal static void Write<TSubject, TAction>(Utf8JsonWriter writer, TSubject subject, TAction[] actions, RoleActionShape shape,
        bool? inverted, RoleCondition[]? conditions, RoleSecretTags? tags, RoleMetadataMatch? metadata)
        where TSubject : struct, Enum
        where TAction : struct, Enum
    {
        writer.WriteStartObject();
        writer.WriteString(propertyName: "subject", value: Name(subject));
        if (shape == RoleActionShape.Scalar) writer.WriteString(propertyName: "action", value: Name(actions[0]));
        else WriteActions(writer, "action", actions);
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

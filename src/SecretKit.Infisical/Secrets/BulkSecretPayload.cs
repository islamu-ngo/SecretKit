using System.Text.Json;
using SecretKit.Core;

namespace SecretKit.Infisical.Internal.Secrets;

internal static class BulkSecretPayload
{
    internal static Func<int, SecretOutcome<byte[]>> Serialize(InfisicalBulkAddress address, InfisicalBulkSecret[] owned,
        SecretMaterial?[] copiedMaterials, HttpMethod method, InfisicalBulkUpdateMode mode) =>
        maximum =>
        {
            try
            {
                return InfisicalOperationBudget.Serialize(writer =>
                {
                    writer.WriteStartObject();
                    writer.WriteString(propertyName: "projectId", value: address.ProjectId);
                    writer.WriteString(propertyName: "environment", value: address.Environment);
                    writer.WriteString(propertyName: "secretPath", value: address.Folder);
                    writer.WriteStartArray("secrets");
                    for (int index = 0; index < owned.Length; index++)
                    {
                        WriteBulkSecretItem(writer, owned[index], copiedMaterials[index], method);
                    }
                    writer.WriteEndArray();
                    if (method == HttpMethod.Patch)
                    {
                        writer.WriteString(propertyName: "mode", value: mode switch
                        {
                            InfisicalBulkUpdateMode.Ignore => "ignore",
                            InfisicalBulkUpdateMode.Upsert => "upsert",
                            _ => "failOnNotFound"
                        });
                    }
                    writer.WriteEndObject();
                }, maximum);
            }
            finally
            {
                DisposeMaterials(copiedMaterials);
            }
        };

    private static void WriteBulkSecretItem(Utf8JsonWriter writer, InfisicalBulkSecret input,
        SecretMaterial? material, HttpMethod method)
    {
        writer.WriteStartObject();
        writer.WriteString(propertyName: "secretKey", value: input.Key);
        material?.Use(writer, static (chars, w) => w.WriteString("secretValue", chars));
        if (method == HttpMethod.Delete)
        {
            writer.WriteString(propertyName: "type", value: input.Type == InfisicalSecretType.Shared ? "shared" : "personal");
        }
        InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "newSecretName", value: input.NewName);
        InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "secretComment", value: input.Comment);
        WriteMetadata(writer, input);
        InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "secretPath", value: input.SecretPath);
        if (input.SkipMultilineEncoding is { } skip) writer.WriteBoolean("skipMultilineEncoding", skip);
        WriteReminder(writer, input);
        if (input.CreationMetadata is not null)
        {
            writer.WriteStartObject("metadata");
            foreach (KeyValuePair<string, string> pair in input.CreationMetadata)
                writer.WriteString(propertyName: pair.Key, pair.Value);
            writer.WriteEndObject();
        }
        writer.WriteEndObject();
    }

    private static void WriteMetadata(Utf8JsonWriter writer, InfisicalBulkSecret input)
    {
        if (input.Metadata is not null)
        {
            writer.WriteStartArray("secretMetadata");
            foreach (InfisicalSecretMetadata item in input.Metadata)
            {
                writer.WriteStartObject();
                writer.WriteString(propertyName: "key", value: item.Key);
                writer.WriteBoolean("isEncrypted", item.IsEncrypted);
                InfisicalOperationBudget.WriteStringIfNotNull(writer, propertyName: "value", item.Value);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
        }
        if (input.TagIds is not null)
        {
            writer.WriteStartArray("tagIds");
            foreach (string tagId in input.TagIds) writer.WriteStringValue(tagId);
            writer.WriteEndArray();
        }
    }

    private static void WriteReminder(Utf8JsonWriter writer, InfisicalBulkSecret input)
    {
        if (input.ReminderNote is not null || input.ClearReminder.HasFlag(InfisicalReminderClearFields.Note)) writer.WriteString(propertyName: "secretReminderNote", value: input.ReminderNote);
        if (input.ReminderRepeatDays is not null || input.ClearReminder.HasFlag(InfisicalReminderClearFields.RepeatDays))
        {
            if (input.ReminderRepeatDays is { } days) writer.WriteNumber("secretReminderRepeatDays", days);
            else writer.WriteNull("secretReminderRepeatDays");
        }
    }

    internal static void DisposeMaterials(SecretMaterial?[] copiedMaterials)
    {
        foreach (SecretMaterial? material in copiedMaterials) material?.Dispose();
    }
}

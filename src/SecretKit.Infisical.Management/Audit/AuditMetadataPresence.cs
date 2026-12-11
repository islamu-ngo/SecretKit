using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Audit;

[JsonConverter(typeof(AuditMetadataPresence.Reader))]
internal readonly struct AuditMetadataPresence
{
    internal sealed class Reader : JsonConverter<AuditMetadataPresence>
    {
        public override AuditMetadataPresence Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
        { reader.Skip(); return default; }
        public override void Write(Utf8JsonWriter writer, AuditMetadataPresence value, JsonSerializerOptions options) =>
            throw new NotSupportedException();
    }
}

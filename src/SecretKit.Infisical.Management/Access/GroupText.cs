using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Identities;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management.Internal.Access;

internal static class GroupText
{
    internal static string? Optional(WireOptional<string> value) => value.HasValue ? CloudAuthJson.Text(value.Value) : null;
    internal static void Compare(string? actual, string? expected)
    {
        if (expected is null) return;
        if (actual is null) throw new ManagementContractException(SecretErrorCode.Unknown);
        if (actual != expected) throw new ManagementContractException(SecretErrorCode.Invalid);
    }
}

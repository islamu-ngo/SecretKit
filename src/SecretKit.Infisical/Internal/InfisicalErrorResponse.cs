using System.Globalization;
using System.Net;
using System.Text.Json;
using SecretKit.Core;
using SecretKit.Internal;

namespace SecretKit.Infisical;

/// <summary>Projects an Infisical error body into closed failure metadata without retaining its message or details.</summary>
public static class InfisicalErrorResponse
{
    /// <summary>Enriches a classified HTTP failure with closed provider evidence and protected correlation.</summary>
    /// <remarks>The caller owns and bounds the JSON body. Invalid or mismatched envelopes preserve the supplied
    /// fallback. Provider details cannot change its category, and timing advice does not authorize replay.</remarks>
    public static SecretError Project(JsonElement root, HttpStatusCode statusCode, SecretError fallback)
    {
        ArgumentNullException.ThrowIfNull(fallback);
        if (!TryReadEnvelope(root, statusCode, out var error, out var correlation, out var advice)) return fallback;

        SecretErrorCode code = (fallback.Code, (int)statusCode, error) switch
        {
            (SecretErrorCode.Invalid, 400, "BadRequest") or
            (SecretErrorCode.Invalid, 422, "ValidationFailure") => SecretErrorCode.ValidationFailed,
            (SecretErrorCode.Denied, 401, "UnauthorizedError") => SecretErrorCode.AuthenticationRejected,
            (SecretErrorCode.Denied, 403, "PermissionDenied" or "ForbiddenError") => SecretErrorCode.PermissionDenied,
            _ => fallback.Code
        };
        advice = fallback.RetryAfter ?? (code == SecretErrorCode.Throttled ? advice : null);
        correlation ??= fallback.CorrelationId;
        return code == fallback.Code && advice == fallback.RetryAfter && ReferenceEquals(correlation, fallback.CorrelationId)
            ? fallback : new SecretError(code, advice, correlation);
    }

    private static bool TryReadEnvelope(JsonElement root, HttpStatusCode statusCode,
        out string? error, out SecretCorrelationId? correlation, out TimeSpan? advice)
    {
        error = null;
        correlation = null;
        advice = null;
        if (!ValidEnvelope(root, statusCode)) return false;
        error = root.TryGetProperty("error", out JsonElement errorField) ? errorField.GetString() : null;
        root.TryGetProperty("message", out JsonElement message);
        if (message.ValueKind == JsonValueKind.Array &&
            (error != "ValidationFailure" || (int)statusCode != 422))
            return false;
        if (root.TryGetProperty("reqId", out JsonElement identifier))
        {
            _ = SecretCorrelationId.TryCreate(identifier.GetString(), out correlation);
        }
        if (statusCode == HttpStatusCode.TooManyRequests && message.ValueKind == JsonValueKind.String)
            advice = BodyAdvice(message.GetString()!);
        return true;
    }

    private static bool ValidEnvelope(JsonElement root, HttpStatusCode statusCode)
    {
        if (root.ValueKind != JsonValueKind.Object) return false;
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonProperty property in root.EnumerateObject())
        {
            if (!names.Add(property.Name) || !ValidProperty(property, statusCode)) return false;
        }
        return true;
    }

    private static bool ValidProperty(JsonProperty property, HttpStatusCode statusCode) =>
        property.Name switch
        {
            "reqId" or "error" => property.Value.ValueKind == JsonValueKind.String,
            "statusCode" => property.Value.ValueKind == JsonValueKind.Number &&
                property.Value.TryGetInt32(out int code) && code == (int)statusCode,
            "message" => property.Value.ValueKind is JsonValueKind.String or JsonValueKind.Array,
            _ => true
        };

    private static TimeSpan? BodyAdvice(string message)
    {
        const string prefix = "Rate limit exceeded. Please try again in ";
        const string suffix = " seconds";
        if (!message.StartsWith(prefix, StringComparison.Ordinal) ||
            !message.EndsWith(suffix, StringComparison.Ordinal)) return null;
        ReadOnlySpan<char> number = message.AsSpan(start: prefix.Length, length: message.Length - prefix.Length - suffix.Length);
        if (number.IsEmpty || !long.TryParse(number, NumberStyles.None, CultureInfo.InvariantCulture, out long seconds))
            return null;
        return TimeSpan.FromSeconds(Math.Min(val1: seconds, val2: 86400));
    }
}

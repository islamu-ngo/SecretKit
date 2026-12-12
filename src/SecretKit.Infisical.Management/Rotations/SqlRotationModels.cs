using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using SecretKit.Core;
using SecretKit.Infisical.Management.Internal.Rotations;
using SecretKit.Infisical.Management.Internal.Transport;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>A supplied nullable SQL rotation description; no wrapper means omission.</summary>
public sealed class SqlRotationNullableText
{
    /// <summary>Captures a bounded description; a null value explicitly sends JSON null rather than omitting the wrapper.</summary>
    public SqlRotationNullableText(string? value)
    {
        if (value?.Length > 16384) throw new ArgumentException("Invalid SQL rotation text budget.");
        Value = value;
    }
    /// <summary>Gets the explicit description value, including null.</summary>
    [JsonIgnore] public string? Value { get; }
    /// <summary>Returns a marker without description text.</summary>
    public override string ToString() => "[SqlRotationNullableText]";
}

/// <summary>Published numeric password requirements across SQL rotation dialects; fractional numbers are preserved.</summary>
/// <remarks>Unknown response fields in the requirements or required counts fail closed as Unknown.</remarks>
public sealed class SqlRotationPasswordRequirements
{
    /// <summary>Captures native numeric password requirements without rounding fractional values.</summary>
    public SqlRotationPasswordRequirements(double length, double digits, double lowercase,
        double symbols, double uppercase, string? allowedSymbols = null)
    {
        SqlSecretRotationShared.Validate(length, digits, lowercase, symbols, uppercase, allowedSymbols);
        Length = length;
        Digits = digits;
        Lowercase = lowercase;
        Symbols = symbols;
        Uppercase = uppercase;
        AllowedSymbols = allowedSymbols;
    }
    internal SqlRotationPasswordRequirements(SqlRotationWire value)
    {
        (Length, Digits, Lowercase, Symbols, Uppercase, AllowedSymbols) = SqlSecretRotationShared.Read(value);
    }
    /// <summary>Gets the native requested password length.</summary>
    [JsonIgnore] public double Length { get; }
    /// <summary>Gets the required digit count.</summary>
    [JsonIgnore] public double Digits { get; }
    /// <summary>Gets the required lowercase-character count.</summary>
    [JsonIgnore] public double Lowercase { get; }
    /// <summary>Gets the required symbol count.</summary>
    [JsonIgnore] public double Symbols { get; }
    /// <summary>Gets the required uppercase-character count.</summary>
    [JsonIgnore] public double Uppercase { get; }
    /// <summary>Gets allowed symbol text, or null when omitted.</summary>
    [JsonIgnore] public string? AllowedSymbols { get; }
    internal void Write(Utf8JsonWriter writer) =>
        SqlSecretRotationShared.Write(writer, Length, Digits, Lowercase, Symbols, Uppercase, AllowedSymbols);
    /// <summary>Returns a marker without password-generation settings.</summary>
    public override string ToString() => "[SqlRotationPasswordRequirements]";
}

/// <summary>Native UTC rotation time fields shared across SQL rotation dialects; numeric values are preserved.</summary>
public sealed class SqlRotationTime
{
    /// <summary>Captures hours from 0 through 23 and minutes from 0 through 59.</summary>
    public SqlRotationTime(double hours, double minutes)
    {
        SqlSecretRotationShared.InputNumber(value: hours, minimum: 0, maximum: 23);
        SqlSecretRotationShared.InputNumber(value: minutes, minimum: 0, maximum: 59);
        Hours = hours;
        Minutes = minutes;
    }
    internal SqlRotationTime(SqlRotationWire value, bool strictFields = false)
    {
        if (strictFields) value.RequireClosed();
        Hours = SqlSecretRotationShared.Number(value.Hours, minimum: 0, maximum: 23);
        Minutes = SqlSecretRotationShared.Number(value.Minutes, minimum: 0, maximum: 59);
    }
    /// <summary>Gets the native UTC hour value.</summary>
    [JsonIgnore] public double Hours { get; }
    /// <summary>Gets the native UTC minute value.</summary>
    [JsonIgnore] public double Minutes { get; }
    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject("rotateAtUtc");
        writer.WriteNumber("hours", Hours);
        writer.WriteNumber("minutes", Minutes);
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without schedule details.</summary>
    public override string ToString() => "[SqlRotationTime]";
}

/// <summary>Destination secret key mapping shared across SQL rotation dialects, not generated credentials.</summary>
public sealed class SqlRotationSecretsMapping
{
    /// <summary>Captures destination secret key names, not username or password values.</summary>
    public SqlRotationSecretsMapping(string username, string password)
    {
        ManagementJson.Text(username, 16384);
        ManagementJson.Text(password, 16384);
        Username = username;
        Password = password;
    }
    internal SqlRotationSecretsMapping(SqlRotationWire value, bool allowEmptyTemplateKeys = false)
    {
        value.RequireClosed();
        Username = allowEmptyTemplateKeys ? value.Username.Required : SqlSecretRotationShared.Nonempty(value.Username);
        Password = allowEmptyTemplateKeys ? value.Password.Required : SqlSecretRotationShared.Nonempty(value.Password);
    }
    /// <summary>Gets the destination key name for generated usernames.</summary>
    [JsonIgnore] public string Username { get; }
    /// <summary>Gets the destination key name for generated passwords.</summary>
    [JsonIgnore] public string Password { get; }
    internal void Write(Utf8JsonWriter writer)
    {
        writer.WriteStartObject("secretsMapping");
        writer.WriteString(propertyName: "username", value: Username);
        writer.WriteString(propertyName: "password", value: Password);
        writer.WriteEndObject();
    }
    /// <summary>Returns a marker without secret key mappings.</summary>
    public override string ToString() => "[SqlRotationSecretsMapping]";
}

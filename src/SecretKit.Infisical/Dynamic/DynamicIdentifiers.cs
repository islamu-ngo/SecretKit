namespace SecretKit.Infisical.Internal.Dynamic;

internal sealed record DynamicDefinitionName
{
    private const int MaximumLength = 64;

    private DynamicDefinitionName(string value) => Value = value;

    internal string Value { get; }
    internal static DynamicDefinitionName? Parse(string? text) =>
        InfisicalNativeAddress.IsNativeText(text, MaximumLength) ? new(text) : null;

    internal static DynamicDefinitionName Require(string text) =>
        Parse(text) ?? throw new ArgumentException("Invalid protected native input.");

    public override string ToString() => "[DynamicDefinitionName]";
}

internal sealed record DynamicDefinitionId
{
    private DynamicDefinitionId(Guid value) => Value = value;

    internal Guid Value { get; }
    internal static DynamicDefinitionId? Parse(string? text) =>
        Guid.TryParse(text, out Guid value) && value != Guid.Empty ? new(value) : null;

    public override string ToString() => "[DynamicDefinitionId]";
}

internal sealed record DynamicLeaseId
{
    private DynamicLeaseId(Guid value) => Value = value;

    internal Guid Value { get; }
    internal static DynamicLeaseId? Parse(string? text) =>
        Guid.TryParse(text, out Guid value) && value != Guid.Empty ? new(value) : null;

    public override string ToString() => "[DynamicLeaseId]";
}

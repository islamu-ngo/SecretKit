using System.Diagnostics;
using SecretKit.Internal;
using SecretKit.Telemetry.Internal;

namespace SecretKit.Infisical.Management.Internal.Transport;

internal static class ManagementDiagnostics
{
    private static readonly SecretKitTelemetry Telemetry = new(sourceName: "SecretKit.Infisical.Management",
        activityName: "infisical.management.operation", counterName: "infisical.management.operations", durationName: "infisical.management.duration");

    internal static void Emit(string operation, OperationCompletion completion,
        OperationDiagnosticInterval? interval)
    {
        if (interval is not { } measured) return;
        TagList tags = new()
        {
            { "operation", operation }, { "outcome", completion.OutcomeTag },
            { "reason", completion.ReasonTag }, { "dispatch", completion.Dispatch.ToString() },
            { "termination", completion.Termination.ToString() }
        };
        Telemetry.Emit(tags, measured.StartUtc, measured.Duration, measured.Parent);
    }
}

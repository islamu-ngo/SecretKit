using Microsoft.Extensions.Logging;
using SecretKit.Core;

namespace SecretKit.Extensions.Hosting.Infisical.Internal.Diagnostics;

internal static partial class InfisicalHostingLog
{
    [LoggerMessage(EventId = 1, Level = LogLevel.Information, SkipEnabledCheck = true,
        Message = "Infisical UniversalLogin: {Status}, {Reason}, {Dispatch}")]
    internal static partial void Authentication(ILogger logger, string status,
        string reason, DispatchEvidence dispatch);
}

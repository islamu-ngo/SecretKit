using System.Runtime.CompilerServices;
using System.Text.Json;

try
{
    if (RuntimeFeature.IsDynamicCodeSupported || JsonSerializer.IsReflectionEnabledByDefault)
        throw new ProbeFailure("native-mode");
    await PublicManagementProbe.RunAsync();
    Console.WriteLine("Installed Management NativeAOT non-friend public operations passed (offline).");
    return 0;
}
catch (ProbeFailure failure)
{
    Console.Error.WriteLine("Public management contract failed: " + failure.Message);
    return 1;
}
catch
{
    Console.Error.WriteLine("Public management probe failed. Protected diagnostics withheld.");
    return 1;
}

using SecretKit.Samples.OperatorWorkflow;

using var provider = new OfflineProvider();
return await OperatorWorkflow.RunAsync(provider, Console.Out);

# SecretKit.Extensions.Hosting

This optional package builds provider-neutral HTTP pipelines. It registers no provider,
performs no login and starts no maintenance. For Infisical runtime registration,
install `SecretKit.Extensions.Hosting.Infisical`.

`SecretKitHttpPipeline` owns an isolated named pipeline and its new primary
handler. Retire it after all borrowers drain. Alternatively, use
`AddSecretKitReadRetry()` on a host-owned named HTTP client builder. Neither
path grants SDK network-policy guarantees to an arbitrary handler.

Retry is disabled by default. Register it once per named client in a service
collection. Duplicate registration throws. Only mark an operation after
verifying that a second observation is safe, even if the first request reached
the server. For a body-free GET or HEAD, set the intent before sending.

```csharp
using SecretKit.Core;
using SecretKit.Extensions.Hosting;

request.Options.Set(SecretKitHttpPipeline.OperationSemanticsKey, SecretOperationSemantics.ReadOnly);
```

Unmarked requests now return the first outcome. Any content (even empty),
malformed intent, mutation or caller-counted dispatch also prevents retry.
Eligible transient failures allow one sequential retry within the caller's
original deadline, including any Retry-After delay. A host that mislabels
an effectful GET can repeat the effect. Host handlers or additional policies
can independently replay traffic.

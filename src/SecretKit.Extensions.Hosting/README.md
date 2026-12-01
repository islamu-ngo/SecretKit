# SecretKit.Extensions.Hosting

This optional package builds provider-neutral HTTP pipelines. It registers no provider,
performs no login and starts no maintenance. For Infisical runtime registration,
install `SecretKit.Extensions.Hosting.Infisical`.

`SecretKitHttpPipeline` owns an isolated named pipeline and its new primary
handler. Retire it after all borrowers drain. Alternatively, use
`AddSecretKitReadRetry()` on a host-owned named HTTP client builder. Neither
path grants SDK network-policy guarantees to an arbitrary handler.

Retry is opt-in and limited to one sequential retry on eligible transient
GET/HEAD failures. Effect-marked and caller-counted requests do not retry.
The caller supplies the operation deadline; Retry-After consumes that same
budget. No automatic login, mutation retry, timeout stage or hedging is added.

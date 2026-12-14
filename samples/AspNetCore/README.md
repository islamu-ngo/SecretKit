# AspNetCore

Run `dotnet run --project samples/AspNetCore --configuration Release`. The app
prints its dynamically assigned loopback URL after successful startup.

For an authorized Infisical environment, inject `SECRETKIT_ORIGIN` (HTTPS),
`SECRETKIT_CLIENT_ID`, `SECRETKIT_CLIENT_SECRET`, `SECRETKIT_PROJECT_ID`,
`SECRETKIT_ENVIRONMENT` and `SECRETKIT_KEY` through your host. Never commit
credentials or paste them into shell history. Environment strings remain
host-owned plaintext. Use a finite Universal Auth identity with a known policy.

Startup explicitly authenticates and reads the required key at the root of
the selected scope within a shared 30-second budget. Validate the borrowed
material inside the callback. Missing inputs, authentication failure, denial,
ambiguous absence or unusable delivery exit nonzero before the app listens.
There is no HTTP response from an aborted startup.

- `GET /live` reports process liveness.
- `GET /ready` returns 200 after delivery while this instance has usable local
  authentication, and 503 on observed expiry or shutdown while still serving.
  Neither probe calls Infisical. Unobserved remote revocation or rotation
  cannot be detected by these probes.

This sample calls `RequiredSecret.ValidateAsync` at startup. If you call it
again, a failed check permanently closes readiness for this instance. A late
success cannot reopen it. The check never retains the secret.
To recover, have a supervisor start a separately authorized replacement,
check its readiness and drain the old instance. Stop with Ctrl+C. There is
no background renewal, credential fallback or automatic login replay.

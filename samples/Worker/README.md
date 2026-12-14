# Worker

Run `dotnet run --project samples/Worker --configuration Release`. This
nonpackable sample uses the shared framework.

For an authorized Infisical environment, inject `SECRETKIT_ORIGIN` (HTTPS),
`SECRETKIT_CLIENT_ID`, `SECRETKIT_CLIENT_SECRET`, `SECRETKIT_PROJECT_ID`,
`SECRETKIT_ENVIRONMENT` and `SECRETKIT_KEY` through your host. Never commit
credentials or paste them into shell history. Environment strings remain
host-owned plaintext. Use a finite Universal Auth identity with a known policy.

Host startup admission authenticates. The worker must also read the required
key at the root of the selected scope within the same 30-second startup
budget. Substitute your synchronous operation inside the material callback
without retaining the borrowed span. The worker reports success only after
the read is disposed and the host shuts down.

Missing or invalid inputs, authentication failure, denial, ambiguous absence,
expired authentication and cleanup failure all exit nonzero. After failure,
resolve the cause and authorize a fresh worker explicitly. A login may have
consumed a limited-use credential even if its reply was lost.

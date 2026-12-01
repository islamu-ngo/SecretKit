#!/usr/bin/env bash
set -eo pipefail

mkdir -p artifacts/verification
printf 'purpose=%s\nsource=%s\nversion=%s\nrestore=%s\nbuild=%s\npack=%s\ntests=%s\nsamples=%s\n' \
  "$PURPOSE" "$SOURCE" "$SECRETKIT_CANDIDATE_VERSION" "$RESTORE_RESULT" "$BUILD_RESULT" \
  "$PACK_RESULT" "$TEST_RESULT" "$SAMPLE_RESULT" > artifacts/verification/checks.txt
dotnet --version > artifacts/verification/sdk.txt
for archive in "$SECRETKIT_CANDIDATE_DIRECTORY"/*.nupkg; do
  [[ -f "$archive" ]] || continue
  sha256sum "$archive" >> artifacts/verification/packages.sha256
done

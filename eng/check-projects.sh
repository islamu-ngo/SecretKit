#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
# Bootstrap outside the project tree so its imports cannot run before inspection.
cp eng/CheckProjectInventory.cs "$scratch/"
RestoreSources="$scratch" NuGetAudit=false dotnet run --file "$scratch/CheckProjectInventory.cs" \
    --artifacts-path "$scratch/tool" -- "$@"

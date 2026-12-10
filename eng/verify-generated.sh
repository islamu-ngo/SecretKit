#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
cd -- "$root"

for run in first second; do
    for role in Runtime Management; do
        id=SecretKit.Infisical
        [[ $role != Management ]] || id+=.Management
        out="$scratch/$run/obj/$id/release/InfisicalWire/${role}Wire.g.cs"
        mkdir -p "$scratch/$run"
        dotnet msbuild "src/$id/$id.csproj" -nologo -t:IncludeInfisicalWire -p:Configuration=Release             "-p:ArtifactsPath=$scratch/$run" -getItem:Compile "-getResultOutputFile:$scratch/$run/$id.json"
        jq -e --arg output "$out" --arg filename "${role}Wire"             '[.Items.Compile[] | select(.Filename == ($filename + ".g")) | .FullPath] == [$output]'             "$scratch/$run/$id.json" >/dev/null
        if [[ $run == second ]]; then
            cmp -- "$scratch/first/obj/$id/release/InfisicalWire/${role}Wire.g.cs" "$out"
            printf 'Clean generations match: %s\n' "$role"
        fi
    done
done

#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
cd -- "$root"

check_output() {
    local id=$1 target=$2 subdir=$3 name=$4
    local relative="obj/$id/release/$subdir/$name.g.cs"
    local output="$scratch/$run/$relative" items="$scratch/$run/$name.json"
    dotnet msbuild "src/$id/$id.csproj" -nologo "-t:$target" -p:Configuration=Release \
        "-p:ArtifactsPath=$scratch/$run" -getItem:Compile "-getResultOutputFile:$items"
    jq -e --arg output "$output" --arg filename "$name.g" \
        '[.Items.Compile[] | select(.Filename == $filename) | .FullPath] == [$output]' "$items" >/dev/null
    test -s "$output"
    if [[ $run == second ]]; then
        cmp -- "$scratch/first/$relative" "$output"
        printf 'Clean generations match: %s\n' "${name%Wire}"
    fi
}

for run in first second; do
    mkdir "$scratch/$run"
    check_output SecretKit.Infisical IncludeInfisicalWire InfisicalWire RuntimeWire
    check_output SecretKit.Infisical.Management IncludeInfisicalWire InfisicalWire ManagementWire
    check_output SecretKit.Infisical.Management IncludeManagementDescriptors ManagementDescriptors ManagementDescriptors
    dotnet restore src/SecretKit.AzureKeyVault.Management/SecretKit.AzureKeyVault.Management.csproj \
        --locked-mode "-p:ArtifactsPath=$scratch/$run" -p:Configuration=Release
    # The generator consumes ReferencePathWithRefAssemblies, populated after ResolveReferences.
    check_output SecretKit.AzureKeyVault.Management "FindReferenceAssembliesForReferences;GenerateLockedArmContracts" \
        ArmContracts ArmMethodContracts
done

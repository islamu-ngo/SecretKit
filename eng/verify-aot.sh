#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
cohort=${1:?Supply the absolute directory produced by verification prepare-local}
release=tools/SecretKit.Release/bin/Release/net10.0/SecretKit.Release.dll
dotnet "$release" verification check "$cohort"
receipt="$cohort/verification-cohort.json"
version=$(jq -er '.version' "$receipt")
test "$(dotnet --version)" = "$(jq -er '.sdk' "$receipt")"
sha256sum "$receipt"

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
export SECRETKIT_AOT_FEED="$cohort/family"
cat > "$scratch/NuGet.Config" <<'XML'
<configuration>
  <packageSources>
    <clear />
    <add key="candidate" value="%SECRETKIT_AOT_FEED%" />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
  <fallbackPackageFolders><clear /></fallbackPackageFolders>
  <packageSourceMapping>
    <clear />
    <packageSource key="candidate"><package pattern="SecretKit.*" /></packageSource>
    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>
XML

publish_and_run() {
    local fixture=$1 executable=$2 id hash
    shift 2
    local work="$scratch/$fixture"
    local args=("tests/fixtures/$fixture/$fixture.csproj" -r linux-x64
        "-p:SecretKitCandidateVersion=$version" "-p:RestorePackagesPath=$work/packages"
        "-p:BaseIntermediateOutputPath=$work/obj/" "-p:BaseOutputPath=$work/bin/")
    if [[ $fixture == SecretKit.InfisicalConsumer ]]; then
        args+=(-p:LocalConsumerMode=runtime-aot)
    fi
    dotnet restore "${args[@]}" --configfile "$scratch/NuGet.Config"
    jq -e --arg version "$version" --args '
        (.libraries | all(.type == "package")) and
        ([.libraries | keys[] | select(startswith("SecretKit."))] ==
         ($ARGS.positional | map(. + "/" + $version) | sort))
    ' "$@" < "$work/obj/project.assets.json" >/dev/null
    for id in "$@"; do
        hash=$(jq -er --arg file "family/$id.$version.nupkg" '.files[] | select(.file == $file).sha256' "$receipt")
        printf '%s  %s\n' "$hash" "$work/packages/${id,,}/$version/${id,,}.$version.nupkg" | sha256sum --check
    done
    dotnet publish "${args[@]}" --no-restore -c Release --output "$work/publish"
    "$work/publish/$executable"
}

publish_and_run SecretKit.InfisicalConsumer SecretKit.InfisicalConsumer \
    SecretKit.Core SecretKit.Infisical SecretKit.Extensions.Configuration \
    SecretKit.Extensions.Hosting SecretKit.Extensions.Hosting.Infisical
publish_and_run SecretKit.Infisical.Management.Aot.Tests SecretKit.Infisical.Management.Tests \
    SecretKit.Core SecretKit.Infisical SecretKit.Infisical.Management
dotnet "$release" verification check "$cohort"

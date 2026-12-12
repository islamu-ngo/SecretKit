#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

matrix=docs/internal/providers/infisical-management-descriptors.json
wire=eng/openapi/infisical-wire-management.openapi.json
grants=eng/openapi/infisical-management-grants.tsv
generator=eng/openapi/GenerateManagementDescriptors.cs
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

generate() {
    RestoreSources="$PWD/eng/openapi" NuGetAudit=false \
        dotnet run --file "$generator" --artifacts-path "$scratch/tool" -- "$1" "$2" "$grants" "$3"
}

generate "$matrix" "$wire" "$scratch/a.cs"
generate "$matrix" "$wire" "$scratch/b.cs"
cmp "$scratch/a.cs" "$scratch/b.cs"

reject() {
    local matrix_input=$1 wire_input=$2 diagnostic=$3
    if generate "$matrix_input" "$wire_input" "$scratch/rejected.cs" >"$scratch/rejected.log" 2>&1; then
        printf 'Unexpectedly accepted %s\n' "$diagnostic" >&2
        exit 1
    fi
    awk -v expected="$diagnostic" 'index($0, expected) {found=1} END {exit !found}' "$scratch/rejected.log"
    test ! -e "$scratch/rejected.cs"
}

awk 'NR==2 {sub(/1,/, "999,")} {print}' "$matrix" >"$scratch/version.json"
reject "$scratch/version.json" "$wire" "Unsupported management descriptor schema"

awk 'index($0, "\"kind\":\"factory\"") && index($0, "MembershipOperations.AddProjectIdentityWithRoleSelection(") {
  sub(/MembershipOperations.AddProjectIdentityWithRoleSelection\(/, "MembershipOperations.addProjectIdentity(")
} {print}' "$matrix" >"$scratch/collision.json"
reject "$scratch/collision.json" "$wire" "Case-insensitive descriptor name collision"

awk '{sub(/SecretKit\.Infisical\.Management\.SqlRotationDeletion\)/, "System.Nullable<System.Boolean>,System.Nullable<System.Boolean>)"); print}' \
    "$matrix" >"$scratch/stale-flags.json"
reject "$scratch/stale-flags.json" "$wire" "Missing reviewed grant for SecretKit.Infisical.Management.MsSqlSecretRotationOperations.Delete("

awk 'index($0, "\"member\":\"ListOrganizationGroups\"") {
  sub(/ListOrganizationGroupMembershipsEvidence\.Reader/, "OtherEvidence.Reader")
} {print}' "$matrix" >"$scratch/reader-type.json"
reject "$scratch/reader-type.json" "$wire" "Configured converter does not belong to the selected evidence"

awk 'index($0, "\"member\":\"UpdateProjectMembershipRoles\"") {
  sub(/"arguments":\["0","100"\]/, "\"arguments\":[\"0\",\"99\"]")
} {print}' "$matrix" >"$scratch/reader-fixed.json"
reject "$scratch/reader-fixed.json" "$wire" "Unapproved configured converter arguments"

awk 'index($0, "\"member\":\"ListMySqlSubset\"") {
  sub(/"arguments":\["CredentialType"\]/, "\"arguments\":[\"offset\",\"limit\"]")
} {print}' "$matrix" >"$scratch/reader-dialect.json"
reject "$scratch/reader-dialect.json" "$wire" "Unapproved configured converter arguments"

awk '{sub(/"operationId":"createOrganizationRole"/, "\"operationId\":\"unknownOrganizationRole\""); print}' "$wire" >"$scratch/wire.json"
reject "$matrix" "$scratch/wire.json" "Unknown selected operation"

wrong_root() {
    local old=$1 replacement=$2 file=$3
    awk -v old="$old" -v replacement="$replacement" '{
        sub("\"\\$ref\":\"#/components/schemas/" old "\"", "\"$ref\":\"#/components/schemas/" replacement "\"")
        print
    }' "$wire" >"$file"
}
wrong_root CreateOrganizationRoleResult ListOrganizationRolesResult "$scratch/wrong-200.json"
reject "$matrix" "$scratch/wrong-200.json" "Success schema root differs from the descriptor matrix for createOrganizationRole"
wrong_root CheckMySQLCredentialsRotationCredentialsResult ListOrganizationRolesResult "$scratch/wrong-204.json"
reject "$matrix" "$scratch/wrong-204.json" "Success schema root differs from the descriptor matrix for checkMySQLCredentialsRotationCredentials"

awk '{sub(/"CheckMySQLCredentialsRotationCredentialsResult":\{"type":"string","minLength":0,"maxLength":0\}/,
    "\"CheckMySQLCredentialsRotationCredentialsResult\":{\"type\":\"string\",\"minLength\":0,\"maxLength\":1}"); print}' \
    "$wire" >"$scratch/body-204.json"
reject "$matrix" "$scratch/body-204.json" "204 success declares content beyond its empty marker for checkMySQLCredentialsRotationCredentials"

printf 'Management descriptor generator verification passed.\n'

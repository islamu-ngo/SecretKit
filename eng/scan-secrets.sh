#!/usr/bin/env bash
set -euo pipefail
umask 077
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

# Keep raw scanner output and even file-system errors out of shared logs.
exec 2>/dev/null
trap 'echo "Secret scan could not complete."' ERR
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

version=8.30.1
archive="gitleaks_${version}_linux_x64.tar.gz"
digest=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
test ! -L artifacts
test ! -L "artifacts/$archive"
mkdir -p artifacts
if [[ ! -e artifacts/$archive ]]; then
    curl -q --proto '=https' --proto-redir '=https' --fail --silent --location --max-time 120 \
        "https://github.com/gitleaks/gitleaks/releases/download/v$version/$archive" -o "$work/download"
    printf '%s  %s\n' "$digest" "$work/download" | sha256sum --check --status
    mv -- "$work/download" "artifacts/$archive"
fi
test -f "artifacts/$archive"
cp -- "artifacts/$archive" "$work/archive"
printf '%s  %s\n' "$digest" "$work/archive" | sha256sum --check --status
tar -xzf "$work/archive" -C "$work" gitleaks LICENSE

# Scan a private snapshot. Neither local settings nor in-source directives may silence findings.
git ls-files -z --cached --others --exclude-standard > "$work/files"
test -s "$work/files"
while IFS= read -r -d '' path; do
    case "$path" in
        .env.example) ;;
        .env|.env.*|*/.env|*/.env.*|dev/*|.worktrees/*|artifacts/*)
            echo "Private input in source selection. Scan stopped."
            exit 2 ;;
    esac
    test -f "$path"
done < "$work/files"
# Reject symlinks, including symlinked parent directories, before copying.
xargs -0 realpath -ez --relative-to=. -- < "$work/files" | cmp -s - "$work/files"
mkdir "$work/source"
xargs -0 cp --no-dereference --parents -t "$work/source" -- < "$work/files"
cd "$work"
: > .gitleaksignore
scan() {
    env -i ./gitleaks dir "$1" --config source/eng/gitleaks.toml --ignore-gitleaks-allow \
        --redact=100 --no-banner --exit-code 23 >/dev/null
}

# A benign marker must be detected even when accompanied by an inline opt-out.
printf 'github_token=%s%s # gitleaks:allow\n' 'ghp_' '0123456789ABCDEF1234567890ABCDEF1234' > control.txt
status=0
scan control.txt || status=$?
test "$status" = 23

if scan source; then
    echo "Secret scan passed for the current source snapshot."
elif [[ $? == 23 ]]; then
    echo "Potential secret detected. Review privately using SECURITY.md."
    exit 1
else
    echo "Secret scan could not complete."
    exit 2
fi

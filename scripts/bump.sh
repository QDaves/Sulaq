#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
step="${1:-patch}"
current="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml" | head -n 1)"
if [[ ! "$current" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
    echo "version \"$current\" in Cargo.toml is not MAJOR.MINOR.PATCH" >&2
    exit 1
fi
major="${BASH_REMATCH[1]}"
minor="${BASH_REMATCH[2]}"
patch="${BASH_REMATCH[3]}"
case "$step" in
    patch)
        patch=$((patch + 1))
        ;;
    minor)
        minor=$((minor + 1))
        patch=0
        ;;
    major)
        major=$((major + 1))
        minor=0
        patch=0
        ;;
    *)
        echo "unknown step $step" >&2
        echo "usage: bump.sh [patch|minor|major]" >&2
        exit 2
        ;;
esac
number="$major.$minor.$patch"

awk -v number="$number" '
    !written && /^version = "/ { print "version = \"" number "\""; written = 1; next }
    { print }
' "$root/Cargo.toml" > "$root/Cargo.toml.next"
mv "$root/Cargo.toml.next" "$root/Cargo.toml"

awk -v number="$number" '
    member { member = 0; if ($0 ~ /^version = "/) { print "version = \"" number "\""; next } }
    /^name = "sulaq-/ { member = 1 }
    { print }
' "$root/Cargo.lock" > "$root/Cargo.lock.next"
mv "$root/Cargo.lock.next" "$root/Cargo.lock"

echo "$number"

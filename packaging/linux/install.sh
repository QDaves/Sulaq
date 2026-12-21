#!/usr/bin/env sh
set -eu

here="$(cd "$(dirname "$0")" && pwd)"
prefix="${PREFIX:-$HOME/.local}"
program="$prefix/bin/sulaq"
icon="$prefix/share/icons/hicolor/256x256/apps/sulaq.png"
entry="$prefix/share/applications/sulaq.desktop"

if [ "${1:-}" = "--remove" ]; then
    rm -f "$program" "$icon" "$entry"
    echo "Sulaq is removed from $prefix"
    exit 0
fi

install -Dm755 "$here/sulaq" "$program"
install -Dm644 "$here/sulaq.png" "$icon"
mkdir -p "$(dirname "$entry")"
escaped="$(printf '%s' "$program" | sed 's/[&|\\]/\\&/g')"
sed "s|^Exec=.*|Exec=\"$escaped\"|" "$here/sulaq.desktop" > "$entry"
chmod 644 "$entry"
echo "Sulaq is installed in $program"

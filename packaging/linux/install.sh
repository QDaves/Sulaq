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
if command -v setcap >/dev/null 2>&1; then
    if [ "$(id -u)" = "0" ]; then
        setcap cap_sys_ptrace=ep "$program" || true
    elif [ -t 0 ] && command -v sudo >/dev/null 2>&1; then
        sudo setcap cap_sys_ptrace=ep "$program" || true
    elif command -v pkexec >/dev/null 2>&1; then
        pkexec setcap cap_sys_ptrace=ep "$program" || true
    fi
fi
echo "Sulaq is installed in $program"

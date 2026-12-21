#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
system="$(uname -s)"
machine="$(uname -m)"
features=()
swift_flags=(-O)
suffix=""
universal=0
for option in "$@"; do
    case "$option" in
        --debug-tools)
            features=(--features sulaq-app/debug-tools)
            swift_flags=(-O -D SULAQ_DEBUG_BROWSER)
            suffix="-debug"
            ;;
        --universal)
            universal=1
            ;;
        *)
            echo "unknown option $option" >&2
            echo "usage: release.sh [--debug-tools] [--universal]" >&2
            exit 2
            ;;
    esac
done
if [[ "$universal" == 1 && "$system" != "Darwin" ]]; then
    echo "--universal is only available on macOS" >&2
    exit 2
fi

version="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml" | head -n 1)"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
rustup_home="${RUSTUP_HOME:-$HOME/.rustup}"
separator=$'\x1f'
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=home${separator}--remap-path-prefix=$cargo_home=cargo${separator}--remap-path-prefix=$rustup_home=rustup${separator}--remap-path-prefix=$root=sulaq"
if [[ "$system" == "Darwin" ]]; then
    export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-11.0}"
fi

cd "$root"
if [[ "$universal" == 1 ]]; then
    slices=()
    for target in aarch64-apple-darwin x86_64-apple-darwin; do
        cargo build --release --locked -p sulaq-app --target "$target" ${features[@]+"${features[@]}"}
        slices+=("$root/target/$target/release/sulaq")
    done
    mkdir -p "$root/target/universal"
    binary="$root/target/universal/sulaq"
    lipo -create -output "$binary" "${slices[@]}"
    machine="universal"
else
    cargo build --release --locked -p sulaq-app ${features[@]+"${features[@]}"}
    binary="$root/target/release/sulaq"
fi
if grep -q -a -F "$HOME" "$binary"; then
    echo "release binary still contains the home folder path" >&2
    exit 1
fi

mkdir -p "$root/dist"
if [[ "$system" == "Darwin" ]]; then
    name="sulaq$suffix-$version-macos-$machine"
    bundle="$root/dist/$name/Sulaq.app"
    rm -rf "$root/dist/$name"
    mkdir -p "$bundle/Contents/MacOS" "$bundle/Contents/Resources"
    cp "$binary" "$bundle/Contents/MacOS/sulaq"
    browser_src="$root/packaging/macos/browser.swift"
    if [[ -f "$browser_src" ]]; then
        if [[ "$universal" == 1 ]]; then
            mkdir -p "$root/target/universal"
            swiftc "${swift_flags[@]}" -target arm64-apple-macos11.0 "$browser_src" -o "$root/target/universal/sulaq-browser-arm64"
            swiftc "${swift_flags[@]}" -target x86_64-apple-macos11.0 "$browser_src" -o "$root/target/universal/sulaq-browser-x86_64"
            lipo -create -output "$bundle/Contents/MacOS/sulaq-browser" \
                "$root/target/universal/sulaq-browser-arm64" \
                "$root/target/universal/sulaq-browser-x86_64"
        else
            swiftc "${swift_flags[@]}" "$browser_src" -o "$bundle/Contents/MacOS/sulaq-browser"
        fi
        chmod +x "$bundle/Contents/MacOS/sulaq-browser"
    fi
    cp "$root/crates/sulaq-app/assets/icon.icns" "$bundle/Contents/Resources/icon.icns"
    sed "s/__VERSION__/$version/g" "$root/packaging/macos/Info.plist" > "$bundle/Contents/Info.plist"
    codesign --force --deep --sign - "$bundle"
    ditto -c -k --keepParent "$root/dist/$name" "$root/dist/$name.zip"
    echo "$root/dist/$name.zip"
else
    name="sulaq$suffix-$version-linux-$machine"
    folder="$root/dist/$name"
    rm -rf "$folder"
    mkdir -p "$folder"
    cp "$binary" "$folder/sulaq"
    cp "$root/crates/sulaq-ui/assets/icon.png" "$folder/sulaq.png"
    cp "$root/packaging/linux/sulaq.desktop" "$root/packaging/linux/install.sh" "$folder/"
    chmod +x "$folder/sulaq" "$folder/install.sh"
    tar -C "$root/dist" -czf "$root/dist/$name.tar.gz" "$name"
    echo "$root/dist/$name.tar.gz"
fi

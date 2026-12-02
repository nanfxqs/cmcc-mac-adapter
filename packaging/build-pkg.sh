#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

if [[ $# != 1 || ! $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo 'Usage: packaging/build-pkg.sh VERSION' >&2
    exit 2
fi
version=$1
cd "$(dirname "$0")/.."
mkdir -p dist
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

install -m 755 -d "$work/root/Library/CCZUWired"
clang -arch arm64 -mmacosx-version-min=26.0 -std=c11 -Wall -Wextra -Werror -O2 \
    userspace-pppoe/pppoe_proto.c userspace-pppoe/pppoe_bridge.c \
    -o "$work/root/Library/CCZUWired/pppoe_bridge"
install -m 755 packaging/cczu-wired "$work/root/Library/CCZUWired/cczu-wired"
install -m 644 packaging/io.github.nanfxqs.cczu-wired.plist "$work/root/Library/CCZUWired/"

pkgbuild --root "$work/root" --install-location / --ownership recommended \
    --identifier io.github.nanfxqs.cczu-wired --version "$version" "$work/CCZUWired.pkg"
cat > "$work/Distribution" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
    <title>CCZU 有线宽带上网助手</title>
    <options customize="never" require-scripts="false" hostArchitectures="arm64"/>
    <allowed-os-versions><os-version min="26.0"/></allowed-os-versions>
    <domains enable_localSystem="true"/>
    <choices-outline><line choice="main"/></choices-outline>
    <choice id="main" visible="false"><pkg-ref id="io.github.nanfxqs.cczu-wired"/></choice>
    <pkg-ref id="io.github.nanfxqs.cczu-wired">CCZUWired.pkg</pkg-ref>
</installer-gui-script>
XML

productbuild --distribution "$work/Distribution" --package-path "$work" \
    "dist/CCZUWired-$version-macos-arm64.pkg"

#!/usr/bin/env bash
# Build and package "HCG VPN.app" (Release) on macOS, following the packaging
# contract in macos/HCGVPNApp/AppPackaging.json:
#
#   1. prebuild: build the hcg-vpn helper (Go, cmd/hcg-vpn) for arm64 and
#      amd64 and join them with lipo
#   2. swift build the declared product (HCGVPN, universal)
#   3. assemble the bundle: executable, helper, resources, Info.plist
#   4. sign ad hoc (helper first), verify everything, zip
#
#   ./scripts/build-macos-app.sh
#   HCG_BUILD_DIR="/path/with spaces/out" ./scripts/build-macos-app.sh
#   ./scripts/build-macos-app.sh --helper-only /path/to/hcg-vpn   # step 1 only
#
# Produces $HCG_BUILD_DIR/HCG VPN.app and HCG-VPN-<version>-macOS.zip
# (default ./build). Fails, and produces no app, if any required helper or
# resource is missing or wrong.
#
# Requires macOS 13+, Xcode or the Command Line Tools, and Go 1.24+.
# Local development signing only (ad hoc). Developer ID signing and
# notarization are a separate, explicit step that is not done yet
# (docs/MACOS-APP.md). Nothing is installed: the privileged helper is
# installed by hand with the sudo steps in docs/MACOS-APP.md.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
fail() { echo "error: $*" >&2; exit 1; }
[[ "$(uname)" == "Darwin" ]] || fail "build-macos-app.sh must run on macOS (found $(uname)). On Linux you can only compile-check and test HCGVPNKit: swift test --package-path macos/HCGVPNApp"

# The product version lives in the Go source; the app, the helper and the
# Info.plist template must agree on it.
VERSION=$(sed -n 's/^[[:space:]]*Version = "\([^"]*\)".*/\1/p' internal/version/version.go | head -n 1)
[[ -n "$VERSION" ]] || fail "could not read Version from internal/version/version.go"

# --- step 1 on its own: the universal helper --------------------------------
build_helper() (
  out="$1"
  for t in go lipo; do
    command -v "$t" >/dev/null || fail "'$t' is required (Go 1.24+ and the Xcode Command Line Tools)."
  done
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/hcg-vpn-helper.XXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  for arch in arm64 amd64; do
    echo "    go build ./cmd/hcg-vpn (darwin/$arch)"
    CGO_ENABLED=0 GOOS=darwin GOARCH="$arch" \
      go build -trimpath -ldflags "-s -w" -o "$tmp/hcg-vpn-$arch" ./cmd/hcg-vpn
  done
  mkdir -p "$(dirname "$out")"
  lipo -create -output "$out" "$tmp/hcg-vpn-arm64" "$tmp/hcg-vpn-amd64"
  chmod 755 "$out"
  echo "    universal helper → $out ($(lipo -archs "$out"))"
)

if [[ "${1:-}" == "--helper-only" ]]; then
  [[ -n "${2:-}" ]] || fail "usage: $0 --helper-only OUTPUT"
  build_helper "$2"
  exit 0
fi

for t in swift lipo codesign plutil ditto go; do
  command -v "$t" >/dev/null || fail "'$t' is required. Install Xcode or the Command Line Tools (xcode-select --install) and Go 1.24+."
done

PKG="$ROOT/macos/HCGVPNApp"
CONTRACT="$PKG/AppPackaging.json"
[[ -f "$CONTRACT" ]] || fail "packaging contract not found: $CONTRACT"
c() { plutil -extract "$1" raw -o - "$CONTRACT" 2>/dev/null; } # read one value from the contract
[[ "$(c schema)" == "hcg-app-packaging/1" ]] || fail "unsupported contract schema in $CONTRACT"
PRODUCT="$(c product)"
DISPLAY="$(c bundle.displayName)"
BUNDLE_ID="$(c bundle.identifier)"
PLIST_TEMPLATE="$PKG/$(c bundle.infoPlist)"

OUT="${HCG_BUILD_DIR:-$ROOT/build}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
APP="$OUT/$DISPLAY.app"
BUILD_NUMBER="${HCG_BUILD_NUMBER:-$(git rev-list --count HEAD 2>/dev/null || echo 1)}"
SHORT_VERSION="${VERSION%%-*}" # CFBundleShortVersionString must be numeric: 0.1.0-dev → 0.1.0

TEMPLATE_VERSION=$(plutil -extract HCGProductVersion raw -o - "$PLIST_TEMPLATE")
[[ "$TEMPLATE_VERSION" == "$VERSION" ]] || fail "$(c bundle.infoPlist) says HCGProductVersion $TEMPLATE_VERSION but internal/version/version.go says $VERSION; update the template"
[[ "$(plutil -extract CFBundleIdentifier raw -o - "$PLIST_TEMPLATE")" == "$BUNDLE_ID" ]] || fail "Info.plist CFBundleIdentifier does not match $CONTRACT"
grep -q "\"$VERSION\"" "$PKG/Sources/HCGVPNKit/Product.swift" || fail "HCGVPNKit Product.swift version does not match $VERSION"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/hcg-vpn-app-build.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
HELPERS_DIR="$WORK/helpers"
mkdir -p "$HELPERS_DIR"
expand() { local v="$1"; echo "${v//\$\{HELPERS_DIR\}/$HELPERS_DIR}"; }

echo "==> $DISPLAY $VERSION ($BUILD_NUMBER), product $PRODUCT → $APP"
rm -rf "$APP"

echo "==> prebuild"
i=0
while desc="$(c "prebuild.$i.description")"; do
  wd="$PKG/$(c "prebuild.$i.workingDirectory")"
  args=(); j=0
  while a="$(c "prebuild.$i.command.$j")"; do args+=("$(expand "$a")"); j=$((j + 1)); done
  echo "    $desc: ${args[*]}"
  (cd "$wd" && "${args[@]}") || fail "prebuild step failed: $desc"
  i=$((i + 1))
done

echo "==> swift build $PRODUCT (Release, arm64 + x86_64)"
SWIFT_ARGS=(--package-path "$PKG" -c release --product "$PRODUCT" --arch arm64 --arch x86_64)
swift build "${SWIFT_ARGS[@]}"
BIN="$(swift build "${SWIFT_ARGS[@]}" --show-bin-path)"
[[ -x "$BIN/$PRODUCT" ]] || fail "swift build succeeded but $BIN/$PRODUCT is missing"

echo "==> assemble"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN/$PRODUCT" "$APP/Contents/MacOS/$PRODUCT"

i=0
while name="$(c "helpers.$i.name")"; do
  src="$(expand "$(c "helpers.$i.source")")"
  dest="$APP/$(c "helpers.$i.destination")"
  [[ -f "$src" ]] || fail "required helper '$name' was not produced at $src"
  mkdir -p "$(dirname "$dest")"
  cp "$src" "$dest"
  chmod 755 "$dest"
  echo "    helper $name → ${dest#"$APP/"}"
  i=$((i + 1))
done

i=0
while src="$(c "resources.$i.source")"; do
  dest="$APP/$(c "resources.$i.destination")"
  [[ -f "$PKG/$src" ]] || fail "required resource missing: macos/HCGVPNApp/$src"
  mkdir -p "$(dirname "$dest")"
  cp "$PKG/$src" "$dest"
  echo "    resource ${dest#"$APP/"}"
  i=$((i + 1))
done

cp "$PLIST_TEMPLATE" "$APP/Contents/Info.plist"
plutil -replace CFBundleShortVersionString -string "$SHORT_VERSION" "$APP/Contents/Info.plist"
plutil -replace CFBundleVersion -string "$BUILD_NUMBER" "$APP/Contents/Info.plist"
ICON_REL="$(c bundle.icon || true)"
if [[ -n "$ICON_REL" ]]; then
  [[ -f "$PKG/$ICON_REL" ]] || fail "app icon missing: $PKG/$ICON_REL"
  cp "$PKG/$ICON_REL" "$APP/Contents/Resources/AppIcon.icns"
  plutil -replace CFBundleIconFile -string "AppIcon" "$APP/Contents/Info.plist"
fi
printf 'APPL????' > "$APP/Contents/PkgInfo"
plutil -lint "$APP/Contents/Info.plist" >/dev/null || fail "Info.plist is invalid"
plutil -lint "$APP/Contents/Resources/com.hakmicapitalgroup.hcgvpn.helper.plist" >/dev/null || fail "launchd plist template is invalid"

echo "==> ad-hoc signature (local development; not Developer ID, not notarized; no entitlements)"
i=0
while name="$(c "helpers.$i.name")"; do
  codesign --force --sign - --timestamp=none "$APP/$(c "helpers.$i.destination")"
  i=$((i + 1))
done
codesign --force --sign - --timestamp=none "$APP"

echo "==> verify"
[[ "$(plutil -extract CFBundleExecutable raw "$APP/Contents/Info.plist")" == "$PRODUCT" ]] || fail "CFBundleExecutable is not $PRODUCT"
[[ "$(plutil -extract CFBundleIdentifier raw "$APP/Contents/Info.plist")" == "$BUNDLE_ID" ]] || fail "CFBundleIdentifier is not $BUNDLE_ID"
extra=$(find "$APP/Contents/MacOS" -mindepth 1 -maxdepth 1 ! -name "$PRODUCT" -print)
[[ -z "$extra" ]] || fail "unexpected files in Contents/MacOS: $extra"
archs="$(lipo -archs "$APP/Contents/MacOS/$PRODUCT")"
[[ "$archs" == *arm64* && "$archs" == *x86_64* ]] || fail "$PRODUCT is not universal ($archs)"
printf '    %-10s %s\n' "$PRODUCT" "$archs"
i=0
while name="$(c "helpers.$i.name")"; do
  h="$APP/$(c "helpers.$i.destination")"
  [[ -x "$h" ]] || fail "helper $name is not executable"
  harchs="$(lipo -archs "$h")"
  j=0
  while a="$(c "helpers.$i.architectures.$j")"; do
    [[ "$harchs" == *"$a"* ]] || fail "helper $name lacks architecture $a ($harchs)"
    j=$((j + 1))
  done
  ver="$("$h" version)" || fail "helper $name does not run: $h version"
  [[ "$ver" == *"$VERSION"* ]] || fail "helper $name reports '$ver', expected version $VERSION"
  codesign --verify --strict "$h" || fail "helper $name signature does not verify"
  printf '    %-10s %s — %s\n' "$name" "$harchs" "$ver"
  i=$((i + 1))
done
codesign --verify --deep --strict --verbose=1 "$APP" 2>&1 | sed 's/^/    /'
codesign -dv "$APP" 2>&1 | grep -E '^(Identifier|Signature|TeamIdentifier)' | sed 's/^/    /' || true

# Entitlements: Phase 1 ships none (no sandbox, no Network Extension). Fail
# if any appear, so a change here is a deliberate, documented decision.
echo "    entitlements:"
for target in "$APP" "$APP/Contents/Helpers/hcg-vpn"; do
  ents="$(codesign -d --entitlements - --xml "$target" 2>/dev/null || true)"
  if echo "$ents" | grep -q '<key>'; then
    echo "$ents" >&2
    fail "${target#"$OUT/"} carries entitlements; Phase 1 must have none (see docs/MACOS-APP.md)"
  fi
  printf '      %-40s none\n' "${target#"$OUT/"}"
done

ZIP="$OUT/HCG-VPN-$VERSION-macOS.zip"
rm -f "$ZIP"
ditto -c -k --sequesterRsrc --keepParent "$APP" "$ZIP"

echo
echo "Built:    $APP"
echo "Archive:  $ZIP"
echo "Open it:  open \"$APP\"   (or double-click it in Finder)"
echo "Nothing was installed. To connect, install the helper with the sudo steps in docs/MACOS-APP.md."

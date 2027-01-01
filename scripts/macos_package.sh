#!/usr/bin/env bash
set -euo pipefail

# Builds, signs (Developer ID + embedded provisioning profiles), notarizes,
# and staples the macOS GBRLWatch.app bundle containing gbrl-watch,
# GBRLWatchES.systemextension, and GBRLWatchNet.appex.

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: macos_package.sh must be run on macOS with Xcode installed" >&2
  exit 1
fi

OUT_DIR="${OUT_DIR:-dist/macos}"
APP_NAME="GBRLWatch.app"
APP_DIR="${OUT_DIR}/${APP_NAME}"
DEV_ID_APP="${DEV_ID_APP:?Set DEV_ID_APP to your Developer ID Application identity}"
NOTARY_PROFILE="${NOTARY_PROFILE:?Set NOTARY_PROFILE to your xcrun notarytool keychain profile}"
ES_PROFILE="${ES_PROFILE:-profiles/GBRLWatchES.provisionprofile}"
NET_PROFILE="${NET_PROFILE:-profiles/GBRLWatchNet.provisionprofile}"

rm -rf "${APP_DIR}"
mkdir -p "${APP_DIR}/Contents/MacOS" \
         "${APP_DIR}/Contents/Library/SystemExtensions" \
         "${APP_DIR}/Contents/PlugIns"

# 1. Build universal Go CLI binary.
GOOS=darwin GOARCH=arm64 go build -o "${OUT_DIR}/gbrl-watch-arm64" ./cmd/gbrl-watch
GOOS=darwin GOARCH=amd64 go build -o "${OUT_DIR}/gbrl-watch-amd64" ./cmd/gbrl-watch
lipo -create -output "${APP_DIR}/Contents/MacOS/gbrl-watch" \
  "${OUT_DIR}/gbrl-watch-arm64" "${OUT_DIR}/gbrl-watch-amd64"
rm -f "${OUT_DIR}/gbrl-watch-arm64" "${OUT_DIR}/gbrl-watch-amd64"

# 2. Build System Extension & Network Extension via xcodebuild if project exists.
if [[ -d "macos/GBRLWatch.xcodeproj" ]]; then
  xcodebuild -project macos/GBRLWatch.xcodeproj \
    -scheme GBRLWatchES -configuration Release \
    CONFIGURATION_BUILD_DIR="${OUT_DIR}/xcode" build
  xcodebuild -project macos/GBRLWatch.xcodeproj \
    -scheme GBRLWatchNet -configuration Release \
    CONFIGURATION_BUILD_DIR="${OUT_DIR}/xcode" build

  cp -R "${OUT_DIR}/xcode/GBRLWatchES.systemextension" \
    "${APP_DIR}/Contents/Library/SystemExtensions/"
  cp -R "${OUT_DIR}/xcode/GBRLWatchNet.appex" \
    "${APP_DIR}/Contents/PlugIns/"
fi

# 3. Embed provisioning profiles when present.
if [[ -f "${ES_PROFILE}" && -d "${APP_DIR}/Contents/Library/SystemExtensions/GBRLWatchES.systemextension" ]]; then
  cp "${ES_PROFILE}" \
    "${APP_DIR}/Contents/Library/SystemExtensions/GBRLWatchES.systemextension/Contents/embedded.provisionprofile"
fi
if [[ -f "${NET_PROFILE}" && -d "${APP_DIR}/Contents/PlugIns/GBRLWatchNet.appex" ]]; then
  cp "${NET_PROFILE}" \
    "${APP_DIR}/Contents/PlugIns/GBRLWatchNet.appex/Contents/embedded.provisionprofile"
fi

# 4. Sign extensions inside-out, then CLI, then outer .app bundle.
if [[ -d "${APP_DIR}/Contents/Library/SystemExtensions/GBRLWatchES.systemextension" ]]; then
  codesign --force --options runtime --timestamp \
    --entitlements macos/GBRLWatchES/GBRLWatchES.entitlements \
    --sign "${DEV_ID_APP}" \
    "${APP_DIR}/Contents/Library/SystemExtensions/GBRLWatchES.systemextension"
fi
if [[ -d "${APP_DIR}/Contents/PlugIns/GBRLWatchNet.appex" ]]; then
  codesign --force --options runtime --timestamp \
    --entitlements macos/GBRLWatchNet/GBRLWatchNet.entitlements \
    --sign "${DEV_ID_APP}" \
    "${APP_DIR}/Contents/PlugIns/GBRLWatchNet.appex"
fi
codesign --force --options runtime --timestamp --sign "${DEV_ID_APP}" \
  "${APP_DIR}/Contents/MacOS/gbrl-watch"
codesign --force --options runtime --timestamp --sign "${DEV_ID_APP}" \
  "${APP_DIR}"

# 5. Notarize & staple.
ZIP_PATH="${OUT_DIR}/GBRLWatch-macOS.zip"
ditto -c -k --keepParent "${APP_DIR}" "${ZIP_PATH}"
xcrun notarytool submit "${ZIP_PATH}" --keychain-profile "${NOTARY_PROFILE}" --wait
xcrun stapler staple "${APP_DIR}"
spctl -a -vvv -t exec "${APP_DIR}"
echo "Signed, notarized, and stapled: ${APP_DIR}"

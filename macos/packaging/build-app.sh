#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MACOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${MACOS_DIR}/.." && pwd)"
DIST_DIR="${MACOS_DIR}/dist"
APP_BUNDLE="${DIST_DIR}/macmailgate.app"
DMG_PATH="${DIST_DIR}/macmailgate-0.1.0-arm64.dmg"

UNSIGNED=true
SIGN_IDENTITY=""
NOTARIZE_PROFILE=""
CREATE_DMG=false

usage() {
    cat <<EOF
Usage: $(basename "$0") [options]

Options:
  --unsigned                 Build an unsigned app bundle (default)
  --sign "<Developer ID>"    Sign embedded binaries and app bundle with Hardened Runtime
  --notarize "<profile>"     Notarize and staple using notarytool keychain profile (requires --sign)
  --dmg                      Package macmailgate.app into a compressed DMG under macos/dist/
  -h, --help                 Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --unsigned)
            UNSIGNED=true
            SIGN_IDENTITY=""
            shift
            ;;
        --sign)
            UNSIGNED=false
            SIGN_IDENTITY="${2:-}"
            if [[ -z "${SIGN_IDENTITY}" ]]; then
                echo "Error: --sign requires a signing identity string" >&2
                exit 1
            fi
            shift 2
            ;;
        --notarize)
            NOTARIZE_PROFILE="${2:-}"
            if [[ -z "${NOTARIZE_PROFILE}" ]]; then
                echo "Error: --notarize requires a keychain profile name" >&2
                exit 1
            fi
            CREATE_DMG=true
            shift 2
            ;;
        --dmg)
            CREATE_DMG=true
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage
            exit 1
            ;;
    esac
done

if [[ -n "${NOTARIZE_PROFILE}" && "${UNSIGNED}" == true ]]; then
    echo "Error: --notarize requires --sign \"<Developer ID>\"" >&2
    exit 1
fi

echo "==> Building Rust release binaries (macmailgated, macmailgate)..."
CARGO_FLAGS=()
if [[ -n "${CARGO_BUILD_FLAGS:-}" ]]; then
    # shellcheck disable=SC2206
    CARGO_FLAGS=(${CARGO_BUILD_FLAGS})
fi
cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" --release --bin macmailgated --bin macmailgate "${CARGO_FLAGS[@]}"

echo "==> Building SwiftUI release app (MacMailGateApp)..."
SWIFT_FLAGS=()
if [[ -n "${SWIFT_BUILD_FLAGS:-}" ]]; then
    # shellcheck disable=SC2206
    SWIFT_FLAGS=(${SWIFT_BUILD_FLAGS})
fi
swift build -c release --package-path "${MACOS_DIR}" "${SWIFT_FLAGS[@]}"
SWIFT_BIN_DIR="$(swift build -c release --package-path "${MACOS_DIR}" "${SWIFT_FLAGS[@]}" --show-bin-path)"

echo "==> Assembling ${APP_BUNDLE}..."
rm -rf "${APP_BUNDLE}"
mkdir -p "${APP_BUNDLE}/Contents/MacOS"
mkdir -p "${APP_BUNDLE}/Contents/Resources/rules"

cp "${SWIFT_BIN_DIR}/MacMailGateApp" "${APP_BUNDLE}/Contents/MacOS/MacMailGateApp"
cp "${REPO_ROOT}/target/release/macmailgated" "${APP_BUNDLE}/Contents/MacOS/macmailgated"
cp "${REPO_ROOT}/target/release/macmailgate" "${APP_BUNDLE}/Contents/MacOS/macmailgate"
chmod +x "${APP_BUNDLE}/Contents/MacOS/MacMailGateApp" \
         "${APP_BUNDLE}/Contents/MacOS/macmailgated" \
         "${APP_BUNDLE}/Contents/MacOS/macmailgate"

cp "${SCRIPT_DIR}/Info.plist" "${APP_BUNDLE}/Contents/Info.plist"
cp "${SCRIPT_DIR}/com.macmailgate.daemon.plist.template" "${APP_BUNDLE}/Contents/Resources/com.macmailgate.daemon.plist.template"

STARTER_YAR=""
for candidate in \
    "${REPO_ROOT}/rules/yara/starter.yar" \
    "${REPO_ROOT}/crates/macmailgate-scanner/rules/starter.yar" \
    "${REPO_ROOT}/rules/starter.yar" \
    "${REPO_ROOT}/starter.yar"; do
    if [[ -f "${candidate}" ]]; then
        STARTER_YAR="${candidate}"
        break
    fi
done

if [[ -n "${STARTER_YAR}" ]]; then
    cp "${STARTER_YAR}" "${APP_BUNDLE}/Contents/Resources/rules/starter.yar"
    echo "==> Embedded starter.yar from ${STARTER_YAR}"
else
    echo "Warning: starter.yar not found in workspace; skipping copy." >&2
fi

if [[ "${UNSIGNED}" == false ]]; then
    echo "==> Signing embedded binaries and app bundle with '${SIGN_IDENTITY}'..."
    ENTITLEMENTS="${SCRIPT_DIR}/entitlements.plist"
    codesign --force --options runtime --timestamp --entitlements "${ENTITLEMENTS}" \
        --sign "${SIGN_IDENTITY}" "${APP_BUNDLE}/Contents/MacOS/macmailgated"
    codesign --force --options runtime --timestamp --entitlements "${ENTITLEMENTS}" \
        --sign "${SIGN_IDENTITY}" "${APP_BUNDLE}/Contents/MacOS/macmailgate"
    codesign --force --options runtime --timestamp --entitlements "${ENTITLEMENTS}" \
        --sign "${SIGN_IDENTITY}" "${APP_BUNDLE}"
    codesign --verify --deep --strict --verbose=2 "${APP_BUNDLE}"
else
    echo "==> Applying ad-hoc signature (--unsigned mode)..."
    codesign --force --deep --sign - "${APP_BUNDLE}"
fi

if [[ "${CREATE_DMG}" == true ]]; then
    echo "==> Creating DMG at ${DMG_PATH}..."
    rm -f "${DMG_PATH}"
    STAGING_DIR="$(mktemp -d)"
    trap 'rm -rf "${STAGING_DIR}"' EXIT
    cp -R "${APP_BUNDLE}" "${STAGING_DIR}/macmailgate.app"
    ln -s /Applications "${STAGING_DIR}/Applications"
    hdiutil create -volname "macmailgate" -srcfolder "${STAGING_DIR}" -ov -format UDZO "${DMG_PATH}"

    if [[ -n "${NOTARIZE_PROFILE}" ]]; then
        echo "==> Signing DMG..."
        codesign --force --timestamp --sign "${SIGN_IDENTITY}" "${DMG_PATH}"
        echo "==> Submitting DMG for notarization (profile: ${NOTARIZE_PROFILE})..."
        xcrun notarytool submit "${DMG_PATH}" --keychain-profile "${NOTARIZE_PROFILE}" --wait
        echo "==> Stapling notarization ticket..."
        xcrun stapler staple "${APP_BUNDLE}"
        xcrun stapler staple "${DMG_PATH}"
    fi
fi

echo "==> Done: ${APP_BUNDLE}"

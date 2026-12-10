#!/usr/bin/env bash
# Build 璃签 on a Mac with Xcode, without waiting for GitHub Actions.
# Produces an unsigned IPA by default, matching .github/workflows/unsigned-ipa.yml.
# Optional: DEVELOPMENT_TEAM=TEAMID CODE_SIGN_IDENTITY="Apple Development" to let Xcode sign.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "本地编译需要 macOS 和 Xcode。这台电脑是 $(uname -s)，不能编译 iOS 应用。" >&2
  echo "已经有 IPA 时，可以用 scripts/install-usb.sh 通过 USB 安装。" >&2
  exit 1
fi

if ! command -v xcodebuild >/dev/null 2>&1; then
  echo "找不到 xcodebuild。请先安装 Xcode，并运行 xcode-select。" >&2
  exit 1
fi

OUT_DIR="${OUT_DIR:-$ROOT/build-local}"
DERIVED="$OUT_DIR/DerivedData"

SIGN_ARGS=(
  CODE_SIGNING_ALLOWED=NO
  CODE_SIGNING_REQUIRED=NO
  CODE_SIGN_IDENTITY=""
)
if [[ -n "${DEVELOPMENT_TEAM:-}" ]]; then
  SIGN_ARGS=(
    CODE_SIGNING_ALLOWED=YES
    CODE_SIGNING_REQUIRED=YES
    DEVELOPMENT_TEAM="$DEVELOPMENT_TEAM"
  )
  if [[ -n "${CODE_SIGN_IDENTITY:-}" ]]; then
    SIGN_ARGS+=(CODE_SIGN_IDENTITY="$CODE_SIGN_IDENTITY")
  fi
fi

if [[ -z "${IPA_PATH:-}" ]]; then
  if [[ -n "${DEVELOPMENT_TEAM:-}" ]]; then
    IPA_PATH="$ROOT/LiQian-signed.ipa"
  else
    IPA_PATH="$ROOT/LiQian-unsigned.ipa"
  fi
fi

echo "运行签名核心测试…"
swift test

echo "编译 LiQian（Release，iphoneos）…"
rm -rf "$DERIVED"
xcodebuild \
  -project LiQian.xcodeproj \
  -scheme LiQian \
  -configuration Release \
  -sdk iphoneos \
  -destination 'generic/platform=iOS' \
  -derivedDataPath "$DERIVED" \
  "${SIGN_ARGS[@]}" \
  build

APP="$(find "$DERIVED/Build/Products" -type d -name 'LiQian.app' | head -n 1)"
if [[ -z "$APP" ]]; then
  echo "没有找到 LiQian.app。" >&2
  exit 1
fi

STAGE="$OUT_DIR/ipa"
rm -rf "$STAGE"
mkdir -p "$STAGE/Payload"
cp -R "$APP" "$STAGE/Payload/"
rm -f "$IPA_PATH"
(
  cd "$STAGE"
  zip -qry "$IPA_PATH" Payload
)

echo "IPA: $IPA_PATH"
if [[ -z "${DEVELOPMENT_TEAM:-}" ]]; then
  echo "这个 IPA 没有签名，和 GitHub Actions 的产物一样。未签名的包不能直接装进未越狱的 iPhone。"
else
  echo "已按 DEVELOPMENT_TEAM=$DEVELOPMENT_TEAM 让 Xcode 签名。"
fi

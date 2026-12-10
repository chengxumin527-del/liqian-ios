#!/usr/bin/env bash
# Install a 璃签 IPA (or .app) onto a USB-connected iPhone.
# Uses tidevice, then ios-deploy, then Xcode's devicectl.
# An unsigned IPA is rejected by stock iOS. Sign it first with your own Apple ID.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${1:-}"
UDID="${UDID:-}"

if [[ -z "$TARGET" ]]; then
  if [[ -f "$ROOT/LiQian-unsigned.ipa" ]]; then
    TARGET="$ROOT/LiQian-unsigned.ipa"
  else
    echo "用法: scripts/install-usb.sh <LiQian.ipa 或 LiQian.app>" >&2
    echo "可选环境变量 UDID=设备UDID" >&2
    exit 1
  fi
fi

if [[ ! -e "$TARGET" ]]; then
  echo "找不到 $TARGET" >&2
  exit 1
fi

tidevice_bin=""
if command -v tidevice >/dev/null 2>&1; then
  tidevice_bin="tidevice"
elif python3 -c 'import tidevice' >/dev/null 2>&1; then
  tidevice_bin="python3 -m tidevice"
fi

if [[ -n "$tidevice_bin" ]]; then
  echo "用 tidevice 通过 USB 安装…"
  if [[ -n "$UDID" ]]; then
    # shellcheck disable=SC2086
    $tidevice_bin -u "$UDID" install "$TARGET"
  else
    # shellcheck disable=SC2086
    $tidevice_bin install "$TARGET"
  fi
  echo "tidevice 已返回。若系统拒绝，通常是因为这个 IPA 没有有效签名。"
  exit 0
fi

if command -v ios-deploy >/dev/null 2>&1 && [[ -d "$TARGET" ]]; then
  echo "用 ios-deploy 安装 .app…"
  if [[ -n "$UDID" ]]; then
    ios-deploy --id "$UDID" --bundle "$TARGET"
  else
    ios-deploy --bundle "$TARGET"
  fi
  exit 0
fi

if [[ "$(uname -s)" == "Darwin" ]] && xcrun --find devicectl >/dev/null 2>&1; then
  APP="$TARGET"
  if [[ "$TARGET" == *.ipa ]]; then
    TMP="$(mktemp -d)"
    unzip -q "$TARGET" -d "$TMP"
    APP="$(find "$TMP" -type d -name '*.app' | head -n 1)"
  fi
  if [[ -z "$APP" || ! -d "$APP" ]]; then
    echo "IPA 里没有 .app。" >&2
    exit 1
  fi
  echo "用 devicectl 安装…"
  if [[ -n "$UDID" ]]; then
    xcrun devicectl device install app --device "$UDID" "$APP"
  else
    echo "devicectl 需要设备标识。先列出设备：" >&2
    xcrun devicectl list devices || true
    echo "再设置 UDID=… 后重试。" >&2
    exit 1
  fi
  exit 0
fi

echo "没有找到 tidevice、ios-deploy 或 devicectl。" >&2
echo "Windows 或 Mac 都可以安装 tidevice：python3 -m pip install tidevice" >&2
exit 1

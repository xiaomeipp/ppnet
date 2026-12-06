#!/bin/sh
set -eu

REPO="${PPNET_REPO:-xiaomeipp/ppnet}"
VERSION="${PPNET_VERSION:-}"
MIRROR="${PPNET_MIRROR:-}"
TARGET_USER="${PPNET_USER:-${SUDO_USER:-}}"

FALLBACK_MIRRORS="https://ghfast.top https://gh-proxy.com https://ghproxy.net"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Darwin)
    case "$ARCH" in
      arm64|aarch64) TARGET_TRIPLE="aarch64-apple-darwin" ;;
      x86_64)        TARGET_TRIPLE="x86_64-apple-darwin" ;;
      *)
        echo "错误: 不支持的 macOS 架构: $ARCH" >&2
        exit 1
        ;;
    esac
    ;;
  Linux)
    case "$ARCH" in
      x86_64|amd64)  TARGET_TRIPLE="x86_64-unknown-linux-musl" ;;
      aarch64|arm64) TARGET_TRIPLE="aarch64-unknown-linux-musl" ;;
      *)
        echo "错误: 不支持的 Linux 架构: $ARCH" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "错误: ppnet 仅支持 macOS 与 Linux (当前系统: $OS)。" >&2
    exit 1
    ;;
esac

if [ "$(id -u)" -ne 0 ]; then
  echo "错误: 安装系统常驻服务需要 root 权限，请使用 sudo 运行。" >&2
  exit 1
fi

if [ -z "$TARGET_USER" ] || [ "$TARGET_USER" = "root" ]; then
  echo "错误: 无法识别目标普通用户，请通过 PPNET_USER 指定:" >&2
  echo "  curl -fsSL https://ghfast.top/https://raw.githubusercontent.com/${REPO}/main/install.sh | sudo PPNET_USER=<你的用户名> PPNET_MIRROR=https://ghfast.top sh" >&2
  exit 1
fi

TMPDIR_WORK="$(mktemp -d /tmp/ppnet-install.XXXXXX)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT INT TERM

if [ -z "$VERSION" ]; then
  RAW_CHECKSUMS_URL="https://github.com/${REPO}/releases/latest/download/checksums.txt"
else
  case "$VERSION" in
    v*) TAG="$VERSION" ;;
    *)  TAG="v$VERSION" ;;
  esac
  RAW_CHECKSUMS_URL="https://github.com/${REPO}/releases/download/${TAG}/checksums.txt"
fi

# Build ordered list of download sources ("direct" or mirror base URL)
SOURCES=""
if [ "$MIRROR" = "none" ] || [ "$MIRROR" = "direct" ]; then
  SOURCES="direct"
elif [ -n "$MIRROR" ] && [ "$MIRROR" != "auto" ]; then
  SOURCES="$MIRROR $FALLBACK_MIRRORS direct"
else
  SOURCES="direct $FALLBACK_MIRRORS"
fi

format_url() {
  src="$1"
  raw="$2"
  if [ "$src" = "direct" ]; then
    printf '%s' "$raw"
  else
    clean_src="${src%/}"
    printf '%s/%s' "$clean_src" "$raw"
  fi
}

compute_sha256() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{ print $1 }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{ print $1 }'
  else
    echo "错误: 系统缺少 sha256sum 或 shasum 命令" >&2
    exit 1
  fi
}

CHECKSUMS_PATH="${TMPDIR_WORK}/checksums.txt"
CHOSEN_SRC=""

echo "正在获取 ${REPO} (${TARGET_TRIPLE}) 版本校验清单..."
for src in $SOURCES; do
  url="$(format_url "$src" "$RAW_CHECKSUMS_URL")"
  echo "  尝试来源: ${src} ..."
  if curl -fsSL --connect-timeout 8 --max-time 20 -H "User-Agent: ppnet-installer" -o "$CHECKSUMS_PATH" "$url" 2>/dev/null; then
    if grep -q -- "-${TARGET_TRIPLE}.tar.gz" "$CHECKSUMS_PATH" 2>/dev/null; then
      CHOSEN_SRC="$src"
      break
    fi
  fi
done

if [ -z "$CHOSEN_SRC" ]; then
  echo "错误: 所有下载源均失败，无法获取 checksums.txt。" >&2
  echo "提示: 可指定自定义镜像 PPNET_MIRROR=https://你的镜像地址 再试。" >&2
  exit 1
fi

MATCH_LINE="$(awk -v suffix="-${TARGET_TRIPLE}.tar.gz" '
  length($1) == 64 {
    name = $2
    sub(/^\*/, "", name)
    sub(/^\.\//, "", name)
    if (index(name, "ppnet-") == 1 && substr(name, length(name) - length(suffix) + 1) == suffix) {
      print $1 " " name
      exit
    }
  }
' "$CHECKSUMS_PATH")"

if [ -z "$MATCH_LINE" ]; then
  echo "错误: checksums.txt 中未找到 ${TARGET_TRIPLE} 对应安装包。" >&2
  exit 1
fi

EXPECTED_SHA="$(printf '%s' "$MATCH_LINE" | awk '{ print $1 }')"
ARCHIVE_NAME="$(printf '%s' "$MATCH_LINE" | awk '{ print $2 }')"
TAG_NAME="$(printf '%s' "$ARCHIVE_NAME" | sed "s/^ppnet-//; s/-${TARGET_TRIPLE}\.tar\.gz$//")"

RAW_ARCHIVE_URL="https://github.com/${REPO}/releases/download/${TAG_NAME}/${ARCHIVE_NAME}"
ARCHIVE_URL="$(format_url "$CHOSEN_SRC" "$RAW_ARCHIVE_URL")"
ARCHIVE_PATH="${TMPDIR_WORK}/${ARCHIVE_NAME}"

echo "正在下载 ${ARCHIVE_NAME} (版本 ${TAG_NAME}, 来源 ${CHOSEN_SRC})..."
curl -fSL --connect-timeout 15 --max-time 180 -H "User-Agent: ppnet-installer" -o "$ARCHIVE_PATH" "$ARCHIVE_URL"

ACTUAL_SHA="$(compute_sha256 "$ARCHIVE_PATH")"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  echo "错误: SHA256 校验失败！" >&2
  echo "  期望: $EXPECTED_SHA" >&2
  echo "  实际: $ACTUAL_SHA" >&2
  exit 1
fi
echo "  [OK] SHA256 校验通过"

tar -xzf "$ARCHIVE_PATH" -C "$TMPDIR_WORK"
chmod +x "${TMPDIR_WORK}/ppnet"
if [ "$OS" = "Darwin" ]; then
  xattr -d com.apple.quarantine "${TMPDIR_WORK}/ppnet" 2>/dev/null || true
fi

"${TMPDIR_WORK}/ppnet" install --user "$TARGET_USER"

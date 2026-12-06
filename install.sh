#!/bin/sh
set -eu

REPO="${PPNET_REPO:-xiaomeipp/ppnet}"
VERSION="${PPNET_VERSION:-}"
TOKEN="${GITHUB_TOKEN:-}"
TARGET_USER="${PPNET_USER:-${SUDO_USER:-}}"

if [ "$(uname -s)" != "Darwin" ]; then
  echo "错误: ppnet 仅支持 macOS。" >&2
  exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "错误: 安装系统常驻服务需要 root 权限，请使用 sudo 运行:" >&2
  echo "  curl -fsSL https://raw.githubusercontent.com/${REPO}/main/install.sh | sudo sh" >&2
  exit 1
fi

if [ -z "$TARGET_USER" ] || [ "$TARGET_USER" = "root" ]; then
  echo "错误: 无法识别目标普通用户，请通过 PPNET_USER 指定:" >&2
  echo "  curl -fsSL https://raw.githubusercontent.com/${REPO}/main/install.sh | sudo PPNET_USER=<你的用户名> sh" >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  arm64|aarch64) TARGET_TRIPLE="aarch64-apple-darwin" ;;
  x86_64)        TARGET_TRIPLE="x86_64-apple-darwin" ;;
  *)
    echo "错误: 不支持的架构: $ARCH" >&2
    exit 1
    ;;
esac

TMPDIR_WORK="$(mktemp -d /tmp/ppnet-install.XXXXXX)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT INT TERM

if [ -z "$VERSION" ]; then
  API_URL="https://api.github.com/repos/${REPO}/releases/latest"
else
  case "$VERSION" in
    v*) TAG="$VERSION" ;;
    *)  TAG="v$VERSION" ;;
  esac
  API_URL="https://api.github.com/repos/${REPO}/releases/tags/${TAG}"
fi

echo "正在从 GitHub (${REPO}) 获取版本信息..."
if [ -n "$TOKEN" ]; then
  RELEASE_JSON="$(curl -fsSL \
    -H "Accept: application/vnd.github+json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "User-Agent: ppnet-installer" \
    "$API_URL")"
else
  RELEASE_JSON="$(curl -fsSL \
    -H "Accept: application/vnd.github+json" \
    -H "User-Agent: ppnet-installer" \
    "$API_URL")"
fi

TAG_NAME="$(printf '%s' "$RELEASE_JSON" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
if [ -z "$TAG_NAME" ]; then
  echo "错误: 无法解析最新 Release 版本号，请确认 ${REPO} 已发布 Release。" >&2
  exit 1
fi

ARCHIVE_NAME="ppnet-${TAG_NAME}-${TARGET_TRIPLE}.tar.gz"
DOWNLOAD_BASE="https://github.com/${REPO}/releases/download/${TAG_NAME}"
ARCHIVE_PATH="${TMPDIR_WORK}/${ARCHIVE_NAME}"
CHECKSUMS_PATH="${TMPDIR_WORK}/checksums.txt"

echo "正在下载 ${ARCHIVE_NAME} ..."
if [ -n "$TOKEN" ]; then
  # For private repos, fetch via GitHub API asset endpoint
  ASSET_URL="$(printf '%s' "$RELEASE_JSON" | tr ',' '\n' | awk -v name="\"${ARCHIVE_NAME}\"" '
    /"url":.*"releases\/assets\// { last_url=$0 }
    index($0, name) > 0 && last_url != "" { print last_url; exit }
  ' | sed -n 's/.*"url"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
  CS_URL="$(printf '%s' "$RELEASE_JSON" | tr ',' '\n' | awk '
    /"url":.*"releases\/assets\// { last_url=$0 }
    /"checksums\.txt"/ && last_url != "" { print last_url; exit }
  ' | sed -n 's/.*"url"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
  curl -fsSL -H "Accept: application/octet-stream" -H "Authorization: Bearer ${TOKEN}" -o "$ARCHIVE_PATH" "$ASSET_URL"
  if [ -n "$CS_URL" ]; then
    curl -fsSL -H "Accept: application/octet-stream" -H "Authorization: Bearer ${TOKEN}" -o "$CHECKSUMS_PATH" "$CS_URL" || true
  fi
else
  curl -fsSL -o "$ARCHIVE_PATH" "${DOWNLOAD_BASE}/${ARCHIVE_NAME}"
  curl -fsSL -o "$CHECKSUMS_PATH" "${DOWNLOAD_BASE}/checksums.txt" 2>/dev/null || true
fi

if [ -f "$CHECKSUMS_PATH" ]; then
  EXPECTED_SHA="$(awk -v f="$ARCHIVE_NAME" '$2 == f || $2 == "*"f { print $1; exit }' "$CHECKSUMS_PATH")"
  if [ -n "$EXPECTED_SHA" ]; then
    ACTUAL_SHA="$(shasum -a 256 "$ARCHIVE_PATH" | awk '{ print $1 }')"
    if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
      echo "错误: SHA256 校验失败！" >&2
      echo "  期望: $EXPECTED_SHA" >&2
      echo "  实际: $ACTUAL_SHA" >&2
      exit 1
    fi
    echo "  [OK] SHA256 校验通过"
  fi
fi

tar -xzf "$ARCHIVE_PATH" -C "$TMPDIR_WORK"
chmod +x "${TMPDIR_WORK}/ppnet"
xattr -d com.apple.quarantine "${TMPDIR_WORK}/ppnet" 2>/dev/null || true

"${TMPDIR_WORK}/ppnet" install --user "$TARGET_USER"

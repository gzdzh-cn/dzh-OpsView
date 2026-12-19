#!/usr/bin/env bash
# Public GitHub bootstrap. The target machine does not need Go, Node.js or Git.
set +x
set -Eeuo pipefail
umask 077

OPSVIEW_REPOSITORY=gzdzh-cn/dzh-OpsView
OPSVIEW_ASSET=opsview-linux-amd64.tar.gz

setup_install_log() {
  [ -z "${OPSVIEW_INSTALL_LOG:-}" ] || return 0
  install -d -o root -g root -m 0700 /var/log/opsview
  OPSVIEW_INSTALL_LOG="/var/log/opsview/install-$(date -u +%Y%m%dT%H%M%SZ)-$$.log"
  export OPSVIEW_INSTALL_LOG
  (umask 077; : > "$OPSVIEW_INSTALL_LOG")
  chmod 0600 "$OPSVIEW_INSTALL_LOG"
  exec 3>&1
  exec > >(tee -a "$OPSVIEW_INSTALL_LOG") 2>&1
}
stage_start() { OPSVIEW_STAGE="$1/8 $2"; printf '\n[%s] %s 开始\n' "$OPSVIEW_STAGE" "$(date '+%F %T %z')"; }
stage_done() { printf '[%s] %s 完成\n' "$OPSVIEW_STAGE" "$(date '+%F %T %z')"; }
install_failure() { local code=$?; printf '\n失败阶段：%s，退出码：%s\n安装日志：%s\n' "${OPSVIEW_STAGE:-环境检查}" "$code" "${OPSVIEW_INSTALL_LOG:-未创建}" >&2; exit "$code"; }

die() { printf 'OpsView: %s\n失败阶段：%s\n安装日志：%s\n' "$*" "${OPSVIEW_STAGE:-环境检查}" "${OPSVIEW_INSTALL_LOG:-未创建}" >&2; exit 1; }

usage() {
  echo '用法：bash install.sh [--version v0.1.1] [--public-host 域名或IPv4] [--update | --repair]'
  echo '默认安装 GitHub 最新正式 Release；--update 升级；--repair --version <已安装版本> 修复同版本。'
}

validate_version() {
  [[ "$1" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9]+([.-][a-zA-Z0-9]+)*)?$ ]]
}

older_release() {
  local target=${1%%-*} installed=${2%%-*}
  [ "$target" != "$installed" ] &&
    [ "$(printf '%s\n' "$target" "$installed" | LC_ALL=C sort -V | head -n 1)" = "$target" ]
}

check_host() {
  [ "$(uname -s)" = Linux ] || die '仅支持 Linux。'
  [ "$(id -u)" -eq 0 ] || die '请使用 root 或 sudo bash install.sh 执行。'
  case "$(uname -m)" in
    x86_64|amd64) OPSVIEW_ASSET=opsview-linux-amd64.tar.gz ;;
    aarch64|arm64) OPSVIEW_ASSET=opsview-linux-arm64.tar.gz ;;
    *) die '仅支持 Linux amd64 和 arm64。' ;;
  esac
  [ -r /etc/os-release ] || die '缺少 /etc/os-release。'
  # shellcheck source=/dev/null
  . /etc/os-release
  case "${ID:-}:${VERSION_ID:-}" in
    ubuntu:22.04|ubuntu:24.04|debian:12|debian:13) ;;
    *) die '支持 Ubuntu 22.04/24.04 和 Debian 12/13。' ;;
  esac
  if ! command -v systemctl >/dev/null || [ ! -d /run/systemd/system ]; then
    die '需要以 systemd 启动的 Linux 主机，普通 Docker 容器不可直接安装。'
  fi
}

download() {
  local url=$1 destination=$2
  if command -v curl >/dev/null 2>&1; then
    curl --fail --location --progress-bar --show-error --retry 3 --connect-timeout 15 --max-time 600 \
      --proto '=https' --proto-redir '=https' --output "$destination" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget --https-only --progress=bar:force --tries=3 --timeout=60 --output-document="$destination" "$url"
  else
    die '需要 curl 或 wget，请先安装其中之一。'
  fi
}

latest_release_tag() {
  local directory=$1 origin="https://github.com/$OPSVIEW_REPOSITORY" location version
  # The public release redirect is also used by the installer download.
  # It has no dependency on the anonymous GitHub REST API quota.
  if command -v curl >/dev/null 2>&1; then
    curl --fail --silent --show-error --head --connect-timeout 8 --max-time 20 \
      --proto '=https' --output "$directory/latest.headers" "$origin/releases/latest" || return 1
  elif command -v wget >/dev/null 2>&1; then
    # A redirect is expected: wget writes its headers before stopping.
    wget --https-only --timeout=10 --tries=1 --spider --server-response --max-redirect=0 \
      "$origin/releases/latest" > "$directory/latest.headers" 2>&1 || true
  else
    return 1
  fi
  location=$(awk '
    $1 ~ /^HTTP\/[0-9.]+$/ { redirect = ($2 == 301 || $2 == 302 || $2 == 303 || $2 == 307 || $2 == 308); loc = "" }
    redirect && tolower($1) == "location:" { loc = $2; sub(/\r$/, "", loc) }
    END { print loc }
  ' "$directory/latest.headers")
  case "$location" in
    "$origin/releases/tag/"*) version=${location#"$origin/releases/tag/"} ;;
    "/$OPSVIEW_REPOSITORY/releases/tag/"*) version=${location#"/$OPSVIEW_REPOSITORY/releases/tag/"} ;;
    *) return 1 ;;
  esac
  [[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
  printf '%s\n' "$version"
}

resolve_version() {
  local directory=$1 version
  if version=$(latest_release_tag "$directory"); then
    printf '%s\n' "$version"
    return
  fi
  download "https://api.github.com/repos/$OPSVIEW_REPOSITORY/releases/latest" "$directory/release.json" || die '无法获取最新 Release，请检查 GitHub 连通性或使用 --version 指定已发布版本。'
  version=$(sed -n 's/^[[:space:]]*"tag_name":[[:space:]]*"\([^"]*\)"[,]\{0,1\}[[:space:]]*$/\1/p' "$directory/release.json")
  validate_version "$version" || die 'GitHub 返回了无效版本号。'
  printf '%s\n' "$version"
}

verify_package() {
  local directory=$1 expected count entry type
  count=$(awk -v name="$OPSVIEW_ASSET" '$2 == name || $2 == "*" name { n++ } END { print n+0 }' "$directory/SHA256SUMS")
  [ "$count" = 1 ] || die 'SHA256SUMS 缺少唯一的发布包记录。'
  expected=$(awk -v name="$OPSVIEW_ASSET" '$2 == name || $2 == "*" name { print $1 }' "$directory/SHA256SUMS")
  [[ "$expected" =~ ^[a-fA-F0-9]{64}$ ]] || die '发布包摘要格式错误。'
  (cd "$directory" && printf '%s  %s\n' "$expected" "$OPSVIEW_ASSET" | sha256sum --check --status) || die 'SHA-256 校验失败，安装已停止。'
  # Only regular files and directories inside the expected release root may extract.
  tar -tzf "$directory/$OPSVIEW_ASSET" > "$directory/archive.list" || die '无法读取发布归档。'
  while IFS= read -r entry; do
    entry=${entry%/}
    case "$entry" in
      "${OPSVIEW_ASSET%.tar.gz}"|"${OPSVIEW_ASSET%.tar.gz}"/*) ;;
      *) die '发布归档包含非法路径。' ;;
    esac
    case "/$entry/" in */../*|*/./*|*//*) die '发布归档包含越界路径。' ;; esac
  done < "$directory/archive.list"
  tar -tvzf "$directory/$OPSVIEW_ASSET" > "$directory/archive.types" || die '无法检查发布归档。'
  while IFS= read -r entry; do
    type=${entry:0:1}
    [ "$type" = - ] || [ "$type" = d ] || die '发布归档包含链接或特殊文件。'
  done < "$directory/archive.types"
}

bootstrap_main() {
  local version='' mode=install directory base tool public_host='' installed
  local deploy_args=()
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --version) [ "$#" -ge 2 ] || die '--version 缺少版本号。'; version=$2; validate_version "$version" || die '版本号应为 v0.1.1 或 v0.1.1-rc.1。'; shift 2 ;;
      --update|--repair)
        [ "$mode" = install ] || die '请选择一种维护操作。'
        mode=${1#--}
        shift
        ;;
      --public-host) [ "$#" -ge 2 ] || die '--public-host 缺少地址。'; public_host=$2; shift 2 ;;
      -h|--help) usage; return ;;
      *) usage >&2; die "未知参数：$1" ;;
    esac
  done
  if [ "$(uname -s)" = Linux ] && [ "$(id -u)" -eq 0 ]; then setup_install_log; trap install_failure ERR; fi
  stage_start 1 环境检查
  check_host
  for tool in tar gzip sha256sum mktemp awk sed grep flock; do
    command -v "$tool" >/dev/null || die "缺少基础命令 $tool，请安装 tar gzip coreutils util-linux。"
  done
  # Shared by install/update entry points. Held through the child deploy process.
  exec 9>/run/lock/opsview-install.lock
  flock --nonblock 9 || die '另一个 OpsView 安装或更新正在运行。'
  export OPSVIEW_DEPLOY_LOCKED=1
  if [ "$mode" = install ]; then
    if [ -e /opt/opsview/bin/opsview ] || [ -e /var/lib/opsview/panel/opsview.db ] || [ -e /etc/systemd/system/opsview-panel.service ]; then
      die '检测到已有安装，请使用 --update；不会覆盖已有数据。'
    fi
  elif [ "$mode" = repair ]; then
    [ -n "$version" ] || die '修复需要 --version 指定已安装的版本。'
    [ -z "$public_host" ] || die '修复使用已有面板地址。'
    if [ -x /opt/opsview/bin/opsview ] && installed=$(/opt/opsview/bin/opsview version 2>/dev/null); then
      [ "v$installed" = "$version" ] || die "修复版本必须与已安装版本 v$installed 一致。"
    fi
  else
    [ -x /opt/opsview/bin/opsview ] || die '未检测到已有安装，请移除 --update。'
  fi
  stage_done
  stage_start 2 解析版本
  directory=$(mktemp -d /tmp/opsview-install.XXXXXXXX)
  # shellcheck disable=SC2064 # Freeze the local temp path before this function returns.
  trap "rm -rf -- $(printf '%q' "$directory")" EXIT
  if [ -z "$version" ]; then
    version=$(resolve_version "$directory")
    if [ "$mode" = update ] && installed=$("/opt/opsview/bin/opsview" version 2>/dev/null) &&
      validate_version "v$installed" && older_release "$version" "v$installed"; then
      stage_done
      printf '当前版本 v%s 高于公开版 %s，无需升级。\n' "$installed" "$version"
      return
    fi
  fi
  if [ "$mode" = update ] && [ -f /etc/opsview/panel.json ] && [[ "$version" =~ ^v0\.(0\.[0-9]+|1\.0)(-|$) ]]; then
    die '目标旧版本不支持运行配置及 ov，请使用 v0.1.1 或更新版本。'
  fi
  stage_done
  stage_start 3 下载
  base="https://github.com/$OPSVIEW_REPOSITORY/releases/download/$version"
  printf '正在下载 OpsView %s（%s）…\n' "$version" "$mode"
  download "$base/SHA256SUMS" "$directory/SHA256SUMS" || die "无法下载 $version 的 SHA256SUMS；请确认该版本的正式制品已发布。"
  download "$base/$OPSVIEW_ASSET" "$directory/$OPSVIEW_ASSET" || die '发布包下载失败。'
  stage_done
  stage_start 4 校验解压
  verify_package "$directory"
  tar --extract --gzip --no-same-owner --no-same-permissions --file "$directory/$OPSVIEW_ASSET" --directory "$directory"
  stage_done
  export OPSVIEW_BOOTSTRAP=1
  [ -z "$public_host" ] || deploy_args+=(--public-host "$public_host")
  OPSVIEW_STAGE="5–8/8 安装服务"
  if [ "$mode" = repair ]; then
    local release="$directory/${OPSVIEW_ASSET%.tar.gz}"
    [ "$(grep -c '^repair=false$' "$release/deploy/update.sh" || true)" = 1 ] ||
      die "$version 的发布包不支持同版本修复。"
    [ "v$("$release/bin/opsview" version)" = "$version" ] || die '发布包内版本与请求不一致。'
    deploy_args+=(--repair)
    mode=update
  fi
  bash "$directory/${OPSVIEW_ASSET%.tar.gz}/deploy/$mode.sh" "${deploy_args[@]}"
}

if [[ "${BASH_SOURCE[0]}" = "$0" ]]; then
  bootstrap_main "$@"
fi

#!/usr/bin/env bash
set +x
set -Eeuo pipefail
umask 077
release_root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=deploy/common.sh
. "$release_root/deploy/common.sh"
deploy_preflight
setup_install_log
trap install_failure ERR
public_host=''
repair=false
while [ "$#" -gt 0 ]; do
  case "$1" in
    --repair) repair=true; shift ;;
    --public-host) [ "$#" -ge 2 ] || deploy_error '--public-host 缺少地址'; public_host=$2; shift 2 ;;
    *) deploy_error "未知参数：$1" ;;
  esac
done
check_release_binaries "$release_root"
if $repair; then
  [ -z "$public_host" ] || deploy_error '修复使用已有面板地址。'
  if [ -x /opt/opsview/bin/opsview ] && installed=$(/opt/opsview/bin/opsview version 2>/dev/null); then
    [ "$installed" = "$("$release_root/bin/opsview" version)" ] || deploy_error '修复制品与当前版本不同。'
  fi
else
  [ -x /opt/opsview/bin/opsview ] && [ -d /var/lib/opsview/panel ] || deploy_error '未找到已有安装，请先运行安装程序。'
fi
# Share the executor/ov configuration lock before checking the reconnect transaction.
command -v flock >/dev/null 2>&1 || deploy_error '缺少 flock，无法锁定运行配置。'
install -d -o root -g root -m 0755 /etc/opsview
exec 9>/etc/opsview/panel.json.lock
flock -w 5 9 || deploy_error '其他进程正在修改面板访问设置，请稍后重试。'
[ ! -e /var/lib/opsview/managed/panel-pending.json ] || deploy_error '面板访问设置等待重新连接确认，请先确认或执行 ov recover-access --all。'
for pending in /var/lib/opsview/managed/firewall-admin/pending.json /var/lib/opsview/managed/firewall-admin/feature-pending.json /var/lib/opsview/managed/firewall-mode.json /var/lib/opsview/managed/ssh-pending.json; do
 [ ! -e "$pending" ] || deploy_error "安全修改等待确认或回退：$pending。请先处理事务；防火墙可执行 ov firewall status。"
done
stage_start 5 预检及备份现有服务
ensure_dependencies
check_ov_conflict
# The release binary understands legacy ExecStart; never remove the user's drop-ins.
if $repair; then
  "$release_root/bin/opsview" runtime-config check-repair-overrides
else
  "$release_root/bin/opsview" runtime-config check-overrides
fi
backup_root="/var/lib/opsview/updates/$(date -u +%Y%m%dT%H%M%SZ)-$$"
install -d -m 0700 "$backup_root"
backup_complete=false
units=(opsview-panel.service opsview-executor.service)
active_before=()
for unit in "${units[@]}"; do
  if systemctl is-active --quiet "$unit"; then active_before+=("$unit"); fi
done
restore_path() {
  local source=$1 destination=$2
  rm -rf -- "$destination"
  if [ -e "$source" ] || [ -L "$source" ]; then cp -a -- "$source" "$destination"; fi
}
rollback() {
  local code=$?
  trap - ERR
  if [ "$backup_complete" = true ]; then
    systemctl stop opsview-panel.service opsview-executor.service || true
    mv /var/lib/opsview/panel "$backup_root/failed-panel"
    cp -a "$backup_root/panel" /var/lib/opsview/panel
    restore_path "$backup_root/bin" /opt/opsview/bin
    for unit in "${units[@]}"; do
      restore_path "$backup_root/units/$unit" "/etc/systemd/system/$unit"
    done
    if [ -f "$backup_root/panel.json" ]; then cp -a "$backup_root/panel.json" /etc/opsview/panel.json; else rm -f /etc/opsview/panel.json; fi
    rm -f /usr/local/bin/ov
    if [ -L "$backup_root/ov" ] || [ -e "$backup_root/ov" ]; then cp -a "$backup_root/ov" /usr/local/bin/ov; fi
    systemctl daemon-reload
  fi
  systemctl reset-failed opsview-executor.service opsview-panel.service || true
  if [ "${#active_before[@]}" -gt 0 ]; then systemctl start "${active_before[@]}" || true; fi
  printf '更新失败（阶段 %s，退出码 %s），已尝试回退。备份与失败现场：%s\n安装日志：%s\n' "$OPSVIEW_STAGE" "$code" "$backup_root" "$OPSVIEW_INSTALL_LOG" >&2
  exit "$code"
}
trap rollback ERR
for unit in "${units[@]}"; do
  if $repair; then
    state=$(systemctl show --property=LoadState --value "$unit") || [ "$state" = not-found ]
    if [ "$state" = not-found ]; then continue; fi
  fi
  systemctl stop "$unit"
done
if $repair; then "$release_root/bin/opsview" runtime-config check-repair-data; fi
cp -a /var/lib/opsview/panel "$backup_root/panel"
if [ -e /opt/opsview/bin ]; then cp -a /opt/opsview/bin "$backup_root/bin"; fi
install -d -m 0700 "$backup_root/units"
for unit in "${units[@]}"; do
  path="/etc/systemd/system/$unit"
  if ! $repair || [ -e "$path" ] || [ -L "$path" ]; then cp -a "$path" "$backup_root/units/"; fi
done
if [ -f /etc/opsview/panel.json ]; then cp -a /etc/opsview/panel.json "$backup_root/panel.json"; fi
if [ -e /usr/local/bin/ov ] || [ -L /usr/local/bin/ov ]; then cp -a /usr/local/bin/ov "$backup_root/ov"; fi
backup_complete=true
stage_done
stage_start 6 更新程序并保留管理员
install -d -o root -g root -m 0755 /opt/opsview/bin
install -m 0755 "$release_root"/bin/* /opt/opsview/bin/
install -d -o root -g root -m 0755 /etc/opsview
if ! $repair; then
  config_args=(init)
  [ -z "$public_host" ] || config_args+=(--public-host "$public_host")
  /opt/opsview/bin/opsview runtime-config "${config_args[@]}"
fi
install -m 0644 "$release_root/deploy/opsview-panel.service" "$release_root/deploy/opsview-executor.service" /etc/systemd/system/
ln -sfn /opt/opsview/bin/opsview /usr/local/bin/ov
systemctl daemon-reload
stage_done
stage_start 7 启动和健康检查
systemctl start opsview-executor.service opsview-panel.service
wait_for_panel || { echo '健康检查失败，正在恢复旧版本。' >&2; false; }
stage_done
trap - ERR
stage_start 8 完成
stage_done
if $repair; then echo '同版本修复成功。'; fi
printf '更新成功。回退备份：%s\n安装日志：%s\n' "$backup_root" "$OPSVIEW_INSTALL_LOG"

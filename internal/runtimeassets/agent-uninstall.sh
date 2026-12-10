#!/usr/bin/env bash
set -euo pipefail
umask 077

fail() { printf '[shion] ERROR: %s\n' "$*" >&2; exit 1; }

wait_for_completion=false
while (($# > 0)); do
  case "$1" in
    --wait) wait_for_completion=true; shift ;;
    --yes|-y) shift ;;
    *) fail 'Usage: agent-uninstall.sh [--wait]' ;;
  esac
done

[[ "$(uname -s)" == 'Linux' ]] || fail 'Uninstall requires Linux and systemd.'
[[ "${EUID:-$(id -u)}" -eq 0 ]] || fail 'Run uninstall as root.'
for command in systemctl install rm sed; do
  command -v "$command" >/dev/null 2>&1 || fail "$command is required for uninstall."
done

systemd_prop() {
  local unit=$1 prop=$2
  systemctl show -p "$prop" "$unit" 2>/dev/null | sed -n "s/^${prop}=//p" | head -n 1
}

# 与安装、升级共用同一把维护锁，锁目录不随 Agent 数据一并删除。
install -d -m 700 /run/shion-agent-maintenance
if command -v flock >/dev/null 2>&1; then
  exec 9>>/run/shion-agent-maintenance/operation.lock
  flock -n 9 || fail 'Agent installation, upgrade or uninstall is running; wait for it to finish.'
fi

for unit in shion-agent-uninstall.timer shion-agent-uninstall.service; do
  load_state=$(systemd_prop "$unit" LoadState)
  [[ -n $load_state && $load_state != 'not-found' ]] || continue
  state=$(systemd_prop "$unit" ActiveState)
  substate=$(systemd_prop "$unit" SubState)
  case "${state:-inactive}/${substate:-dead}" in
    inactive/*|failed/*|active/exited|active/elapsed) ;;
    *) fail 'Uninstall is already scheduled or running; wait for it to finish.' ;;
  esac
  systemctl stop "$unit" >/dev/null 2>&1 || true
  systemctl reset-failed "$unit" >/dev/null 2>&1 || true
done

# 通过 declare -f 序列化后交给独立 transient service 执行。
# shellcheck disable=SC2329
perform_uninstall() {
  set -euo pipefail
  umask 077

  local prop_state wait_i
  _prop() {
    systemctl show -p "$2" "$1" 2>/dev/null | sed -n "s/^${2}=//p" | head -n 1
  }

  echo '[shion] Stopping shion-agent.service...'
  systemctl stop shion-agent.service >/dev/null 2>&1 || true
  wait_i=0
  while ((wait_i < 10)); do
    prop_state=$(_prop shion-agent.service ActiveState)
    case "${prop_state:-inactive}" in
      inactive|failed) break ;;
    esac
    sleep 1
    wait_i=$((wait_i + 1))
  done
  prop_state=$(_prop shion-agent.service ActiveState)
  if [[ -n $prop_state && $prop_state != 'inactive' && $prop_state != 'failed' ]]; then
    echo '[shion] Service did not stop within timeout; sending SIGKILL...' >&2
    systemctl kill -s SIGKILL shion-agent.service >/dev/null 2>&1 || true
    sleep 1
  fi

  echo '[shion] Removing systemd service unit...'
  systemctl disable shion-agent.service >/dev/null 2>&1 || true
  rm -f -- \
    /etc/systemd/system/shion-agent.service \
    /etc/systemd/system/shion-agent.service.installing \
    /etc/systemd/system/multi-user.target.wants/shion-agent.service
  rm -rf -- /etc/systemd/system/shion-agent.service.d
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl reset-failed shion-agent.service >/dev/null 2>&1 || true

  echo '[shion] Removing /etc/shion-agent, /var/lib/shion-agent and /var/log/shion-agent...'
  rm -f -- /etc/sysctl.d/99-shion-bbr.conf
  rm -rf -- /etc/shion-agent /var/lib/shion-agent /var/log/shion-agent

  echo '[shion] Removing /usr/local/bin/shion-agent...'
  rm -f -- /usr/local/bin/shion-agent /usr/local/bin/shion-agent.installing /usr/local/bin/shion-agent.new.*

  echo '[shion] Agent uninstalled. System journals were not removed.'
}

if [[ $wait_for_completion == true ]]; then
  perform_uninstall
  exit 0
fi

for command in systemd-run mktemp cat; do
  command -v "$command" >/dev/null 2>&1 || fail "$command is required for remote uninstall."
done

worker=$(mktemp /run/shion-agent-maintenance/uninstall.XXXXXX)
trap 'rm -f -- "$worker"' EXIT
{
  cat <<'WORKER'
#!/usr/bin/env bash
set -euo pipefail
trap 'rm -f -- "$0"' EXIT
if command -v flock >/dev/null 2>&1; then
  exec 9>>/run/shion-agent-maintenance/operation.lock
  flock -w 30 9
fi
WORKER
  declare -f perform_uninstall
  printf 'perform_uninstall\n'
} > "$worker"

systemd-run \
  --unit=shion-agent-uninstall \
  --description='Uninstall shion-agent' \
  --on-active=3s \
  --timer-property=AccuracySec=1s \
  --timer-property=RemainAfterElapse=no \
  --property=Type=oneshot \
  --property=RemainAfterExit=yes \
  --property=TimeoutStartSec=180s \
  --property=WorkingDirectory=/ \
  --property=StandardOutput=journal \
  --property=StandardError=journal \
  /bin/bash "$worker"

trap - EXIT
if command -v flock >/dev/null 2>&1; then
  exec 9>&-
fi

echo '[shion] Uninstall scheduled in a separate systemd service.'
echo '[shion] Progress and errors: journalctl -u shion-agent-uninstall.service --no-pager'

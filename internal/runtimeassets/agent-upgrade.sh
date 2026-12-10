#!/usr/bin/env bash
set -euo pipefail
umask 077

download_url=${1:?Update binary download URL required}
signature_url=${2:?Update signature download URL required}
self_bin=${3:?Current Agent binary path required}
arch=${4:?Agent architecture required}
manifest=${5:?Signed release manifest required}
expires_at=${6:?Download expiry required}
progress_fd=${7:-}

emit() {
  if [[ -n $progress_fd ]]; then
    printf '%s\n' "$1" >&"$progress_fd" || true
  fi
}

progress() {
  emit "$1"
}

fail() {
  local code=$1
  shift
  emit "error:${code}"
  printf '[shion] ERROR: %s\n' "$*" >&2
  exit 1
}

# 兼容全版本 systemd（包括 < 230 的老系统，不依赖 --value 参数）。
systemd_prop() {
  local unit=$1 prop=$2
  systemctl show -p "$prop" "$unit" 2>/dev/null | sed -n "s/^${prop}=//p" | head -n 1
}

case "$arch" in
  amd64|arm64) ;;
  *) fail unsupported_arch "Unsupported architecture: ${arch}" ;;
esac

[[ $expires_at =~ ^[0-9]+$ ]] || fail invalid_expiry "Invalid download expiry timestamp."

for dep in curl mktemp cp chmod mv rm mkdir date sed head; do
  command -v "$dep" >/dev/null 2>&1 || fail missing_dependency "${dep} is required for upgrade."
done

[[ -x $self_bin ]] || fail replace_binary_failed "Current Agent binary is not executable."

lock_dir=${SHION_MAINTENANCE_DIR:-/run/shion-agent-maintenance}
if ! mkdir -p "$lock_dir" 2>/dev/null; then
  fail lock_unavailable "Cannot create maintenance directory: ${lock_dir}"
fi
chmod 700 "$lock_dir" 2>/dev/null || true

if command -v flock >/dev/null 2>&1; then
  if ! exec 9>>"${lock_dir}/operation.lock"; then
    fail lock_unavailable "Cannot open maintenance lock file."
  fi
  flock -n 9 || fail lock_busy "Agent installation, upgrade or uninstall is running."
fi

# 仅在 systemd 运行环境下检查待执行的卸载单元；兼容无 systemd 容器与老版本 systemd。
systemd_run_dir=${SHION_SYSTEMD_RUN_DIR:-/run/systemd/system}
if command -v systemctl >/dev/null 2>&1 && [[ -d $systemd_run_dir ]]; then
  for unit in shion-agent-uninstall.timer shion-agent-uninstall.service; do
    load_state=$(systemd_prop "$unit" LoadState)
    [[ -n $load_state && $load_state != 'not-found' ]] || continue
    state=$(systemd_prop "$unit" ActiveState)
    substate=$(systemd_prop "$unit" SubState)
    case "${state:-inactive}/${substate:-dead}" in
      inactive/*|failed/*|active/exited|active/elapsed) ;;
      *) fail uninstall_pending "Uninstall is pending; upgrade was not started." ;;
    esac
  done
fi

progress check_expiry
if (($(date +%s) >= expires_at)); then
  fail download_expired "Download URL expired; request a new upgrade from the controller."
fi

work=$(mktemp -d)
staged_binary=''
cleanup() {
  if [[ -n $staged_binary ]]; then
    rm -f -- "$staged_binary"
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT

echo "Downloading the signed release selected by the controller..."
progress download_binary
binary_redirects="=http,https"
[[ "$download_url" != https://* ]] || binary_redirects="=https"
if ! curl -fsSL \
  --proto '=http,https' \
  --proto-redir "$binary_redirects" \
  --connect-timeout 15 \
  --max-time 180 \
  --max-filesize 268435456 \
  -o "$work/downloaded-agent" \
  -- "$download_url"; then
  fail download_binary_failed "Failed to download Agent release binary."
fi

progress download_signature
signature_redirects="=http,https"
[[ "$signature_url" != https://* ]] || signature_redirects="=https"
if ! curl -fsSL \
  --proto '=http,https' \
  --proto-redir "$signature_redirects" \
  --connect-timeout 15 \
  --max-time 30 \
  --max-filesize 64 \
  -o "$work/agent.sig" \
  -- "$signature_url"; then
  fail download_signature_failed "Failed to download Agent release signature."
fi

# 由当前已安装的 Agent 二进制校验发布清单、摘要与独立签名；绝不执行未验签文件。
progress verify_release
if ! "$self_bin" __verify-release "$work/downloaded-agent" "$work/agent.sig" "$manifest" "$arch" "$work/agent"; then
  fail verify_release_failed "Release verification failed."
fi

progress check_expiry
if (($(date +%s) >= expires_at)); then
  fail download_expired "Download URL expired before binary replacement."
fi

progress stage_binary
if ! staged_binary=$(mktemp "${self_bin}.new.XXXXXX"); then
  fail stage_binary_failed "Cannot create staged binary next to ${self_bin}."
fi
if ! cp -- "$work/agent" "$staged_binary" || ! chmod 755 "$staged_binary"; then
  fail stage_binary_failed "Cannot stage verified binary."
fi

progress replace_binary
if ! mv -f -- "$staged_binary" "$self_bin"; then
  fail replace_binary_failed "Cannot replace Agent binary."
fi
staged_binary=''

progress binary_replaced
echo "Verified binary replaced; Agent will restart with the new version."

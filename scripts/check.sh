#!/usr/bin/env bash
# Shared local / CI verification for shion-agent.
#
#   ./scripts/check.sh [--ci | --fast | --release]
#
#   --ci       (default) gofmt, shell scripts, go vet, tools/sign, go test -race, linux/amd64+arm64 compile
#   --fast     like --ci without -race and the cross-compile
#   --release  pre-publication gate: everything except gofmt (the tag is already fixed)
#
# Compile checks write to /dev/null; nothing is left on disk.
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
step() { printf '\n==> [shion-agent] %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
usage() { sed -n '2,11p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

format=true race=true cross=true
case "${1:---ci}" in
  --ci) ;;
  --fast) race=false cross=false ;;
  --release) format=false ;;
  -h|--help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac
(($# <= 1)) || { usage >&2; exit 2; }

cd "$root"
for module in xray-core xray-core/reality; do
  [[ -f $module/go.mod ]] || fail "缺少子模块 $module，请执行 git submodule update --init --recursive"
done

if [[ $format == true ]]; then
  step 'gofmt'
  unformatted=$(gofmt -l cmd internal tools)
  [[ -z $unformatted ]] || fail "以下文件未按 gofmt 格式化：
$unformatted"
fi

step 'Shell 脚本：语法与 shellcheck'
scripts=(scripts/build.sh scripts/check.sh)
runtime=(internal/runtimeassets/agent-upgrade.sh internal/runtimeassets/agent-uninstall.sh)
for script in "${scripts[@]}" "${runtime[@]}"; do
  bash -n "$script"
done
if command -v shellcheck >/dev/null 2>&1; then
  sc=(shellcheck)
elif command -v uvx >/dev/null 2>&1; then
  sc=(uvx --quiet --from shellcheck-py shellcheck)
else
  fail '需要 shellcheck（brew/apt install shellcheck，或安装 uv 以便 uvx 运行）。'
fi
"${sc[@]}" --severity=style "${scripts[@]}" "${runtime[@]}"

step 'go vet'
go vet ./...

test_flags=(-count=1)
[[ $race == false ]] || test_flags+=(-race)

step 'tools/sign（独立模块，GOWORK=off）'
(cd tools/sign && GOWORK=off go vet ./... && GOWORK=off go test "${test_flags[@]}" ./...)

step "go test ${test_flags[*]} ./..."
go test "${test_flags[@]}" ./...

if [[ $cross == true ]]; then
  step 'linux/amd64 与 linux/arm64 静态编译'
  for arch in amd64 arm64; do
    CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -o /dev/null ./cmd/shion-agent
  done
fi

printf '\n[shion-agent] 检查全部通过。\n'

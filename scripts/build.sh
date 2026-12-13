#!/usr/bin/env bash
# Builds Shion Agent releases. Artifacts exist only in this run's temporary directory and are
# removed on exit; --output copies the final set into an empty directory outside the repository.
#
#   scripts/build.sh build X.Y.Z [--output DIR]
#       Cross-compile linux/amd64 and linux/arm64 and print SHA256 (no keys, no network).
#   scripts/build.sh publish X.Y.Z [--output DIR]
#       GitHub Actions only: build, sign, upload to S3/R2 and advance latest.json.
#   scripts/build.sh publish-local X.Y.Z [--env-file FILE] [--force] [--output DIR]
#       Local test S3 only: load env file (default scripts/.env if present), build, sign and upload.
#       Refuses Cloudflare R2 endpoints. --force skips version increment and conditional PUT headers.
#
# publish / publish-local read configuration from the environment (publish-local also reads --env-file):
#   AGENT_RELEASE_PRIVATE_KEY   Base64 Ed25519 key matching internal/selfupdate/public-key.txt
#   S3_ENDPOINT S3_BUCKET S3_ACCESS_KEY_ID S3_SECRET_ACCESS_KEY
#   S3_REGION (auto) S3_PREFIX (agents) S3_ADDRESSING_STYLE (path|virtual, default path)
#   AGENT_RELEASE_PUBLIC_KEY_FILE   override of the trusted key, only for test buckets
#
# Published layout (consumed by the controller and by Agent self-update):
#   <prefix>/releases/<v>/shion-agent-linux-<arch>-<v>[.sig]   immutable, written with If-None-Match
#   <prefix>/latest.json   {"payload","signature"} over "shion-agent-release\n"+payload, If-Match
set +x
set -euo pipefail
umask 077

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
fail() { printf '%s\n' "$*" >&2; exit 1; }
usage() { sed -n '2,21p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

# --------------------------------------------------------------- arguments --

mode=${1:-}
if [[ $mode == -h || $mode == --help ]]; then
  usage
  exit 0
fi
version=${2:-}
[[ $mode == build || $mode == publish || $mode == publish-local ]] || { usage >&2; exit 2; }
shift 2 || { usage >&2; exit 2; }
export_dir=''
env_file=''
env_file_explicit=false
force=false
while (($# > 0)); do
  case "$1" in
    --output) (($# >= 2)) && [[ -n $2 ]] || fail '--output 缺少目录'; export_dir=$2; shift 2 ;;
    --env-file)
      [[ $mode == publish-local ]] || fail '--env-file 仅用于 publish-local'
      (($# >= 2)) && [[ -n $2 ]] || fail '--env-file 缺少文件路径'
      env_file=$2
      env_file_explicit=true
      shift 2
      ;;
    --force)
      [[ $mode == publish-local ]] || fail '--force 仅用于 publish-local'
      force=true
      shift
      ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done

is_publish=false
if [[ $mode == publish || $mode == publish-local ]]; then
  is_publish=true
fi

# Stable X.Y.Z with uint32 components, the contract shared with selfupdate.ParseVersion.
validate_version() {
  [[ $1 =~ ^(0|[1-9][0-9]{0,9})\.(0|[1-9][0-9]{0,9})\.(0|[1-9][0-9]{0,9})$ ]] || fail "版本必须是稳定版本 X.Y.Z：$1"
  local part
  for part in "${BASH_REMATCH[@]:1}"; do
    ((10#$part <= 4294967295)) || fail '版本分量超出 uint32 范围'
  done
}
newer_than() {
  local -a next current
  local i
  IFS=. read -r -a next <<< "$1"
  IFS=. read -r -a current <<< "$2"
  for i in 0 1 2; do
    ((10#${next[i]} > 10#${current[i]})) && return 0
    ((10#${next[i]} < 10#${current[i]})) && return 1
  done
  return 1
}
validate_version "$version"

if [[ -n $export_dir ]]; then
  [[ ! -L $export_dir ]] || fail "--output 不允许符号链接：$export_dir"
  if [[ -d $export_dir ]]; then
    export_dir=$(cd -- "$export_dir" && pwd -P)
  else
    parent=$(cd -- "$(dirname -- "$export_dir")" && pwd -P) || fail '--output 的父目录必须存在'
    name=$(basename -- "$export_dir")
    [[ $name != . && $name != .. ]] || fail '--output 目录无效'
    export_dir=${parent%/}/$name
  fi
  [[ $export_dir != "$root" && $export_dir != "$root/"* ]] || fail '--output 必须位于仓库外'
  if [[ -e $export_dir ]]; then
    [[ -d $export_dir ]] || fail "--output 必须是目录：$export_dir"
    contents=$(ls -A -- "$export_dir")
    [[ -z $contents ]] || fail "--output 目录必须为空：$export_dir"
  fi
fi
for module in xray-core xray-core/reality; do
  [[ -f $root/$module/go.mod ]] || fail "缺少子模块 ${module}，请执行 git submodule update --init --recursive"
done
command -v go >/dev/null 2>&1 || fail '缺少 go'

# Safely parse allowlisted KEY=VALUE pairs from a local env file without executing shell code.
# Existing variables in the caller's environment take precedence over the file.
load_env_file() {
  local file=$1 lineno=0 line key val trimmed
  [[ -f $file && -r $file ]] || fail "环境文件不存在或不可读取：$file"
  while IFS= read -r line || [[ -n $line ]]; do
    lineno=$((lineno + 1))
    line=${line%$'\r'}
    trimmed=${line#"${line%%[![:space:]]*}"}
    [[ -n $trimmed && ${trimmed:0:1} != '#' ]] || continue
    if [[ $trimmed == export[[:space:]]* ]]; then
      trimmed=${trimmed#export}
      trimmed=${trimmed#"${trimmed%%[![:space:]]*}"}
    fi
    [[ $trimmed == *=* ]] || fail "环境文件格式无效（第 ${lineno} 行）：$file"
    key=${trimmed%%=*}
    key=${key%"${key##*[![:space:]]}"}
    val=${trimmed#*=}
    val=${val#"${val%%[![:space:]]*}"}
    val=${val%"${val##*[![:space:]]}"}
    if [[ ${#val} -ge 2 ]]; then
      if [[ ${val:0:1} == '"' && ${val:${#val}-1:1} == '"' ]]; then
        val=${val:1:${#val}-2}
      elif [[ ${val:0:1} == "'" && ${val:${#val}-1:1} == "'" ]]; then
        val=${val:1:${#val}-2}
      fi
    fi
    case "$key" in
      AGENT_RELEASE_PRIVATE_KEY|AGENT_RELEASE_PUBLIC_KEY_FILE|S3_ENDPOINT|S3_REGION|S3_BUCKET|S3_PREFIX|S3_ADDRESSING_STYLE|S3_ACCESS_KEY_ID|S3_SECRET_ACCESS_KEY)
        if [[ -z ${!key+x} ]]; then
          printf -v "$key" '%s' "$val"
        fi
        ;;
      *) ;;
    esac
  done < "$file"
}

if [[ $is_publish == true ]]; then
  if [[ $mode == publish ]]; then
    [[ ${GITHUB_ACTIONS:-} == true ]] || fail 'publish 只在 GitHub Actions 的 Release 工作流中运行；本地请使用 build 或 publish-local。'
  else
    [[ ${GITHUB_ACTIONS:-} != true ]] || fail 'publish-local 仅用于本地测试，CI 中请使用 publish。'
    if [[ $env_file_explicit == true ]]; then
      load_env_file "$env_file"
    elif [[ -f $root/scripts/.env ]]; then
      env_file=$root/scripts/.env
      load_env_file "$env_file"
    fi
  fi
  command -v curl >/dev/null 2>&1 || fail '缺少 curl'
  curl -q --aws-sigv4 'aws:amz:auto:s3' --version >/dev/null 2>&1 || fail 'curl 需支持 --aws-sigv4（7.75.0 或更高）'
  for name in AGENT_RELEASE_PRIVATE_KEY S3_ENDPOINT S3_BUCKET S3_ACCESS_KEY_ID S3_SECRET_ACCESS_KEY; do
    [[ -n ${!name:-} ]] || fail "缺少环境变量 $name"
  done
  signing_key=$AGENT_RELEASE_PRIVATE_KEY
  unset AGENT_RELEASE_PRIVATE_KEY
  public_key_file=${AGENT_RELEASE_PUBLIC_KEY_FILE:-$root/internal/selfupdate/public-key.txt}
  [[ -f $public_key_file ]] || fail "缺少发布公钥：$public_key_file"

  region=${S3_REGION:-auto}
  style=${S3_ADDRESSING_STYLE:-path}
  [[ $style == path || $style == virtual ]] || fail 'S3_ADDRESSING_STYLE 必须为 path 或 virtual'
  [[ $S3_ENDPOINT =~ ^https?://[^/@?#]+(/[^?#]*)?$ ]] || fail 'S3_ENDPOINT 必须是 http(s) 地址，且不含凭据、查询参数或片段'
  [[ $S3_BUCKET =~ ^[A-Za-z0-9._-]+$ ]] || fail 'S3_BUCKET 必须是有效桶名'
  [[ $S3_ACCESS_KEY_ID != *:* ]] || fail 'Access Key ID 不能包含冒号'
  for name in S3_ENDPOINT S3_ACCESS_KEY_ID S3_SECRET_ACCESS_KEY; do
    [[ ${!name} != *[[:cntrl:]]* ]] || fail "$name 不能包含控制字符"
  done
  prefix=${S3_PREFIX-agents}
  while [[ $prefix == /* ]]; do prefix=${prefix#/}; done
  while [[ $prefix == */ ]]; do prefix=${prefix%/}; done
  case "/$prefix/" in *'/../'*|*'/./'*|*\\*) fail 'S3_PREFIX 不能包含相对路径或反斜线' ;; esac
  [[ $prefix != *[[:cntrl:]]* ]] || fail 'S3_PREFIX 不能包含控制字符'
  endpoint=${S3_ENDPOINT%/}
  authority=${endpoint#*://}; authority=${authority%%/*}
  if [[ $mode == publish-local ]]; then
    if [[ $authority == \[* ]]; then
      endpoint_host=${authority%%]*}]
    else
      endpoint_host=${authority%%:*}
    fi
    endpoint_host_lower=$(printf '%s' "$endpoint_host" | tr '[:upper:]' '[:lower:]')
    while [[ $endpoint_host_lower == *. ]]; do endpoint_host_lower=${endpoint_host_lower%.}; done
    case "$endpoint_host_lower" in
      r2.cloudflarestorage.com|*.r2.cloudflarestorage.com)
        fail "publish-local 禁止指向 Cloudflare R2（$endpoint）；正式发布请走 GitHub Release 工作流。"
        ;;
    esac
    printf 'Local publish target: endpoint=%s bucket=%s prefix=%s style=%s force=%s%s\n' \
      "$endpoint" "$S3_BUCKET" "${prefix:-<root>}" "$style" "$force" "${env_file:+ env=$env_file}"
  fi
  if [[ $style == path ]]; then
    base_url=$endpoint/$S3_BUCKET
  else
    endpoint_path=${endpoint#*://}; endpoint_path=${endpoint_path#"$authority"}
    base_url=${endpoint%%://*}://$S3_BUCKET.$authority$endpoint_path
  fi
  key_prefix=${prefix:+$prefix/}
fi

# ------------------------------------------------------------- workspace --

temporary=$(mktemp -d "${TMPDIR:-/tmp}/shion-agent-release.XXXXXXXX")
cleanup() {
  local status=$?
  set +e
  rm -rf -- "$temporary"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
artifacts=$temporary/artifacts
mkdir "$artifacts"

sha256() {
  local line
  if command -v sha256sum >/dev/null 2>&1; then line=$(sha256sum "$1"); else line=$(shasum -a 256 "$1"); fi
  printf '%s' "${line%% *}"
}

# Run without any credential in the environment (compilers and tools never see them).
without_credentials() (
  unset signing_key AGENT_RELEASE_PRIVATE_KEY AGENT_UPDATE_PRIVATE_KEY
  while IFS= read -r name; do
    case "$name" in S3_*|AWS_*|R2_*) unset "$name" ;; esac
  done < <(compgen -e)
  "$@"
)

export_artifacts() {
  [[ -n $export_dir ]] || return 0
  mkdir -p -- "$export_dir"
  cp -p -- "$artifacts"/* "$export_dir"/
  printf 'Artifacts copied to %s\n' "$export_dir"
}

# ----------------------------------------------------------------- S3 / R2 --

encode_path() {
  local LC_ALL=C value=$1 result='' char encoded index
  for ((index = 0; index < ${#value}; index++)); do
    char=${value:index:1}
    case "$char" in
      [a-zA-Z0-9.~/_-]) result+=$char ;;
      *) printf -v encoded '%%%02X' "'$char"; result+=$encoded ;;
    esac
  done
  printf '%s' "$result"
}

# s3 METHOD KEY RESPONSE_FILE [UPLOAD_FILE] [curl args...] -> prints the HTTP status.
# Credentials reach curl through stdin, never argv or a file.
s3() {
  local method=$1 key=$2 response=$3 file=$4 digest auth
  shift 4
  local -a body=()
  if [[ -n $file ]]; then
    digest=$(sha256 "$file")
    body=(--upload-file "$file")
  else
    digest=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
  fi
  auth="$S3_ACCESS_KEY_ID:$S3_SECRET_ACCESS_KEY"
  auth=${auth//\\/\\\\}; auth=${auth//\"/\\\"}
  printf 'user = "%s"\n' "$auth" | curl -q --config - --silent --show-error \
    --aws-sigv4 "aws:amz:$region:s3" --request "$method" --url "$base_url/$(encode_path "$key")" \
    --connect-timeout 10 --max-time 600 --max-filesize 32768 \
    --header "x-amz-content-sha256: $digest" ${body[@]+"${body[@]}"} "$@" \
    --dump-header "$temporary/headers" --output "$response" --write-out '%{http_code}' 2> "$temporary/s3-error"
}
s3_detail() {
  [[ -s $temporary/s3-error ]] || return 0
  printf '（%s）' "$(tr '\r\n' '  ' < "$temporary/s3-error" | cut -c1-200)"
}

# ------------------------------------------------------------------- build --

cd "$root"
if [[ $is_publish == true ]]; then
  without_credentials env GO111MODULE=off GOWORK=off go build -trimpath -o "$temporary/sign" "$root/tools/sign/main.go"
  sign() { AGENT_UPDATE_PRIVATE_KEY=$signing_key "$temporary/sign" "$@" >/dev/null; }
  verify_manifest() { "$temporary/sign" --verify-release "$1" --public-key-file "$public_key_file"; }

  latest_key=${key_prefix}latest.json
  object_condition=(--header 'If-None-Match: *')
  condition=(--header 'If-None-Match: *')
  force_hint=''
  if [[ $mode == publish-local && $force == false ]]; then
    force_hint='（本地测试如需覆盖同版本或兼容不支持条件写头的 S3，可加 --force）'
  fi
  if [[ $force == true ]]; then
    object_condition=()
    condition=()
  else
    # Nothing is written before the remote state is known: a newer or equal release aborts here.
    status=$(s3 GET "$latest_key" "$temporary/latest.json" '' --range 0-32768) || fail "无法读取 latest.json，拒绝发布$(s3_detail)"
    case "$status" in
      200|206)
        previous=$(verify_manifest "$temporary/latest.json") || fail '现有 latest.json 验签失败，拒绝覆盖'
        validate_version "$previous"
        newer_than "$version" "$previous" || fail "新版本 $version 必须高于已发布的 ${previous}，禁止重复发布或降级${force_hint:-}"
        etag=$(awk 'tolower($1) == "etag:" { sub(/^[^:]*:[[:space:]]*/, ""); sub(/\r$/, ""); print; exit }' "$temporary/headers")
        [[ $etag =~ ^(W/)?\"[^\"[:cntrl:]]+\"$ ]] || fail 'S3 未返回有效 ETag，不能安全更新 latest.json'
        condition=(--header "If-Match: $etag")
        ;;
      404) ;; # First publication: the final If-None-Match PUT still requires an empty key.
      *) fail "读取 latest.json 返回 HTTP ${status}；不会把权限或服务错误当成首次发布$(s3_detail)" ;;
    esac
  fi
fi

files_json=''
: > "$artifacts/SHA256SUMS"
for arch in amd64 arm64; do
  name=shion-agent-linux-$arch-$version
  printf 'Building linux/%s %s...\n' "$arch" "$version"
  without_credentials env CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOWORK="$root/go.work" \
    go build -trimpath -ldflags "-s -w -X github.com/sokach7c/shion-agent/internal/version.Version=$version" \
    -o "$artifacts/$name" ./cmd/shion-agent
  size=$(wc -c < "$artifacts/$name" | tr -d '[:space:]')
  ((size >= 64 && size <= 256 * 1024 * 1024)) || fail '二进制大小必须为 64 字节至 256 MiB'
  digest=$(sha256 "$artifacts/$name")
  printf '%s  %s\n' "$digest" "$name" >> "$artifacts/SHA256SUMS"
  files_json+=${files_json:+,}$(printf '"%s":{"key":"releases/%s/%s","sha256":"%s","size":%s}' "$arch" "$version" "$name" "$digest" "$size")
  if [[ $is_publish == true ]]; then sign "$artifacts/$name"; fi
done
cat "$artifacts/SHA256SUMS"

if [[ $mode == build ]]; then
  export_artifacts
  printf 'Build %s verified; temporary artifacts removed%s.\n' "$version" "${export_dir:+ (copies kept in $export_dir)}"
  exit 0
fi

# ----------------------------------------------------------------- publish --

# Interpolated values are fixed labels, a validated version and generated hashes and sizes.
printf '{"version":"%s","published_at":"%s","files":{%s}}' "$version" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$files_json" > "$temporary/payload"
{ printf 'shion-agent-release\n'; cat "$temporary/payload"; } > "$temporary/signed-payload"
sign "$temporary/signed-payload"
printf '{"payload":"%s","signature":"%s"}\n' "$(base64 < "$temporary/payload" | tr -d '\n')" "$(base64 < "$temporary/signed-payload.sig" | tr -d '\n')" > "$artifacts/latest.json"
# The trusted public key must accept the new manifest before anything is uploaded.
[[ $(verify_manifest "$artifacts/latest.json") == "$version" ]] || fail '新清单无法通过固定公钥验签：私钥与 internal/selfupdate/public-key.txt 不匹配'

for arch in amd64 arm64; do
  for name in "shion-agent-linux-$arch-$version" "shion-agent-linux-$arch-$version.sig"; do
    status=$(s3 PUT "${key_prefix}releases/$version/$name" "$temporary/put-result" "$artifacts/$name" \
      --header 'Content-Type: application/octet-stream' --header 'Cache-Control: private, max-age=31536000, immutable' \
      ${object_condition[@]+"${object_condition[@]}"}) || fail "上传结果未知，请核对 S3；不会自动覆盖或清理$(s3_detail)"
    [[ $status == 200 ]] || fail "上传 $name 返回 HTTP ${status}（同版本对象已存在或无写权限）；部分对象可能已上传${force_hint:-}"
  done
  printf 'Uploaded linux/%s %s\n' "$arch" "$version"
done
status=$(s3 PUT "$latest_key" "$temporary/put-result" "$artifacts/latest.json" \
  --header 'Content-Type: application/json' --header 'Cache-Control: no-cache, max-age=0' \
  ${condition[@]+"${condition[@]}"}) ||
  fail "latest.json 更新结果未知，请先核对 S3；不会强制覆盖$(s3_detail)"
[[ $status == 200 ]] || fail "latest.json 更新返回 HTTP ${status}（并发发布或条件写入不受支持）；不会强制覆盖${force_hint:-}"
printf 'Published %s; latest.json updated. Existing nodes are not upgraded automatically.\n' "$version"
export_artifacts

# Shion Agent

Shion Linux 节点代理（`amd64` / `arm64`），模块路径 `github.com/sokach7c/shion-agent`，通过 `go.work` 与嵌套 Git 子模块 `xray-core/`、`xray-core/reality/` 联编，以 `CGO_ENABLED=0` 纯 Go 构建（含 `modernc.org/sqlite`）。协作规范见 [AGENTS.md](AGENTS.md)。

## 构建与常用命令

```sh
make build            # 编译校验当前架构 Linux 二进制（不保留产物；OUTPUT=<dir> 时写入该目录）
make build-all        # 编译校验 Linux amd64/arm64（同上，OUTPUT=<dir> 保留产物）
make vet              # 检查主模块与 tools/sign
make test             # 运行全量未缓存单元测试
make race             # 本机竞态测试（CGO_ENABLED=1）
```

构建与发布：

```sh
# 离线交叉编译 linux/amd64 与 linux/arm64 并输出 SHA256；产物只在临时目录生成、结束即删除，
# 需要保留时加 --output <空目录>
./scripts/build.sh build 0.0.1 [--output DIR]

# 本地构建签名并发布到测试 S3（默认读取 scripts/.env，禁止指向 Cloudflare R2；
# 加 --force 可覆盖同版本并跳过 If-None-Match/If-Match 条件写头）
./scripts/build.sh publish-local 0.1.1 [--env-file scripts/.env] [--force] [--output DIR]

# 生成新的 Ed25519 发布密钥对（仅打印到控制台，切勿提交私钥）
make sign-keygen
```

**正式发布只在 Release 工作流中进行**：推送版本 tag（形如 `v1.1.1`，去掉 `v` 即版本号）后，[release.yml](.github/workflows/release.yml) 不再单独运行检查（**打 tag 前须本地通过 `./scripts/check.sh --ci`**），直接在 `release` 环境中构建签名并上传 R2（`scripts/build.sh publish`，本地拒绝执行），最后创建 GitHub Release。R2 对象以 `If-None-Match` 写入、`latest.json` 以 `If-Match` 更新，重复发布或降级都会失败；发布前用固定公钥验签新清单，私钥不匹配时不会上传任何文件。本地联调测试 S3 请使用 `scripts/build.sh publish-local`（默认读取被 `.gitignore` 忽略的 `scripts/.env`，外部显式传入的环境变量优先，禁止指向 Cloudflare R2）。

需在 GitHub Environment `release` 中配置：密钥 `AGENT_RELEASE_PRIVATE_KEY`、`R2_ACCESS_KEY_ID`、`R2_SECRET_ACCESS_KEY`，变量 `R2_ENDPOINT`、`R2_BUCKET`，可选 `R2_REGION`（`auto`）、`R2_PREFIX`（`agents`）、`R2_ADDRESSING_STYLE`（`path`）。签名私钥不应再保存在开发机上。

> 固定发布验签公钥为 `internal/selfupdate/public-key.txt`，清单签名域前缀为 `"shion-agent-release\n"`，签名工具位于 `tools/sign/`（独立标准库模块，检查时需 `GOWORK=off`）。

## 运行路径与安装管理

由主控 `agent-bootstrap.sh` 部署为 systemd 服务（单元文件由该脚本生成，是唯一来源）：

| 用途 | 标准路径 |
| --- | --- |
| 二进制 | `/usr/local/bin/shion-agent` |
| 配置文件 | `/etc/shion-agent/config.yml`（`0600`） |
| 持久状态与账本 | `state_dir`，默认 `/var/lib/shion-agent`：Xray 快照 `xray/state.json`、SQLite 账本 `xray/usage.db`、GEO 数据 `geodata/`、证书回执/WARP/伪装站 `managed/`、工具状态 `tools/` |
| 日志 | `/var/log/shion-agent`（默认 `shion-agent.log`，50 MiB 轮转） |
| 服务单元 | `shion-agent.service` |

运行时配置只来自 YAML（`--config`，默认 `/etc/shion-agent/config.yml`，字段见 [config.example.yml](config.example.yml)），不再提供逐项覆盖的命令行参数。常用 CLI 操作：

```sh
shion-agent --config /etc/shion-agent/config.yml                                       # 启动服务
shion-agent status                                                                      # 查看 systemd 服务状态
sudo shion-agent --config /etc/shion-agent/config.yml --set-master-url 'https://host'   # 手动切换主控地址
sudo shion-agent uninstall                                                              # 卸载标准安装及本地数据
```

## 代码结构

| 包 | 职责 |
| --- | --- |
| `cmd/shion-agent` | CLI、组件装配（构造时注入依赖）、入站监听开关与优雅重启 |
| `internal/transport` | 主控连接：WS / HTTP 推送 / Pull 入站中间件（`securechan` 握手、Shion-Proof 鉴权）及 WS RPC |
| `internal/api` | 管理路由表与 Agent 自身处理器（信息、BBR、日志、升级、主控迁移）；各领域路由经 `httpapi.Route` 挂载 |
| `internal/maintenance` | 运维互斥闸门：同一时刻只允许一个运维操作，提交重启后拒绝新操作 |
| `internal/managed` | 运维操作注册表（证书、GEO 回退、WARP、FakeSite、来源 IP）、后台作业表与回执 |
| `internal/xray` / `xray/policy` / `xray/dispatch` | 核心生命周期与发布同步、授权与 SQLite 账本、流量分发钩子 |
| `internal/geodata` / `certificates` / `warp` / `probe` / `tools` / `subfetch` / `systeminfo` | 各领域实现 |
| `internal/httpapi` / `strictjson` / `receipts` / `fsutil` / `logging` | 响应与路由契约、严格 JSON 解码、回执水位、原子文件写入、结构化日志与脱敏 |

约定：受控端文档统一用 `strictjson` 解码；需要运维互斥的路由标记 `Exclusive`；路由只通过 `transport.Authenticated` 判定已认证，不再在请求头中回写 token。

## 连接模式与核心机制

- **连接模式**：`auto`（优先 WS，失败回退 HTTP 推送 / Pull；HTTP 推送用于 WS 被代理拦截、主控又无法访问入站端口的节点）、`websocket`（长连接 + 心跳 + 反向 RPC）、`http`（加密心跳 + 管理地址回调）、`pull`（无基础心跳/探针循环，保留授权通道与主控主动管理）。默认管理监听端口 `23889`。
- **安全通道**：采用 `securechan-v1` 与 `Authorization: Shion-Proof`。WebSocket / HTTP 推送握手只接受绑定双方临时公钥与通道的签名 v2；HTTP 推送另将 `instance_id` 和 `machine_id` 的摘要绑定到接入证明、签名和加密上下文，按方向与业务路由认证，响应关联请求序号。仅在验证加密消息后首次绑定机器。新旧 HTTP 推送不互通，须配套升级；滚动升级时可先切换至 WebSocket 或 Pull。Pull 所有 `X-Encrypted: 1` 请求（含 GET 与空体 POST）均强制校验加密信封；`User-Agent` 不参与鉴权。
- **在线升级**：只接受与当前账本 schema 版本相同的已验签程序。替换前保留同目录 `.previous` 备份及 `.upgrade-pending` 标记；新进程通过账本、运行态和监听初始化检查后确认。执行失败、启动失败或 90 秒内未确认会回滚，超时退出后由服务管理器重启。
- **配置发布与自愈**：不可变版本发布校验 `revision` 与 SHA-256 摘要；中断的 `applying` 与 `unknown` 发布支持在启动 `Load()` 与实时 `Notify()` 自愈核对。优雅重启在 `syscall.Exec` 前有序停止服务并 flush SQLite 账本。
- **授权与账本**：SQLite WAL 账本每 5 秒批量提交（单一 schema，无旧格式迁移），账本丢失由代次校验识别，支持重装后的代次/基线恢复握手；离线租约遵循主控下发的 `offline_action`（`stop` / `keep_running`，默认 `stop`）。
- **按需 GEO**：仅在 Xray 配置或授权策略实际引用 `geoip:` / `geosite:` 时向主控拉取配置、下载 DAT 并开启自动更新；无引用时不自动下载。
- **探针、公网 IP 与运维**：探针（probe v5）由主控开关与周期控制；公网 IPv4/IPv6 独立后台探测并按指数退避（上限 1 小时）持续重试；证书、GEO 回退、WARP 与 FakeSite 统一经 `/api/v1/operations/{kind}` 执行，回执按 Snowflake ID 降序保留最新 50 条并持久化 `retired` 水位。
- **代拉订阅**：`subscription_fetch` 操作按主控下发的链接与 UA（固定 mihomo）拉取订阅，只连接公网地址（每次连接校验 DNS 结果，重定向最多 5 次且不降级为 HTTP），超时上限 30 秒、正文上限 10 MiB，同时最多 2 个；正文 gzip+base64 返回，只带回订阅流量与命名相关响应头，日志只记录域名。
